#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Shared helpers for the systemcheck test suite.

Resolves the systemcheck sources under test:
  * SYSTEMCHECK_REPO=/path/to/systemcheck -> <repo>/usr/libexec/systemcheck
  * unset                                 -> FATAL: refuse the stale installed
    /usr copy (it lags an `ai` checkout and fails cryptically on helpers it
    predates); point at a checkout -- CI wires it via --component-root.

Bash under test is always SOURCED from the real files: the fragments resolve
their siblings via ${SYSTEMCHECK_REPO:-} / ${HELPER_SCRIPTS_PATH:-}, which the
child bash inherits from this environment, so a checkout runs in place.
"""

import base64
import contextlib
import glob
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import unittest


def systemcheck_dir() -> str:
    """Return the directory holding the systemcheck .bsh fragments."""
    repo = os.environ.get('SYSTEMCHECK_REPO', '').strip()
    if repo:
        cand = os.path.join(repo, 'usr', 'libexec', 'systemcheck')
        if os.path.isdir(cand):
            return cand
        ## SKIP (exit 77) rather than FAIL when the checkout does not have the
        ## expected layout -- mirrors the dist-ai suite convention.
        print(
            f"SYSTEMCHECK_REPO={repo!r} has no usr/libexec/systemcheck; skipping.",
            file=sys.stderr,
        )
        sys.exit(77)
    ## Unset: do NOT silently fall back to the INSTALLED /usr/libexec/systemcheck.
    ## It lags an `ai` checkout and fails cryptically on helpers it predates (the
    ## version-skew trap); a required subject that is unspecified is FATAL, never a
    ## silent stale run. CI always wires it via --component-root.
    print(
        'systemcheck-tests: FATAL: SYSTEMCHECK_REPO is unset -- refusing to test '
        'the stale installed /usr/libexec/systemcheck. Point it at a systemcheck '
        'checkout (e.g. SYSTEMCHECK_REPO=~/derivative-maker/packages/kicksecure/'
        'systemcheck), or run: dist-ai-tests-all --core --component systemcheck '
        '--repo-root ~/derivative-maker',
        file=sys.stderr,
    )
    sys.exit(1)


def bsh_files() -> list[str]:
    """Absolute paths of every *.bsh fragment plus the log-checker script."""
    directory = systemcheck_dir()
    out = []
    for name in sorted(os.listdir(directory)):
        if name.endswith('.bsh') or name == 'log-checker':
            out.append(os.path.join(directory, name))
    return out


def _has_bash_shebang(path: str) -> bool:
    """True if the file's first line is a bash shebang."""
    try:
        with open(path, 'rb') as handle:
            first_line = handle.readline(256)
    except OSError:
        return False
    return first_line.startswith(b'#!') and b'bash' in first_line


def bash_scripts() -> list[str]:
    """Absolute paths of EVERY bash script shipped by systemcheck, not just the
    *.bsh fragments: the fragments, the log-checker, the main `systemcheck`
    entrypoint, and every other file carrying a bash shebang (canary,
    canary-daemon, check-env, check_tor_running, crypt-check, pkexec-test,
    updatecheck-daemon, user-sysmaint-split-check, ...).

    Walks the SYSTEMCHECK_REPO checkout (required: systemcheck_dir() is FATAL when
    unset), skipping VCS and Debian packaging directories.
    """
    ## Validate the checkout (systemcheck_dir() exits if SYSTEMCHECK_REPO is unset
    ## or its layout is wrong), so repo is a real source tree from here on.
    systemcheck_dir()
    repo = os.environ.get('SYSTEMCHECK_REPO', '').strip()
    candidates = []
    skip_dirs = {'.git', '.github', 'debian'}
    for dirpath, dirs, names in os.walk(repo):
        dirs[:] = [d for d in dirs if d not in skip_dirs]
        for name in names:
            candidates.append(os.path.join(dirpath, name))

    scripts = []
    for path in sorted(set(candidates)):
        if not os.path.isfile(path):
            continue
        if path.endswith('.bsh') or os.path.basename(path) == 'log-checker' \
                or _has_bash_shebang(path):
            scripts.append(path)
    return scripts


def read(path: str) -> str:
    with open(path, encoding='utf-8', errors='replace') as handle:
        return handle.read()


def has_bsh() -> str:
    """helper-scripts has.bsh. The systemcheck entrypoint sources it before the
    fragments (uwt_tool.bsh, sourced by preparation.bsh, calls `has` at source
    time), so every harness sources it first too."""
    hs_root = os.environ.get('HELPER_SCRIPTS_PATH', '').strip() or '/'
    return os.path.join(hs_root, 'usr', 'libexec', 'helper-scripts', 'has.bsh')


def strings_bsh() -> str:
    """helper-scripts strings.bsh -- defines br_add (and siblings), used by the
    log / journal fragments to HTML-ify output for the GUI."""
    hs_root = os.environ.get('HELPER_SCRIPTS_PATH', '').strip() or '/'
    return os.path.join(hs_root, 'usr', 'libexec', 'helper-scripts', 'strings.bsh')


def fragment_sources(*fragments: str) -> list[str]:
    """The real files a check fragment needs, in the systemcheck orchestrator's
    own source order: has.bsh, strings.bsh (br_add & co.), preparation.bsh
    (emit_message & co.), then `fragments`. strings.bsh is sourced so the REAL
    br_add is defined -- check fragments HTML-ify output with it, so a scenario
    must provide it as production does rather than stub a reimplementation."""
    return [has_bsh(), strings_bsh(),
            os.path.join(systemcheck_dir(), 'preparation.bsh'), *fragments]


def _source_block(sources) -> str:
    return '\n'.join(f'source {shlex.quote(path)}' for path in sources)


## A `[prefix_]main "$@"` dispatch runs the program when the file is executed --
## and, absent a source-guard, ALSO when it is merely sourced. SEARCHED (not
## line-anchored) so a dispatch that trails a shell condition -- `[ cond ] &&
## main "$@"` or `if cond; then main "$@"; fi` -- is caught too; a line-anchored
## match skipped those (the dispatch ran on source, a fail-open). The leading
## negative lookbehind keeps a word ending in `main` (e.g. `domain`, `remain`)
## from false-matching.
_DISPATCH_CORE = r'(?:[A-Za-z_][A-Za-z0-9_]*_)?main\b[^\n]*"\$@"'
_MAIN_DISPATCH_RE = re.compile(r'(?<![A-Za-z0-9_])' + _DISPATCH_CORE)
## The one canonical source-guard (the `sourceable` skill's form, used verbatim by
## systemcheck / log-checker / updatecheck): the dispatch runs only when executed,
## never when sourced. Shared cores so the forms cannot drift:
##   _SOURCE_GUARD_RE    -- the guard ALONE on the dispatch's preceding line.
##   _SAME_LINE_GUARD_RE -- the WHOLE compact one-liner `if ...; then <dispatch>; fi`
##                          on the dispatch line itself.
## _SAME_LINE_GUARD_RE matches the FULL-LINE shape, so the guard provably ENCLOSES
## the dispatch -- NOT a bare co-occurrence of the guard text and a dispatch on one
## line. That co-occurrence was a fail-open: a dispatch after a CLOSED guard
## (`if ...; then :; fi; main "$@"`) or a guard phrase echoed in a trailing comment,
## including one after a metacharacter the simple strip missed (`main "$@";# if
## ...; then`), both ran on source yet matched. The shape match refuses them.
_GUARD_CORE = r'if was_executed "\$\{BASH_SOURCE\[0\]\}"; then'
_SOURCE_GUARD_RE = re.compile(r'^\s*' + _GUARD_CORE + r'\s*$')
_SAME_LINE_GUARD_RE = re.compile(
    r'^\s*' + _GUARD_CORE + r'\s+' + _DISPATCH_CORE + r'\s*;?\s*fi\s*$')


def _assert_source_able(path: str) -> None:
    """Refuse to SOURCE a subject that would EXECUTE merely by being sourced.

    The suite sources the REAL scripts to define their functions for `declare -f`
    analysis and unit calls; that is sound ONLY when sourcing has no side effects.
    A library fragment (has.bsh, preparation.bsh, check_*.bsh, log-checker's
    function body) just defines functions. An ENTRYPOINT (systemcheck, updatecheck,
    canary, log-checker) ends by dispatching its main -- harmless on source ONLY
    behind the ``was_executed "${BASH_SOURCE[0]}"`` guard. WITHOUT that guard,
    sourcing runs the whole tool UNSANDBOXED on the host (live network checks, file
    writes, cleanup).

    A dispatch is accepted ONLY when it is enclosed by the canonical
    `if was_executed "${BASH_SOURCE[0]}"; then` guard -- either as the WHOLE compact
    one-liner `if ...; then <dispatch>; fi` on the dispatch line itself, or with the
    guard ALONE on the preceding code line (blanks / whole-line comments skipped).
    The dispatch is SEARCHED for anywhere on the line, so a post-condition form
    (`[ cond ] && main "$@"`, `if other; then main "$@"; fi`) cannot slip past. The
    same-line check matches the full-line SHAPE, so the guard must ENCLOSE the
    dispatch: a bare co-occurrence of the guard text and a dispatch (a dispatch after
    a closed guard, or the guard phrase echoed in a trailing comment) is NOT the
    shape and does not count. Fail CLOSED: an un-verifiable dispatch is refused,
    never sourced-and-run.
    """
    lines = read(path).split('\n')
    for idx, line in enumerate(lines):
        stripped = line.strip()
        ## Whole-line comment: no code here. Otherwise require a real dispatch token
        ## somewhere on the line (searched, so a post-condition dispatch is caught).
        if stripped.startswith('#') or not _MAIN_DISPATCH_RE.search(line):
            continue
        ## Compact guarded one-liner: the WHOLE line is `if <guard>; then <dispatch>;
        ## fi`, so the guard provably encloses the dispatch -- a co-occurrence or a
        ## guard phrase in a trailing comment is not this shape and falls through.
        if _SAME_LINE_GUARD_RE.match(line):
            continue
        prev = idx - 1
        while prev >= 0 and (not lines[prev].strip()
                             or lines[prev].lstrip().startswith('#')):
            prev -= 1
        if prev >= 0 and _SOURCE_GUARD_RE.match(lines[prev]):
            continue
        raise AssertionError(
            f"refusing to source {path!r}: the main dispatch on line {idx + 1} is "
            'not inside the canonical was_executed "${BASH_SOURCE[0]}" source-guard, '
            'so sourcing would run the whole tool unsandboxed (network + host '
            'writes). Make it source-able (sourceable skill) before a test sources '
            'it.')


def _run_capture(cmd, *, timeout, text: bool = True, stdin=None):
    """Capture a child's output bounded by `timeout`, without being held hostage by
    a LINGERING grandchild that outlives the direct child holding the pipe open.

    The failure this replaces (it wedged systemcheck-tests-bwrap): our bwrap runs
    WITHOUT --unshare-pid, so a backgrounded grandchild (a msgcollector/updatecheck
    daemon a check spawns) is reparented into the HOST pid namespace and keeps the
    stdout/stderr write-end open after the direct child (bwrap) exits. A plain
    subprocess.run then reads that pipe until EOF, so it waits out the ENTIRE
    per-call timeout (up to 150s) on a run that finished in a second -- repeated
    across the suite, that blows the suite budget and reads as a hang. (It also
    LEAKS the grandchild: subprocess.run's timeout path waits the direct child, it
    does not reap the group.)

    Fix: run the child as its own session leader, DRAIN both pipes in reader threads
    (so a chatty child never blocks on a full pipe), and wait for the DIRECT CHILD.
    Once it exits -- or the timeout elapses -- SIGKILL the whole process group so
    every lingering write-end closes promptly; the readers then hit EOF. Return the
    captured output as subprocess.run would, raising TimeoutExpired on a genuine
    overrun. The join is itself bounded, so a process that escapes the group kill
    (a setsid double-fork) caps the wait instead of reintroducing the hang."""
    empty: "str | bytes" = '' if text else b''
    captured: "dict[str, str | bytes]" = {}

    def _drain(name, stream):
        try:
            captured[name] = stream.read()
        except (ValueError, OSError):
            captured[name] = empty

    with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          stdin=stdin, text=text,
                          start_new_session=True) as proc:
        readers = []
        for name, stream in (('out', proc.stdout), ('err', proc.stderr)):
            thread = threading.Thread(target=_drain, args=(name, stream),
                                      daemon=True)
            thread.start()
            readers.append(thread)
        timed_out = False
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
        ## The direct child is done (or overran). SIGKILL the whole session group
        ## (start_new_session makes proc the group leader, pgid == pid) so a
        ## lingering grandchild cannot hold the pipe open -- this both unblocks the
        ## readers and reaps the subtree. Bound the join so an escapee cannot hang.
        with contextlib.suppress(ProcessLookupError):
            os.killpg(proc.pid, signal.SIGKILL)
        for thread in readers:
            thread.join(timeout=10)
        proc.wait()
    out = captured.get('out', empty)
    err = captured.get('err', empty)
    if timed_out:
        raise subprocess.TimeoutExpired(cmd, timeout, output=out, stderr=err)
    return subprocess.CompletedProcess(cmd, proc.returncode, out, err)


def run_sourced(sources, call: str, setup: str = '') -> str:
    """Source the real `sources`, run `setup` (stubs / globals; AFTER the source
    so a stub shadows the real definition), then `call`; return stdout stripped.
    errexit + pipefail, no nounset (the fragments read optional globals). A
    non-zero exit fails with bash's stderr.

    Each source is first verified source-able (`_assert_source_able`): an
    unguarded entrypoint would EXECUTE the whole tool on `source`, so the suite
    refuses it loudly rather than run it unsandboxed on the host."""
    sources = list(sources)
    for src in sources:
        _assert_source_able(src)
    script = '\n'.join([
        'set -o errexit', 'set -o pipefail', _source_block(sources), setup, call,
    ])
    proc = _run_capture(['bash', '-c', script], timeout=30)
    if proc.returncode != 0:
        raise AssertionError(
            f"bash exited {proc.returncode}: {proc.stderr.strip()}")
    return proc.stdout.strip()


def qubes_setup(name: str, base_template: str, persistence: str) -> str:
    """Setup for run_sourced / run_check_scenario: what 'preparation' sets in a
    qube with these QubesDB values (not in a Template, see its marker file)."""
    return (f'qubes_detected=true\nqubes_name_of_vm={shlex.quote(name)}\n'
            'qubes_vm_type=AppVM\nqubes_starter_first_part=Domain\n'
            f'qubes_base_template={shlex.quote(base_template)}\n'
            f'qubes_vm_persistence={shlex.quote(persistence)}\n'
            'qubes_instructions_set\n')


def function_definition(sources, name: str) -> str:
    """`declare -f name` after sourcing the real `sources`: the body as bash
    itself parsed it, for static assertions. An undefined name fails."""
    return run_sourced(sources, f'declare -f -- {shlex.quote(name)}')


def systemcheck_orchestrator() -> str:
    """Absolute path of the main `systemcheck` entrypoint in the checkout."""
    return os.path.join(systemcheck_dir(), 'systemcheck')


def _msgcollector_libexec() -> str:
    """The msgcollector usr/libexec/msgcollector dir to stage over
    /usr/libexec/msgcollector, or '' to fall back to the host's installed copy.

    The orchestrator sources error_handler + msgdispatcher_run_check by the
    HARDCODED absolute /usr/libexec/msgcollector path (not an overridable base),
    so a checkout is staged THERE via the bwrap bind. Resolved from
    MSGCOLLECTOR_REPO, else SYSTEMCHECK_REPO's sibling ../msgcollector."""
    repo = os.environ.get('MSGCOLLECTOR_REPO', '').strip()
    explicit = bool(repo)
    if not repo:
        sc = os.environ.get('SYSTEMCHECK_REPO', '').strip()
        if sc:
            repo = os.path.join(os.path.dirname(os.path.normpath(sc)),
                                'msgcollector')
    if repo:
        cand = os.path.join(repo, 'usr', 'libexec', 'msgcollector')
        if os.path.isdir(cand):
            return cand
        ## Explicitly pointed at a checkout that lacks the libexec dir: refuse to
        ## SILENTLY fall back to the host msgcollector (the version-skew false-green
        ## this suite exists to avoid). A sibling-derived miss (MSGCOLLECTOR_REPO
        ## unset) still falls back, since msgcollector was not explicitly requested.
        if explicit:
            raise AssertionError(
                f"MSGCOLLECTOR_REPO={repo!r} has no usr/libexec/msgcollector; "
                'refusing to fall back to the host copy (a version-skew '
                'false-green). Point it at a msgcollector checkout, or unset it.')
    return ''


def launcher_path() -> str:
    """Absolute path of the `/usr/bin/systemcheck` LAUNCHER in the checkout.

    Distinct from systemcheck_orchestrator() (/usr/libexec/systemcheck/systemcheck):
    the launcher is the user-facing entrypoint that self-confines (W^X re-exec) and
    then runs the orchestrator. It lives at <repo>/usr/bin/systemcheck."""
    return os.path.join(os.path.dirname(os.path.dirname(systemcheck_dir())),
                        'bin', 'systemcheck')


def applicable_dropin_confs(user_dir: str, unit: str) -> list[str]:
    """Absolute paths of the drop-in .conf files systemd would merge into `unit`,
    from EVERY applicable directory under `user_dir` (the systemd/user dir):
      * the top-level `<type>.d` catch-all -- `service.d` applies to every
        *.service, `scope.d` to every *.scope;
      * the exact `<unit>.d`;
      * each dash-prefix TEMPLATE `<prefix->.<type>.d` whose prefix is a leading
        dash-delimited segment of the unit name (systemd truncates at each '-'),
        e.g. systemcheck-run-123.service is matched by systemcheck-run-.service.d,
        systemcheck-.service.d and service.d.
    SELECTION only (which files apply), returned sorted for a stable SET. It does
    NOT reproduce systemd's merge ORDER or its one-file-per-basename dedup across
    dirs: a caller needing the EFFECTIVE policy relies on there being at most ONE
    applicable file (systemcheck's single-source invariant test enforces that), so
    order and dedup are moot. Use it to prove nothing OTHER than the one drop-in
    applies, and to resolve that one drop-in."""
    if '.' not in unit:
        raise ValueError(f"unit must carry a type suffix (e.g. .service): {unit!r}")
    stem, _dot, utype = unit.rpartition('.')
    out: list[str] = []
    if not os.path.isdir(user_dir):
        return out
    for entry in sorted(os.listdir(user_dir)):
        full = os.path.join(user_dir, entry)
        if not entry.endswith('.d') or not os.path.isdir(full):
            continue
        target = entry[:-len('.d')]
        if target == utype:
            applies = True                       # 'service.d' / 'scope.d' catch-all
        elif target == unit:
            applies = True                       # exact '<unit>.d'
        elif target.endswith('.' + utype):
            prefix = target[:-len('.' + utype)]  # candidate '<name>' / '<name->'
            ## systemd derives drop-in dirs by truncating the unit name at EXISTING
            ## dashes (never by appending one), so a template prefix must end in '-'
            ## AND the name must literally start with it. Appending '-' to the stem
            ## would wrongly accept e.g. updatecheck.service <- updatecheck-.service.d.
            applies = prefix.endswith('-') and stem.startswith(prefix)
        else:
            applies = False
        if applies:
            out.extend(glob.glob(os.path.join(full, '*.conf')))
    return sorted(out)


def _bwrap_base(hs: str) -> list[str]:
    """The bwrap invocation + the standard staged binds, WITHOUT a final command.

    Stages the checkout at the HARDCODED /usr/libexec/{systemcheck,msgcollector,
    helper-scripts} paths the orchestrator sources from, with the same version-skew
    contract as everywhere else: an explicitly-pointed checkout that lacks its
    libexec dir is a hard error, never a silent fall-back to the host copy. Shared
    by source_orchestrator, exec_orchestrator and exec_launcher_clean_env."""
    ## --tmpfs /usr/libexec gives bwrap a WRITABLE parent so it can CREATE the
    ## /usr/libexec/systemcheck mountpoint when the host lacks the installed pkg (the
    ## disposable test VM) and /usr/libexec is read-only to the uid ("bwrap: Can't
    ## create file /usr/libexec/systemcheck: Permission denied"). The tmpfs hides the
    ## host's /usr/libexec, so re-bind EVERY real entry: the orchestrator's fragments
    ## EXECUTE other /usr/libexec tools at runtime (check_login_security runs
    ## /usr/libexec/user-sysmaint-split/sysmaint-boot), and dropping one would silently
    ## change a check's result. The SUBJECTS are then overridden from the checkout
    ## (version-skew contract: a later --ro-bind wins, so the host copy the loop bound is
    ## shadowed); systemcheck is CREATED fresh above when the host has no installed copy.
    ## A not-explicitly-requested msgcollector/helper-scripts keeps the host copy the
    ## loop re-bound (the fall-back the resolvers already allow; absent on the VM -> a
    ## test needing it fails honestly).
    ## --die-with-parent: if the test HARNESS (bwrap's parent) is killed -- e.g. by
    ## dist-ai-tests-all's per-suite budget -- bwrap tears its sandbox subtree down
    ## rather than orphaning it. (The lingering-grandchild-holds-the-pipe hang is
    ## handled in _run_capture's group kill; a clean bwrap exit does NOT reap a
    ## reparented grandchild, so this flag is not that fix.)
    cmd = ['bwrap', '--die-with-parent',
           '--bind', '/', '/', '--dev', '/dev', '--proc', '/proc',
           '--tmpfs', '/usr/libexec']
    for entry in sorted(os.listdir('/usr/libexec')):
        path = os.path.join('/usr/libexec', entry)
        if os.path.exists(path):  # skip a dangling symlink bwrap could not bind
            cmd += ['--ro-bind', path, path]
    cmd += ['--ro-bind', systemcheck_dir(), '/usr/libexec/systemcheck']
    msg = _msgcollector_libexec()
    if msg:
        cmd += ['--ro-bind', msg, '/usr/libexec/msgcollector']
    if hs:
        hs_libexec = os.path.join(hs, 'usr', 'libexec', 'helper-scripts')
        if not os.path.isdir(hs_libexec):
            raise AssertionError(
                f"HELPER_SCRIPTS_PATH={hs!r} has no usr/libexec/helper-scripts; "
                'refusing to fall back to the host copy (a version-skew '
                'false-green). Point it at a helper-scripts checkout, or unset it.')
        cmd += ['--ro-bind', hs_libexec, '/usr/libexec/helper-scripts']
    ## systemcheck execs msgcollector (client spool ${XDG_RUNTIME_DIR}/msgcollector,
    ## self-created by folder_init) and self-locks via lockfile.sh (lock dir
    ## ${XDG_RUNTIME_DIR}/flocker-temp-folder, self-created). Both resolve their dir
    ## under XDG_RUNTIME_DIR (else the per-uid /run/user, which a standalone bwrap run
    ## has no logind to provision). Overlay /tmp (an existing mountpoint, safe to
    ## replace for these three callers -- the scenario runner builds its own bwrap
    ## cmd) and point XDG_RUNTIME_DIR at a writable dir under it, so both self-create
    ## their subdir. Without it the orchestrator's first msgcollector emission /
    ## self-lock fails on the missing dir, and under nounset the error_handler then
    ## aborts, masking the real test as a spurious "unbound variable". This serves the
    ## orchestrator callers (exec_orchestrator / source_orchestrator); an `env -i`
    ## caller (exec_launcher_clean_env) wipes the setenv and re-adds XDG_RUNTIME_DIR
    ## explicitly.
    cmd += ['--tmpfs', '/tmp',  # nosec B108 -- bwrap mount targets inside the namespace, not host temp paths
            '--dir', '/tmp/xdg',  # nosec B108 -- in-namespace tmpfs dir
            '--setenv', 'XDG_RUNTIME_DIR', '/tmp/xdg']
    ## The fresh /tmp tmpfs above HIDES the host /tmp subtree, so a TMPDIR the host
    ## env carries (libpam-tmpdir sets TMPDIR=/tmp/user/<uid>, the Kicksecure default)
    ## now names a path that does NOT exist in the sandbox. The orchestrator's
    ## preparation `mktemp --directory` then fails, the nounset error_handler fires,
    ## and cleanup reads its not-yet-set TEMP_DIR/TITLE_X -- masking the real run as a
    ## spurious "unbound variable" (same class the XDG_RUNTIME_DIR setenv above avoids).
    ## Point TMPDIR at the tmpfs root so mktemp lands in the sandbox /tmp.
    cmd += ['--setenv', 'TMPDIR', '/tmp']  # nosec B108
    return cmd


def _overlay_usr_bin(cmd: list[str]) -> None:
    """Give /usr/bin a writable overlay so bwrap can CREATE the /usr/bin/systemcheck
    launcher mountpoint when the host has NO installed systemcheck (the disposable
    test VM, where a plain `--ro-bind ... /usr/bin/systemcheck` dies 'Can't create
    file /usr/bin/systemcheck: Permission denied' -- /usr/bin is root-owned and the
    run is non-root). The lower layer keeps every host binary (bash/env/flock/
    systemd-run the launcher + orchestrator exec); the tmpfs upper takes the new
    file. Overlay-based, not the /usr/libexec tmpfs+rebind trick, so the ~2000 host
    /usr/bin entries are not individually re-bound. Applied UNCONDITIONALLY (not only
    when the host lacks systemcheck) so the path is identical with or without an
    installed copy -- no env-dependent branch that one environment never exercises.
    The caller binds the launcher at /usr/bin/systemcheck AFTER this; a later bind
    lands in the overlay's upper layer."""
    cmd += ['--overlay-src', '/usr/bin', '--tmp-overlay', '/usr/bin']


def source_orchestrator(body: str, stubs: str = '', strings: bool = False,
                        strict: bool = True, timeout: int = 45):
    """Source the REAL `systemcheck` orchestrator, then run `body`.

    The orchestrator sources its ~40 check fragments and the msgcollector
    helpers at MODULE TOP LEVEL via HARDCODED /usr/libexec/{systemcheck,
    msgcollector} paths (upstream design: a library must be functional when
    sourced). Those paths are NOT overridable bases, and the INSTALLED copy lags
    the checkout (the version-skew trap), so a plain `source` from a checkout
    fails. Stage the checkout(s) THERE with a bubblewrap bind, then source.

    Some fragments source helper-scripts via the HARDCODED
    /usr/libexec/helper-scripts/... path (e.g. check_login_security.bsh,
    check_tor_bootstrap.bsh, updatecheck-daemon), NOT the overridable base, so
    helper-scripts is staged there too when HELPER_SCRIPTS_PATH is a checkout.

    SkipTest when bubblewrap is unavailable; the systemcheck-tests-bwrap runner
    (--strict-skips) turns that into FATAL unless the orchestrator authorized it
    (no unprivileged user namespaces on a restricted CI runner)."""
    if not bwrap_available():
        raise unittest.SkipTest(
            'bubblewrap unavailable or unprivileged user namespaces disabled')
    orch = systemcheck_orchestrator()
    ## Refuse to source an unguarded entrypoint (would run the tool on source).
    _assert_source_able(orch)
    hs = os.environ.get('HELPER_SCRIPTS_PATH', '').strip()
    strings_path = strings_bsh()
    lines = []
    if strict:
        lines += ['set -o errexit', 'set -o pipefail']
    lines.append(f'export HELPER_SCRIPTS_PATH={shlex.quote(hs)}')
    ## Source via the STAGED path so BASH_SOURCE[0] and the hardcoded sibling
    ## sources all resolve to the bound checkout.
    lines.append('source /usr/libexec/systemcheck/systemcheck')
    if strings:
        if not os.path.isfile(strings_path):
            raise AssertionError(f"strings.bsh missing at {strings_path!r}")
        lines.append(f'source {shlex.quote(strings_path)}')
    lines += [stubs, body]
    cmd = _bwrap_base(hs)
    cmd += ['bash', '-c', '\n'.join(lines)]
    return _run_capture(cmd, timeout=timeout)


def orch_exec_timeout() -> int:
    """Seconds to allow one orchestrator `--cli --function <check>` exec. A dist-ai --all run
    serializes many suites on one host, so a single check under bwrap can take far longer than on
    an idle box (45s proved too tight under ovh load). Generous default; override with
    SYSTEMCHECK_TEST_ORCH_TIMEOUT (e.g. a tighter local bound)."""
    raw = os.environ.get('SYSTEMCHECK_TEST_ORCH_TIMEOUT', '').strip()
    ## isascii() first: str.isdigit() is True for non-ASCII digits (e.g. superscript '2') that
    ## int() then REJECTS with ValueError -- isascii() restricts to [0-9] so int() is safe.
    if raw.isascii() and raw.isdigit() and int(raw) > 0:
        return int(raw)
    return 120


def exec_orchestrator(args, timeout: int | None = None):
    """EXECUTE the real `systemcheck` orchestrator binary with `args`.

    Unlike source_orchestrator (which only SOURCES, so main() never runs), this
    runs the tool end to end -- preparation, one check, cleanup -- so the
    strict-mode preamble main() installs (errexit/nounset/pipefail/errtrace) is
    LIVE. That makes it the faithful guard for nounset-safety: an unbound-variable
    read on a real run aborts here with `<var>: unbound variable`, where a mere
    source would not reach it. Same bubblewrap staging as source_orchestrator
    (the checkout bound at the hardcoded /usr/libexec paths, msgcollector and
    helper-scripts staged there too when set), since the orchestrator sources its
    ~40 fragments + msgcollector at module top level via those absolute paths."""
    if timeout is None:
        timeout = orch_exec_timeout()
    if not bwrap_available():
        raise unittest.SkipTest(
            'bubblewrap unavailable or unprivileged user namespaces disabled')
    hs = os.environ.get('HELPER_SCRIPTS_PATH', '').strip()
    cmd = _bwrap_base(hs)
    cmd += ['bash', '/usr/libexec/systemcheck/systemcheck', *args]
    return _run_capture(cmd, timeout=timeout)


def exec_launcher_clean_env(args, timeout: int = 150):
    """EXECUTE the user-facing `/usr/bin/systemcheck` LAUNCHER under an EMPTY env.

    Faithfully reproduces the harshest real spawn -- a serial console or minimal
    init that starts systemcheck with NO environment at all. `env -i` clears
    everything (no PATH, HOME, XDG/DBUS session), so: the self-confine step finds
    no reachable user manager and runs UNCONFINED, then the orchestrator runs with
    its full strict preamble (errexit/nounset) while every optional/diagnostic
    global and every PATH-resolved tool is unset/missing. Full functionality is
    impossible; the guarantee under test is that the run never ABORTS on an unbound
    variable -- it exits with a real status instead of crashing.

    Stages the launcher over /usr/bin/systemcheck (plus the usual orchestrator /
    msgcollector / helper-scripts binds) so the CHECKOUT's launcher runs, not the
    host's. `env -i` sits INSIDE bwrap so only systemcheck's env is emptied."""
    _skip_unless_launcher_overlay()
    launcher = launcher_path()
    if not os.path.isfile(launcher):
        raise AssertionError(f"launcher missing at {launcher!r}")
    hs = os.environ.get('HELPER_SCRIPTS_PATH', '').strip()
    cmd = _bwrap_base(hs)
    _overlay_usr_bin(cmd)
    cmd += ['--ro-bind', launcher, '/usr/bin/systemcheck']
    cmd += ['/usr/bin/env', '-i', '/usr/bin/systemcheck', *args]
    return _run_capture(cmd, timeout=timeout)


## The stub orchestrator exec_launcher_forced_fallback stages prints this, so a
## test can PROVE the launcher reached it (past the lockfile.sh re-exec) and see
## the forwarded args.
LAUNCHER_ORCH_SENTINEL = 'SYSTEMCHECK-ORCH-REACHED'


def exec_launcher_forced_fallback(args, timeout: int = 150,
                                  extra_env: "dict | None" = None,
                                  wrapper: "list[str] | None" = None):
    """EXECUTE the real launcher on the UNCONFINABLE path, end to end THROUGH the
    lockfile.sh self-lock re-exec, with a STUB orchestrator so a test can prove the
    run reached it (and with which args).

    extra_env overlays extra variables on the minimal env (e.g. an inherited FLOCKER
    from an outer flock/lockfile.sh user, or a caller-preset SYSTEMCHECK_ALLOW_UNCONFINED)
    so a test can assert the authorization rides argv, not the environment.

    wrapper is a command that runs the launcher, e.g. one that holds a lock meanwhile.

    exec_launcher_clean_env's `env -i` wipes every setenv, so lockfile.sh has no
    XDG_RUNTIME_DIR and aborts creating its lock dir BEFORE the `exec env FLOCKER=...`
    re-exec -- the orchestrator never starts there, and a 'did --allow-unconfined reach
    the orchestrator' assertion on that path is vacuous. Here the env is minimal but
    VALID so the re-exec actually happens:
      * XDG_RUNTIME_DIR -> a writable tmpfs dir (/tmp/xdg, re-added here because env -i
        wipes _bwrap_base's --setenv), so lockfile.sh locks under
        <XDG_RUNTIME_DIR>/flocker-temp-folder and re-execs;
      * a `systemctl` stub that exits 1 FIRST on PATH -- BOUND into the sandbox (not
        merely PATH'd from the host /tmp, which _bwrap_base's `--tmpfs /tmp` masks),
        so systemcheck_confine_maybe takes the no-manager fallback deterministically,
        independent of any user manager the bound host /run might expose;
      * a stub at /usr/libexec/systemcheck/systemcheck that prints
        LAUNCHER_ORCH_SENTINEL + its args -- so reaching it (past the re-exec, with
        --allow-unconfined stripped) is observable without the real orchestrator's
        checks.
    Returns the CompletedProcess."""
    _skip_unless_launcher_overlay()
    launcher = launcher_path()
    if not os.path.isfile(launcher):
        raise AssertionError(f"launcher missing at {launcher!r}")
    hs = os.environ.get('HELPER_SCRIPTS_PATH', '').strip()
    with tempfile.TemporaryDirectory() as tmp:
        stub_bin = os.path.join(tmp, 'minbin')
        os.mkdir(stub_bin)
        systemctl = os.path.join(stub_bin, 'systemctl')
        with open(systemctl, 'w', encoding='utf-8') as fh:
            fh.write('#!/bin/bash\nexit 1\n')  # no reachable per-user manager
        os.chmod(systemctl, 0o700)  # owner-exec only: same uid in-sandbox (no --uid remap), not world-readable
        orch = os.path.join(tmp, 'orchestrator')
        with open(orch, 'w', encoding='utf-8') as fh:
            fh.write('#!/bin/bash\n'
                     f'printf "{LAUNCHER_ORCH_SENTINEL} args=[%s]\\n" "$*"\n'
                     'exit 0\n')
        os.chmod(orch, 0o700)  # owner-exec only: same uid in-sandbox (no --uid remap), not world-readable
        ## _bwrap_base already overlays /tmp with a tmpfs; add the runtime dir in it.
        ## The systemctl stub MUST be bound in, not just PATH'd: PATH is resolved at
        ## runtime inside the sandbox, where the `--tmpfs /tmp` masks the host temp
        ## dir, so a bare `PATH=<host /tmp>/minbin` entry would not exist and the real
        ## /usr/bin/systemctl would run instead. Bind the stub dir onto a fixed
        ## in-sandbox path (applied AFTER the tmpfs) and PATH that.
        stub_bin_in = '/tmp/systemctl-stub'  # nosec B108 -- in-sandbox tmpfs mount target, not a host temp path
        cmd = _bwrap_base(hs)
        _overlay_usr_bin(cmd)
        cmd += ['--ro-bind', launcher, '/usr/bin/systemcheck']
        cmd += ['--ro-bind', orch, '/usr/libexec/systemcheck/systemcheck']
        cmd += ['--ro-bind', stub_bin, stub_bin_in]
        cmd += ['--dir', '/tmp/xdg']  # nosec B108 -- in-sandbox tmpfs dir, not a host temp path
        env_assignments = [
            f'PATH={stub_bin_in}:/usr/bin:/bin',
            'HOME=/tmp/xdg',
            ## env -i wipes _bwrap_base's --setenv, so re-point lockfile.sh's runtime
            ## dir at the writable tmpfs dir (else the self-lock aborts and the
            ## orchestrator stub is never reached).
            'XDG_RUNTIME_DIR=/tmp/xdg',
        ]
        for key, val in (extra_env or {}).items():
            env_assignments.append(f'{key}={val}')
        cmd += ['/usr/bin/env', '-i', *env_assignments, *(wrapper or []),
                '/usr/bin/systemcheck', *args]
        return _run_capture(cmd, timeout=timeout)


## Records every message emission. $output_x / $output_cli are variables holding
## a command name, so pointing them at this function captures the severity and
## message a check would have sent to msgcollector, without needing msgcollector.
_SCENARIO_PREAMBLE = r"""
set +e
output_opts=()
__systemcheck_rec() {
  local channel="-" sev="-" msg="" have_msg=0
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --messagex) channel="x"; shift ;;
      --messagecli) channel="cli"; shift ;;
      --typex|--typecli) sev="${2:--}"; shift 2 2>/dev/null || shift ;;
      --message) msg="${2:-}"; have_msg=1; shift 2 2>/dev/null || shift ;;
      *) shift ;;
    esac
  done
  if [ "$have_msg" = 1 ]; then
    printf 'REC\t%s\t%s\t%s\n' "$channel" "$sev" "${msg//$'\n'/\\n}"
  fi
}
output_x=__systemcheck_rec
output_cli=__systemcheck_rec
output_general=true
verbose="${verbose:-1}"
silent="${silent:-0}"
EXIT_CODE="${EXIT_CODE:-0}"
status_ok='<font color="green">OK.</font>'
PROJECT_NAME="${PROJECT_NAME:-Kicksecure}"
PROJECT_HOMEPAGE="${PROJECT_HOMEPAGE:-https://www.kicksecure.com}"
who_ami="${who_ami:-user}"
"""


class ScenarioResult:
    """The captured emissions of one check-function run."""

    def __init__(self, records, exit_code, stdout, stderr):
        ## records: list of (channel, severity, message) tuples.
        self.records = records
        self.exit_code = exit_code
        self.stdout = stdout
        self.stderr = stderr

    def severities(self) -> set:
        return {sev for _c, sev, _m in self.records if sev != '-'}

    def has_severity(self, severity: str) -> bool:
        return any(sev == severity for _c, sev, _m in self.records)

    def messages(self) -> list:
        return [msg for _c, _s, msg in self.records]

    def joined(self) -> str:
        return '\n'.join(self.messages())


def _assemble_scenario_script(check_file: str, call: str, env_setup: str,
                              stubs: str, prefix: str = '',
                              nounset: bool = False) -> str:
    ## The fixture prefix and the sourcing run under errexit, so a failed
    ## fixture write (mkdir, a 'printf | base64 -d' pipeline -- hence pipefail)
    ## or a subject that fails to load (a sibling source path that does not
    ## resolve) aborts before the SOURCED marker; stubs and env_setup follow the
    ## source so they shadow the real code.
    sources = fragment_sources(check_file)
    for src in sources:
        ## Same guard as run_sourced: a scenario must source source-able subjects
        ## only -- an unguarded entrypoint would execute the tool on source.
        _assert_source_able(src)
    return '\n'.join([
        _SCENARIO_PREAMBLE,
        'set -o errexit', 'set -o pipefail', prefix, 'set +o pipefail',
        _source_block(sources),
        'set +o errexit', 'printf "SOURCED\\n"',
        stubs, env_setup,
        ## The orchestrator runs each check with nounset armed (set +e only, for
        ## reporting); opt in to exercise the check the same way so an unguarded
        ## optional-global read is caught.
        'set -o nounset' if nounset else '',
        call, 'printf "EXITCODE\\t%s\\n" "${EXIT_CODE:-0}"',
    ])


def _parse_scenario_output(proc) -> ScenarioResult:
    records = []
    exit_code = None
    sourced = False
    for line in proc.stdout.splitlines():
        if line.startswith('REC\t'):
            _tag, channel, sev, msg = line.split('\t', 3)
            records.append((channel, sev, msg))
        elif line.startswith('EXITCODE\t'):
            exit_code = line.split('\t', 1)[1]
        elif line == 'SOURCED':
            sourced = True
    if not sourced:
        raise AssertionError(
            'scenario never got past sourcing the subject (or, isolated, '
            'past bubblewrap sandbox setup): '
            + (proc.stderr.strip() or f"exit {proc.returncode}"))
    ## The call runs under `set +e`, so only an `exit` or a crash skips the
    ## EXITCODE marker; an assertion on records alone would then pass vacuously.
    if exit_code is None:
        raise AssertionError(
            'scenario call never returned: '
            + (proc.stderr.strip() or f"exit {proc.returncode}"))
    return ScenarioResult(records, exit_code, proc.stdout, proc.stderr)


def run_check_scenario(check_file: str, call: str, env_setup: str = '',
                       stubs: str = '', nounset: bool = False
                       ) -> ScenarioResult:
    """Run one check function in isolation and capture what it emits.

    check_file   : absolute path of the check_*.bsh fragment.
    call         : the function invocation, e.g. "check_dpkg".
    env_setup    : bash setting the globals that steer the branch under test.
    stubs        : bash defining stub commands (leaprun, dpkg, hostname, ...) that
                   the check calls as bare names.

    Absolute-path guards (e.g. `[ -f /usr/share/qubes/marker-vm ]`) and binaries
    called by absolute path cannot be steered this way; use
    run_check_scenario_isolated for those.
    """
    script = _assemble_scenario_script(check_file, call, env_setup, stubs,
                                       nounset=nounset)
    ## timeout so a check that blocks on a missing stub (or a bad parse) fails
    ## the test loudly instead of wedging the whole suite/CI run.
    proc = _run_capture(['bash', '-c', script], timeout=30)
    return _parse_scenario_output(proc)


_BWRAP_OK = None
_BWRAP_OVERLAY_OK = None


def bwrap_available() -> bool:
    """True if bubblewrap can create an unprivileged mount namespace here.
    Cached; used to SKIP the isolated tests on restricted CI."""
    global _BWRAP_OK
    if _BWRAP_OK is None:
        _BWRAP_OK = False
        if shutil.which('bwrap'):
            try:
                probe = _run_capture(
                    ['bwrap', '--die-with-parent', '--bind', '/', '/', '--dev', '/dev',
                     '--proc', '/proc', '--tmpfs', '/tmp',  # nosec B108 -- bwrap --tmpfs mount target inside the namespace, not a host temp path
                     'bash', '-c', 'true'],
                    timeout=15, text=False)
                _BWRAP_OK = probe.returncode == 0
            except (OSError, subprocess.SubprocessError):
                _BWRAP_OK = False
    ## The guard above sets it on every path; narrow for mypy (a `global` is not
    ## narrowed across the function body).
    assert _BWRAP_OK is not None
    return _BWRAP_OK


def bwrap_overlay_available() -> bool:
    """True if bwrap can mount a --tmp-overlay over /usr/bin here (unprivileged
    overlayfs-in-userns -- needs a recent kernel + bwrap). SEPARATE from
    bwrap_available(): only the launcher-exec helpers add
    --overlay-src/--tmp-overlay /usr/bin (to CREATE the /usr/bin/systemcheck
    mountpoint on a host with no installed systemcheck). On an overlay-reject host
    bwrap fails BEFORE the launcher starts, so a launcher test would otherwise pass
    VACUOUSLY -- gate those tests on this, and ONLY those (the orchestrator helpers
    use a plain bind and must not over-skip on an overlay-reject host). Cached."""
    global _BWRAP_OVERLAY_OK
    if _BWRAP_OVERLAY_OK is None:
        _BWRAP_OVERLAY_OK = False
        if bwrap_available():
            try:
                probe = _run_capture(
                    ['bwrap', '--die-with-parent', '--bind', '/', '/',
                     '--dev', '/dev', '--proc', '/proc',
                     '--tmpfs', '/tmp',  # nosec B108 -- bwrap --tmpfs mount target inside the namespace, not a host temp path
                     '--overlay-src', '/usr/bin', '--tmp-overlay', '/usr/bin',
                     'bash', '-c', 'true'],
                    timeout=15, text=False)
                _BWRAP_OVERLAY_OK = probe.returncode == 0
            except (OSError, subprocess.SubprocessError):
                _BWRAP_OVERLAY_OK = False
    ## Set on every path above; narrow for mypy (a `global` is not narrowed).
    assert _BWRAP_OVERLAY_OK is not None
    return _BWRAP_OVERLAY_OK


def _skip_unless_launcher_overlay() -> None:
    """SkipTest unless bwrap can both run AND overlay /usr/bin -- the precondition
    for the launcher-exec helpers (which overlay /usr/bin to create the launcher
    mountpoint). Authorized within systemcheck-tests-bwrap (--allow-skip)."""
    if not bwrap_available():
        raise unittest.SkipTest(
            'bubblewrap unavailable or unprivileged user namespaces disabled')
    if not bwrap_overlay_available():
        raise unittest.SkipTest(
            'unprivileged bwrap overlay unsupported (--tmp-overlay /usr/bin); '
            'the /usr/bin/systemcheck launcher mountpoint cannot be created here')


def _nearest_existing_dir(path: str) -> str:
    while not os.path.isdir(path):
        path = os.path.dirname(path)
    return path


def _normpath(path: str) -> str:
    """os.path.normpath, but also collapse a leading '//' to '/'. POSIX normpath
    PRESERVES exactly two leading slashes, so '//absent/x' keeps its '//' and would
    slip past the '/'-root refusal below AND the subject-overlay guard (string
    compare), while bwrap's kernel-side mount still resolves '//' to the real root/
    dir. bwrap treats '//' as '/', so collapse it to keep one canonical form."""
    normalized = os.path.normpath(path)
    if normalized.startswith('//') and not normalized.startswith('///'):
        normalized = normalized[1:]
    return normalized


def tmpfs_mounts(hide_dirs, place_paths) -> list[str]:
    """The bwrap --tmpfs targets for an isolated scenario (none nested).

    bwrap cannot create a mount point under a read-only host dir, so a placed
    file's absent parent is reached by emptying its nearest EXISTING ancestor
    (the in-sandbox prefix then `mkdir -p`s the parent inside that tmpfs). An
    absent hide_dir needs no mount: its contents are already absent. A target
    under another target is dropped: it is already inside a writable tmpfs."""
    ## Materialize first: both args are read twice (this validation splat, then the
    ## normalization below), so a one-shot iterable must not be exhausted by the
    ## first pass -- else the function silently returns no targets and applies no
    ## tmpfs (the scenario runs un-isolated against the wrong fs state).
    hide_dirs = list(hide_dirs)
    place_paths = list(place_paths)
    for path in [*hide_dirs, *place_paths]:
        if not os.path.isabs(path):
            raise ValueError(f"isolated overlay path must be absolute: {path!r}")
    ## Normalize first so a '..' / '//' / doubled-slash target collapses to the real
    ## directory bwrap's kernel-side mount would resolve it to -- the returned
    ## targets then compare string-equal against the normalized subject sources.
    hide_dirs = [_normpath(d) for d in hide_dirs]
    place_paths = [_normpath(p) for p in place_paths]
    targets = {d for d in hide_dirs if os.path.isdir(d)}
    for p in place_paths:
        ancestor = _nearest_existing_dir(os.path.dirname(p))
        if ancestor == '/':
            ## Emptying '/' would hide bash and the subject itself: the placed
            ## file's whole parent chain is absent, so there is no narrow dir to
            ## overlay. Refuse clearly instead of a confusing subject-hiding fail.
            raise ValueError(
                f"cannot isolate placed file {p!r}: its parent chain is entirely "
                "absent, so the nearest existing ancestor is '/'; a tmpfs there "
                "would empty the whole filesystem. Place it under an existing "
                "top-level directory.")
        targets.add(ancestor)
    return sorted(t for t in targets
                  if not any(o != t and _is_under(t, o) for o in targets))


def _is_under(path: str, directory: str) -> bool:
    return path == directory or path.startswith(directory.rstrip('/') + '/')


def run_check_scenario_isolated(check_file: str, call: str, env_setup: str = '',
                                stubs: str = '', hide_dirs=(), place=(),
                                bind_files=(), nounset: bool = False
                                ) -> ScenarioResult:
    """Like run_check_scenario, but inside a bubblewrap mount namespace so
    absolute-path guards and binaries can be neutralized:

      hide_dirs  : directories to EMPTY with a tmpfs overlay so their files
                   disappear -- e.g. '/usr/share/qubes' makes the marker-vm guard
                   file absent (the non-Qubes branch). A hide_dir that does not
                   exist on the host is skipped: the guard file is already absent,
                   so there is nothing to hide (this is what makes the tests run
                   on a non-Qubes CI host).
      place      : iterable of (abs_path, content, is_exec) to materialize inside
                   the sandbox. The parent directory -- or, when absent, its
                   nearest existing ancestor (see tmpfs_mounts) -- is overlaid
                   with a writable tmpfs, then the file is written there. Use
                   ONLY for a
                   dedicated directory whose other files the check does not need
                   (e.g. '/usr/share/qubes/marker-vm', a fake
                   '/usr/libexec/systemcheck/crypt-check'); the tmpfs hides the
                   rest of that directory. Do NOT use it for a file in a shared
                   bin directory -- a tmpfs over '/usr/bin' would hide bash.
      bind_files : iterable of (abs_path, content, is_exec) bound over abs_path a
                   SINGLE FILE at a time (no parent tmpfs), so the rest of the
                   directory is untouched -- use it for a binary in a shared
                   directory such as '/usr/bin/disallowed-test'. Requires abs_path
                   to exist on the host, or its parent to be writable so
                   bubblewrap can create the mount point.

    SkipTest when bubblewrap / user namespaces are unavailable; the
    systemcheck-tests-bwrap runner (--strict-skips) turns that into FATAL unless
    the orchestrator authorized the skip. A sandbox that bubblewrap CAN create but
    fails to set up for this scenario is a test failure (AssertionError from
    _parse_scenario_output: the script never reached its markers).
    """
    if not bwrap_available():
        raise unittest.SkipTest(
            'bubblewrap unavailable or unprivileged user namespaces disabled')

    ## Materialize once: `place` / `bind_files` are each read more than once below
    ## (tmpfs target selection, the subject-overlay guard, fixture/bind creation),
    ## so a one-shot iterable must not be exhausted by the first pass -- else no
    ## fixture is written and the scenario runs against the wrong fs state.
    ## Normalize the destinations so the guard, the mounts, and bwrap all reason
    ## about the same resolved path: a '..' segment cannot slip a fake past the
    ## guard yet still resolve, kernel-side, onto the real subject.
    place = [(_normpath(p), c, x) for p, c, x in place]
    bind_files = [(_normpath(p), c, x) for p, c, x in bind_files]

    tmpfs_dirs = tmpfs_mounts(hide_dirs, [p for p, _c, _x in place])
    ## An overlay onto the subject's own files would run the scenario against a
    ## fake, not the real check: a tmpfs over the subject's dir (e.g. placing a
    ## fake crypt-check into /usr/libexec/systemcheck) EMPTIES what the scenario
    ## sources, and a bind_files dest equal to a sourced file REPLACES it before
    ## `source`. Both return a green that never exercised the subject, so refuse
    ## them by name (normalized, so a '..' segment cannot evade the check).
    subject_sources = [_normpath(s) for s in fragment_sources(check_file)]
    bind_dests = {abs_path for abs_path, _c, _x in bind_files}
    for source in subject_sources:
        for directory in tmpfs_dirs:
            if _is_under(source, directory):
                raise AssertionError(
                    f"isolated scenario would tmpfs {directory!r}, hiding "
                    f"sourced subject {source!r}; set SYSTEMCHECK_REPO / "
                    "HELPER_SCRIPTS_PATH to checkouts")
        if source in bind_dests:
            raise AssertionError(
                f"isolated scenario would bind over sourced subject {source!r}; "
                "bind_files must not replace a subject file (that fakes the check "
                "away and returns a green that never ran it)")
    prefix_lines = []
    for abs_path, content, is_exec in place:
        ## base64 so arbitrary content (shebangs, quotes, newlines) round-trips
        ## through the shell prefix without quoting hazards.
        encoded = base64.b64encode(content.encode()).decode()
        prefix_lines.append(
            f"mkdir -p -- {shlex.quote(os.path.dirname(abs_path))}")
        prefix_lines.append(
            f"printf %s {shlex.quote(encoded)} | base64 -d > {shlex.quote(abs_path)}")
        if is_exec:
            prefix_lines.append(f"chmod 0755 -- {shlex.quote(abs_path)}")

    script = _assemble_scenario_script(check_file, call, env_setup, stubs,
                                       prefix='\n'.join(prefix_lines),
                                       nounset=nounset)
    cmd = ['bwrap', '--die-with-parent',
           '--bind', '/', '/', '--dev', '/dev', '--proc', '/proc']
    for directory in tmpfs_dirs:
        cmd += ['--tmpfs', directory]

    tmp_paths = []
    for abs_path, content, is_exec in bind_files:
        fd, tmp = tempfile.mkstemp(prefix='fake_bind_')
        os.write(fd, content.encode())
        os.close(fd)
        ## These stand in for real system files read-only-bound into the
        ## sandbox, so they must carry the modes the code under test expects.
        os.chmod(tmp, 0o755 if is_exec else 0o644)  # nosec B103
        tmp_paths.append(tmp)
        cmd += ['--ro-bind', tmp, abs_path]

    cmd += ['bash', '-c', script]
    try:
        proc = _run_capture(cmd, timeout=45)
    finally:
        for tmp in tmp_paths:
            try:
                os.unlink(tmp)
            except OSError:
                # the temp file was already removed
                pass
    return _parse_scenario_output(proc)


class SystemcheckTestBase(unittest.TestCase):
    """Base class exposing the resolved source directory + file list."""

    dir: str
    files: list[str]
    preparation: str

    @classmethod
    def setUpClass(cls) -> None:
        cls.dir = systemcheck_dir()
        cls.files = bsh_files()
        cls.preparation = os.path.join(cls.dir, 'preparation.bsh')


class ScenarioTestBase(SystemcheckTestBase):
    """Base for scenario / path tests. Shared by every test_check_scenarios*.py
    file so the check-path helpers live in one place."""

    def check(self, basename: str) -> str:
        """Absolute path of a check_*.bsh fragment by basename."""
        return os.path.join(self.dir, basename)

    def assertCleanRun(self, result) -> None:
        """Fail if the scenario crashed in bash. Without this, a test asserting
        "no records emitted" would pass vacuously when the function actually
        errored out early (undefined command, unbound var, ...) and emitted
        nothing."""
        for marker in ('command not found', 'unbound variable',
                       'syntax error', ': line '):
            self.assertNotIn(
                marker, result.stderr,
                f"bash error during scenario: {result.stderr.strip()!r}")


class LogCheckerHardeningBase(SystemcheckTestBase):
    """Shared harness: SOURCE the real log-checker (source-able, so this defines
    its functions without auto-running or leaking strict-mode), then call the
    function under test, overlaying the absolute paths it reads with a bubblewrap
    tmpfs so the case under test is deterministic on any host (Qubes or CI)."""

    def _log_checker(self) -> str:
        return os.path.join(self.dir, 'log-checker')

    def _wrap(self, cmd: list, tmpfs_dirs: list) -> list:
        """Prefix cmd with a bubblewrap tmpfs overlay for each EXISTING tmpfs_dir.
        A dir absent on the host already yields the 'empty' state, so no overlay
        (and no bwrap) is needed there -- this is what lets the check_service_logs
        tests run plain on a non-Qubes CI container with no /usr/share/qubes."""
        dirs = [d for d in tmpfs_dirs if os.path.isdir(d)]
        if not dirs:
            return cmd
        if not bwrap_available():
            raise unittest.SkipTest(
                'bubblewrap unavailable; cannot isolate ' + ' '.join(dirs))
        prefix = ['bwrap', '--die-with-parent',
                  '--bind', '/', '/', '--dev', '/dev', '--proc', '/proc']
        for directory in dirs:
            prefix += ['--tmpfs', directory]
        return prefix + cmd

    def _run(self, body: str, tmpfs_dirs: list) -> subprocess.CompletedProcess:
        ## Source the source-able script (was_executed is false here -> no
        ## auto-run, no strict leak), then run the caller-supplied body under the
        ## same options the executed script sets, so the functions behave as in
        ## production. Verify source-ability first: an unguarded log-checker would
        ## run the whole tool on `source`, so refuse it rather than run it here.
        _assert_source_able(self._log_checker())
        ## log-checker functions write scratch under ${TMPDIR} (prep_temp_dir sets a
        ## validated 0700 dir in production, keeping journal content off a predictable
        ## path). A body sourced HERE runs without prep_temp_dir, and a CI runner has
        ## no ambient TMPDIR, so the capped journal read nounset-aborts (RC=1, no
        ## output). Give every body a private 0700 TMPDIR by default -- mkdtemp is
        ## 0700, and --bind / / keeps it writable on the bwrap path too. A body may
        ## still set its own TMPDIR to override. Without this default a TMPDIR-using
        ## case passes on a dev host (ambient TMPDIR) yet fails on CI -- the trap that
        ## bit test_log_checker_journal_bound.
        tmpdir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmpdir, ignore_errors=True)
        script = (
            f'source {shlex.quote(self._log_checker())}\n'
            ## Match the executed script's own options so the function runs as in
            ## production (pipefail on -> the grep brace-masks are genuinely
            ## exercised); the source itself did not enable strict (was_executed
            ## is false when sourced).
            'set -o errexit\n'
            'set -o nounset\n'
            'set -o pipefail\n'
            f'export TMPDIR={shlex.quote(tmpdir)}\n'
            f'{body}'
        )
        cmd = self._wrap(['bash', '-c', script], tmpfs_dirs)
        ## stdin=DEVNULL so nothing can block on a terminal; timeout fails a hang
        ## loudly instead of wedging CI.
        return _run_capture(cmd, timeout=30, stdin=subprocess.DEVNULL)

    ## Stub ONLY leaprun -- the privleap client, a genuine external (talks to
    ## privleapd). sanitize-string / stcatn are REAL helper-scripts CLIs on PATH
    ## and br_add is the REAL strings.bsh function (log-checker sources strings.bsh
    ## itself), so the pipeline runs the actual sanitize -> ANSI-strip -> <br>
    ## path, not a reimplementation -- a dropped-sanitization regression is caught.
    ## leaprun is defined AFTER the source so it shadows the real definition. (A
    ## function stub is fine even with the journal-read timeout backstop: the
    ## helper applies 'timeout' only to the REAL external client, never a function
    ## -- the backstop itself is exercised in test_log_checker_journal_bound.)
    @staticmethod
    def _stubs(journal_line: str) -> str:
        return (
            'leaprun() { case "$1" in'
            f" read-journalctl-logs-this-boot) printf '%s\\n' {shlex.quote(journal_line)} ;;"
            ' *) : ;; esac ; }\n'
        )

    def _run_check_service_logs(self, journal_line: str, fixed: list,
                                patterns: list) -> subprocess.CompletedProcess:
        tmp = tempfile.mkdtemp()
        fixed_arr = ' '.join(shlex.quote(item) for item in fixed)
        patterns_arr = ' '.join(shlex.quote(item) for item in patterns)
        body = (
            self._stubs(journal_line)
            + f'TMPDIR={shlex.quote(tmp)}\n'
            + f'journal_ignore_fixed_list=( {fixed_arr} )\n'
            + f'journal_ignore_patterns_list=( {patterns_arr} )\n'
            + 'check_service_logs this_boot\n'
        )
        ## Hide the Qubes marker so the 'virtualbox' auto-append does not make
        ## journal_ignore_patterns_list non-empty on a Qubes host.
        return self._run(body, ['/usr/share/qubes'])

    def _run_prep_temp_dir(self, setup: str = '') -> subprocess.CompletedProcess:
        ## prep_temp_dir hardcodes TMPDIR=/var/cache/systemcheck-log-checker, so
        ## isolate /var/cache with a tmpfs: a clean per-run dir, writable by us.
        body = (
            f'{setup}'
            'if prep_temp_dir ; then echo PREP_OK ; else echo "PREP_FAIL rc=$?" ; fi\n'
        )
        return self._run(body, ['/var/cache'])
