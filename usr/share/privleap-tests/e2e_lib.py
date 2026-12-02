#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

"""
Shared logic for the privleap live-daemon end-to-end harnesses.

The security assertions (A: authorized runs, B: unauthorized never executes,
C: a malformed-frame barrage neither crashes nor corrupts the daemon, D: PAM /
environment injection never reaches a root action) are identical regardless of
HOW the daemon is brought up. Two backends share this code:

  * e2e.py          -- privleapd as a subprocess inside a private mount
                       namespace (no host mutation; needs only sudo).
  * e2e_systemd.py  -- the REAL privleapd.service driven by systemd, for a
                       production-faithful run (real Type=notify env, watchdog,
                       unit sandboxing); it mutates and then restores the live
                       service.

A backend builds the config, optionally plants env-injection bait, brings the
daemon up, and calls run_security_phases() with an ``alive_check`` callable
that reports whether the daemon is still healthy (the meaning of "healthy"
differs per backend, so the check is injected).
"""

import atexit
import os
import random
import shutil
import socket
import subprocess
import tempfile
import sys
import time
from types import ModuleType
from typing import Any, Callable

HERE: str = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

# pylint: disable=wrong-import-position
from pl_testlib import import_privleap  # noqa: E402


## The privleap library module, set by import_target().
pl: ModuleType


def import_target() -> ModuleType:
    """Import the privleap client library and cache it for run_signal()."""

    global pl  # pylint: disable=global-statement
    pl = import_privleap()
    return pl


def disposable_env() -> bool:
    """The run is in an EPHEMERAL, disposable environment (a CI container).

    The private mount namespace + tmpfs exist ONLY to keep a REAL host's
    /run and /etc/privleap untouched. In a throwaway container there is nothing
    to protect, so we skip the namespace -- which is the ONLY part that needs
    CAP_SYS_ADMIN (a --privileged container). Skipping it lets the suite run in
    an ORDINARY, non-privileged container, writing to the container's own real
    (disposable) /run and /etc/privleap.
    """

    return os.environ.get('PRIVLEAP_TEST_DISPOSABLE_ENV') == '1'


def reexec_under_mount_namespace(inside_env_var: str) -> None:
    """Re-exec the calling script as root via sudo, in a private mount namespace
    (unless disposable_env(), where the namespace is skipped), unless already
    inside. ``inside_env_var`` is the marker each backend uses so it does not
    loop. Run from a normal user account."""

    if os.geteuid() == 0:
        ## Validate we were entered via sudo from a normal user BEFORE trusting
        ## the loop marker, so a stale/exported marker cannot let the suite run
        ## directly as root and skip this guard.
        if not os.environ.get('SUDO_USER'):
            print(
                'FATAL: run this from a normal user account, not root, so the '
                'daemon can attribute requests to an unprivileged caller.',
                file=sys.stderr,
            )
            raise SystemExit(2)
        if os.environ.get(inside_env_var) == '1':
            return
    env_args: list[str] = [f"{inside_env_var}=1"]
    if os.environ.get('PRIVLEAP_REPO'):
        env_args.append(f"PRIVLEAP_REPO={os.environ['PRIVLEAP_REPO']}")
    ## sudo reset the env, so the disposable-env marker must be handed across
    ## explicitly -- otherwise the re-exec reverts to mounting a tmpfs.
    if disposable_env():
        env_args.append('PRIVLEAP_TEST_DISPOSABLE_ENV=1')
    ## sudo resets the environment, so anything the run needs on the far side
    ## has to be handed across explicitly. Without this the coverage of
    ## everything past this point -- the daemon, the shim, the actions -- is
    ## silently dropped and reads as untested code.
    for coverage_var in ('COVERAGE_PROCESS_START', 'COVERAGE_RCFILE'):
        if os.environ.get(coverage_var):
            env_args.append(f"{coverage_var}={os.environ[coverage_var]}")
    reexec_prefix: list[str] = (
        ['sudo', '--', 'env']
        if disposable_env()
        else ['sudo', 'unshare', '--mount', '--propagation', 'private', '--', 'env']
    )
    cmd: list[str] = (
        reexec_prefix
        + env_args
        + [sys.executable, os.path.abspath(sys.argv[0])]
        + sys.argv[1:]
    )
    os.execvp('sudo', cmd)


def mount_tmpfs_preserving(path: str, keep: list[str]) -> None:
    """
    Mount a tmpfs over path, keeping the directories in keep visible.

    The env-injection preconditions need a throwaway home, but a checkout
    under test commonly lives inside that home, and a tmpfs over it would
    hide the very tree the run is supposed to exercise. Each kept directory
    is bind-mounted aside first, because once the tmpfs is in place its
    original contents can no longer be reached to bind FROM.
    """

    stash: str = tempfile.mkdtemp(prefix='privleap-keep-', dir='/var/tmp')  # nosec B108 -- mkdtemp makes a unique 0700 dir; /var/tmp chosen for persistence across /tmp cleanup
    saved: list[tuple[str, str]] = []

    def _cleanup_stash() -> None:
        ## The bind mounts are namespace-local and reaped when the mount
        ## namespace exits, but the stash directory itself lives on the shared
        ## host /var/tmp, so remove it. Lazy umount first (the binds may still
        ## be active); everything is best-effort since the namespace teardown
        ## also handles the mounts.
        for aside_path, _ in saved:
            subprocess.run(['umount', '-l', aside_path], check=False)
        shutil.rmtree(stash, ignore_errors=True)

    atexit.register(_cleanup_stash)
    ## Resolved before comparing: commonpath() raises outright on a mix of
    ## absolute and relative paths, and PRIVLEAP_REPO is commonly given
    ## relative.
    path = os.path.realpath(path)
    for index, kept in enumerate(keep):
        if not os.path.isdir(kept):
            continue
        kept = os.path.realpath(kept)
        if os.path.commonpath([kept, path]) != path:
            continue
        aside: str = os.path.join(stash, str(index))
        os.mkdir(aside)
        subprocess.run(['mount', '--bind', kept, aside], check=True)
        saved.append((aside, kept))

    mount_tmpfs(path)

    for aside, kept in saved:
        os.makedirs(kept, exist_ok=True)
        subprocess.run(['mount', '--bind', aside, kept], check=True)


def mount_tmpfs(path: str) -> None:
    if disposable_env():
        ## No namespace here (see disposable_env): use the container's own real,
        ## disposable directory. The daemon owns /run/privleapd (it clears stale
        ## state via cleanup_old_state_dir) and write_config owns conf.d, so just
        ## make sure the mount point exists rather than laying a tmpfs.
        os.makedirs(path, exist_ok=True)
        return
    subprocess.run(['mount', '-t', 'tmpfs', 'tmpfs', path], check=True)


## Resolved once, on the first call. The harness later mounts a tmpfs over the
## calling account's home, and a checkout under that home becomes invisible for
## the rest of the run -- so a later existence check would silently decide the
## checkout is absent. Callers must therefore resolve this BEFORE those mounts,
## which main() does when it prints the banner.
_privleapd_path: str | None = None


def privleapd_path() -> str:
    """
    Locate the privleapd binary (PRIVLEAP_REPO override, else installed).

    Refuses to fall back to the installed package when PRIVLEAP_REPO was set:
    falling back would run a DIFFERENT privleap than the one under test and
    report the result as a pass, which is worse than not running at all.
    """

    global _privleapd_path  # pylint: disable=global-statement
    if _privleapd_path is not None:
        return _privleapd_path

    repo: str | None = os.environ.get('PRIVLEAP_REPO')
    if repo:
        candidate: str = os.path.join(repo, 'usr/bin/privleapd')
        if not os.path.isfile(candidate):
            print(
                f"FATAL: PRIVLEAP_REPO='{repo}' has no usr/bin/privleapd. "
                'Refusing to fall back to the installed package: that would '
                'test different code and report it as a pass.',
                file=sys.stderr,
            )
            raise SystemExit(2)
        _privleapd_path = candidate
    else:
        _privleapd_path = '/usr/bin/privleapd'
    return _privleapd_path


def coverage_enabled() -> bool:
    """True when the caller asked for the daemon's own coverage to be measured."""

    return bool(os.environ.get('COVERAGE_PROCESS_START'))


INSTALLED_SHIM: str = '/usr/libexec/privleap/shim.py'


def bind_repo_shim() -> bool:
    """
    Make the checkout's shim the one privleapd actually runs.

    privleapd executes the shim from a hardcoded absolute path. That is the
    correct choice for a privilege-escalation daemon -- resolving it relative
    to wherever the daemon was loaded from would be a way in -- but it means a
    checkout-based run silently exercises the INSTALLED shim instead of the
    one under test. Bind-mounting inside this run's namespace fixes that
    without weakening the daemon.

    Returns True when a bind was made.
    """

    repo: str | None = os.environ.get('PRIVLEAP_REPO')
    if not repo:
        return False
    candidate: str = os.path.join(repo, 'usr/libexec/privleap/shim.py')
    if not os.path.isfile(candidate):
        print(
            f"FATAL: PRIVLEAP_REPO='{repo}' has no usr/libexec/privleap/"
            'shim.py. Refusing to run the installed shim in its place: that '
            'would test different code and report it as a pass.',
            file=sys.stderr,
        )
        raise SystemExit(2)
    if disposable_env():
        ## No namespace: a bind mount needs CAP_SYS_ADMIN. The container is
        ## disposable, so overwrite the installed shim with the checkout's copy
        ## directly (a real host would never do this; here there is nothing to
        ## protect and the runtime setup already owns that path).
        os.makedirs(os.path.dirname(INSTALLED_SHIM), exist_ok=True)
        shutil.copyfile(candidate, INSTALLED_SHIM)
        ## Root-owned shim executed by privleapd/leaprun AS multiple unprivileged
        ## client accounts, so it must be world readable+executable. It is not
        ## group/other WRITABLE, so 0o755 is the correct shared-executable mode,
        ## not a permissive-write risk.
        os.chmod(INSTALLED_SHIM, 0o755)  # nosec B103 -- shared root-owned executable
        return True
    if not os.path.isfile(INSTALLED_SHIM):
        print(
            f"FATAL: no {INSTALLED_SHIM} to bind over; privleapd would not "
            'find a shim at all.',
            file=sys.stderr,
        )
        raise SystemExit(2)
    subprocess.run(
        ['mount', '--bind', candidate, INSTALLED_SHIM], check=True
    )
    return True


## privleapd reads THREE config directories (hardcoded, no override):
## /usr/lib/privleap/conf.d, /etc/privleap/conf.d, /usr/local/etc/privleap/conf.d.
## The suites control only /etc. In a full dist-ai run a sibling package installs
## its own config into the shared /usr/lib/privleap/conf.d (e.g. systemcheck.conf,
## whose persistent user the file-tree install never created via adduser), and
## privleapd treats a persistent-user-not-found as a fatal parse error and aborts
## the WHOLE initial config load -- so the test daemon never starts. Isolate the
## auxiliary dirs so no foreign config can reach the test daemon.
BASE_CONFDIR: str = '/usr/lib/privleap/conf.d'
LOCAL_CONFDIR: str = '/usr/local/etc/privleap/conf.d'


def _reduce_confdir_to_base(target_dir: str, base_conf_src: str) -> None:
    """Make target_dir hold EXACTLY privleap.conf, copied from base_conf_src
    (root-owned 0644). Removes every other entry. The disposable-env isolation
    path (no mount namespace); unit-testable on any directory. os.chown is
    best-effort so a non-root unit test can exercise the reduction logic; the
    e2e lane runs as root and gets the production ownership."""
    os.makedirs(target_dir, exist_ok=True)
    for name in os.listdir(target_dir):
        victim: str = os.path.join(target_dir, name)
        if os.path.isdir(victim) and not os.path.islink(victim):
            shutil.rmtree(victim)
        else:
            os.unlink(victim)
    dst: str = os.path.join(target_dir, 'privleap.conf')
    shutil.copyfile(base_conf_src, dst)
    try:
        os.chown(dst, 0, 0)
    except PermissionError:
        pass
    ## 0644 root:root is what privleapd's check_secure_file_permissions requires.
    os.chmod(dst, 0o644)  # nosec B103 -- root-owned base config, matches production


def _base_config_source() -> str:
    """The authoritative privleap.conf to expose: the checkout's when
    PRIVLEAP_REPO is set (the suites are checkout-driven), else the installed
    one. FATAL if the checkout lacks it -- running with a different base config
    and reporting a pass is worse than not running."""
    repo: str | None = os.environ.get('PRIVLEAP_REPO')
    if repo:
        candidate: str = os.path.join(repo, 'usr/lib/privleap/conf.d/privleap.conf')
        if not os.path.isfile(candidate):
            print(
                f"FATAL: PRIVLEAP_REPO='{repo}' has no usr/lib/privleap/conf.d/"
                'privleap.conf; cannot isolate the base config dir.',
                file=sys.stderr,
            )
            raise SystemExit(2)
        return candidate
    return os.path.join(BASE_CONFDIR, 'privleap.conf')


def isolate_aux_config_dirs() -> None:
    """Expose ONLY privleap's own privleap.conf from /usr/lib/privleap/conf.d and
    empty /usr/local/etc/privleap/conf.d, so a sibling package's config installed
    there cannot leak into the test daemon. Mirrors bind_repo_shim's
    namespace-vs-disposable split; call AFTER write_config and BEFORE any home
    tmpfs that would hide the checkout."""
    base_src: str = _base_config_source()
    ## Read the base config NOW: a later tmpfs over the mount point (or a home
    ## remount hiding the checkout) must not make the source unreadable.
    with open(base_src, 'rb') as handle:
        base_bytes: bytes = handle.read()

    if disposable_env():
        ## No namespace: the container is disposable and suites run serially, so
        ## reducing the real dirs is safe (a real host would never do this).
        _reduce_confdir_to_base(BASE_CONFDIR, base_src)
        if os.path.isdir(LOCAL_CONFDIR):
            for name in os.listdir(LOCAL_CONFDIR):
                victim: str = os.path.join(LOCAL_CONFDIR, name)
                if os.path.isdir(victim) and not os.path.islink(victim):
                    shutil.rmtree(victim)
                else:
                    os.unlink(victim)
        return

    ## Namespace: lay a fresh tmpfs over each aux dir (confined to this run) and
    ## write only the base config into /usr/lib's shadow.
    os.makedirs(BASE_CONFDIR, exist_ok=True)
    subprocess.run(['mount', '-t', 'tmpfs', 'tmpfs', BASE_CONFDIR], check=True)
    dst: str = os.path.join(BASE_CONFDIR, 'privleap.conf')
    with open(dst, 'wb') as handle:
        handle.write(base_bytes)
    os.chown(dst, 0, 0)
    os.chmod(dst, 0o644)  # nosec B103 -- root-owned base config, matches production
    if os.path.isdir(LOCAL_CONFDIR):
        subprocess.run(['mount', '-t', 'tmpfs', 'tmpfs', LOCAL_CONFDIR], check=True)


def daemon_env() -> dict[str, str]:
    """Environment for the privleapd subprocess: when testing a checkout, give
    the daemon the same module path the in-process client resolved."""

    env: dict[str, str] = dict(os.environ)
    path_parts: list[str] = []
    repo: str | None = os.environ.get('PRIVLEAP_REPO')
    if repo:
        path_parts.append(os.path.join(repo, 'usr/lib/python3/dist-packages'))
    if coverage_enabled():
        ## The daemon and the shim run as root. Without this they byte-compile
        ## the bootstrap below into a root-owned __pycache__ inside the test
        ## tree, which then defeats any later rsync of that tree by a normal
        ## account -- including the one ai-review uses to stage a review.
        env['PYTHONDONTWRITEBYTECODE'] = '1'
        ## Python imports sitecustomize at interpreter start, which is how the
        ## daemon -- and the shim it runs actions through -- join the
        ## measurement. Without it the daemon's own code reads as untested no
        ## matter how thoroughly these suites drive it.
        path_parts.append(os.path.join(HERE, 'coverage-bootstrap'))
    existing: str = env.get('PYTHONPATH', '')
    if existing:
        path_parts.append(existing)
    if path_parts:
        env['PYTHONPATH'] = os.pathsep.join(path_parts)
    return env


## Variables an attacker would love to smuggle into a root action: a code-exec
## hook for non-interactive bash, the dynamic-linker preload, and plain markers.
INJECT_PAMENV: str = 'EVIL_PAMENV'
INJECT_ETCENV: str = 'EVIL_ETCENV'


def config_text(user: str, workdir: str) -> str:
    """The test privleap configuration: the caller may run e2e-allow and
    e2e-rootenv, only root may run e2e-deny; each command leaves a distinct
    trace."""

    allow_sentinel: str = os.path.join(workdir, 'ALLOWED_RAN')
    deny_sentinel: str = os.path.join(workdir, 'DENIED_RAN')
    return f"""[persistent-users]
User={user}

[allowed-users]
User={user}

[action:e2e-allow]
Command=touch {allow_sentinel}
AuthorizedUsers={user}

[action:e2e-deny]
Command=touch {deny_sentinel}
AuthorizedUsers=root

[action:e2e-rootenv]
Command=env
AuthorizedUsers={user}

"""


def write_config(conf_dir: str, user: str, workdir: str) -> None:
    """Write the test config into conf_dir as a root-owned 0644 file."""

    os.makedirs(conf_dir, exist_ok=True)
    ## World-traversable on purpose: privleapd reads this config as a
    ## different user than the one that wrote it.
    os.chmod(conf_dir, 0o755)  # nosec B103
    conf_path: str = os.path.join(conf_dir, 'e2e-test.conf')
    with open(conf_path, 'w', encoding='utf-8') as handle:
        handle.write(config_text(user, workdir))
    os.chown(conf_path, 0, 0)
    ## 0644 root:root is exactly what privleapd's own
    ## check_secure_file_permissions() requires; a stricter mode would not
    ## match production.
    os.chmod(conf_path, 0o644)  # nosec B103


def wait_for_socket(sock_path: str, timeout_s: float = 10.0) -> bool:
    deadline: float = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if os.path.exists(sock_path):
            return True
        time.sleep(0.05)
    return False


def run_action_result(
    user: str, action: str
) -> tuple[list[str], bytes, bytes, int | None]:
    """Drive a real SIGNAL to completion via the genuine client API; return the
    ordered server message-type names, the action's concatenated stdout and
    stderr, and its exit code (None if the action never reported one, e.g.
    UNAUTHORIZED)."""

    names: list[str] = []
    stdout: bytearray = bytearray()
    stderr: bytearray = bytearray()
    exit_code: int | None = None
    session: Any = pl.PrivleapSession(user, is_control_session=False)
    try:
        session.send_msg(pl.PrivleapCommClientSignalMsg(action))
        while True:
            try:
                msg: Any = session.get_msg()
            except (ConnectionAbortedError, OSError, ValueError):
                break
            names.append(msg.name)
            if msg.name == 'RESULT_STDOUT':
                stdout += msg.stdout_bytes
            elif msg.name == 'RESULT_STDERR':
                stderr += msg.stderr_bytes
            elif msg.name == 'RESULT_EXITCODE':
                exit_code = msg.exit_code
                break
            elif msg.name in ('UNAUTHORIZED', 'TRIGGER_ERROR'):
                break
    finally:
        try:
            session.close_session()
        except Exception:  # pylint: disable=broad-exception-caught
            pass
    return names, bytes(stdout), bytes(stderr), exit_code


def run_signal(user: str, action: str) -> tuple[list[str], bytes]:
    """Drive a real SIGNAL to completion; return the ordered server
    message-type names and the action's concatenated stdout. Thin wrapper over
    run_action_result() for callers that only need names + stdout."""

    names, stdout, _stderr, _exit_code = run_action_result(user, action)
    return names, stdout


def fuzz_socket_once(sock_path: str, payload: bytes) -> None:
    """Open a raw connection to the comm socket, dump a malformed frame, and
    close. Errors here are the point of the exercise, not failures."""

    try:
        raw: socket.socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        raw.settimeout(0.5)
        raw.connect(sock_path)
        raw.sendall(payload)
        raw.shutdown(socket.SHUT_WR)
        try:
            raw.recv(256)
        except OSError:
            # socket already torn down; teardown is best-effort
            pass
        raw.close()
    except OSError:
        # socket already torn down; teardown is best-effort
        pass


def fuzz_corpus(rng: random.Random, count: int) -> list[bytes]:
    """A batch of malformed frames for the live barrage."""

    def frame(body: bytes) -> bytes:
        return len(body).to_bytes(4, 'big') + body

    fixed: list[bytes] = [
        b'',
        b'\x00\x00\x00',
        frame(b'SIGNAL'),
        frame(b'SIGNAL 1 '),
        frame(b'SIGNAL 1  x'),
        frame(b'BOGUS 0'),
        frame(b'SIGNAL 1 ac\x1bt'),
        frame(b'ACCESS_CHECK 0 '),
        frame(b'CREATE 1 root'),
        (5000).to_bytes(4, 'big') + b'SIGNAL 1 act',
        (1 << 30).to_bytes(4, 'big') + b'x',
    ]
    out: list[bytes] = list(fixed)
    tokens: list[bytes] = [b'SIGNAL', b'ACCESS_CHECK', b'TERMINATE', b'BOGUS']
    while len(out) < count:
        choice: int = rng.randint(0, 2)
        if choice == 0:
            body_len: int = rng.randint(0, 60)
            out.append(
                rng.randint(0, 1 << 24).to_bytes(4, 'big')
                + bytes(rng.getrandbits(8) for _ in range(body_len))
            )
        elif choice == 1:
            tok: bytes = rng.choice(tokens)
            argc: bytes = bytes([rng.choice(b'0123456789AZ!= \x1b')])
            args: bytes = bytes(
                rng.choice(b'-abcAZ09._ ') for _ in range(rng.randint(0, 12))
            )
            out.append(frame(tok + b' ' + argc + b' ' + args))
        else:
            out.append(frame(bytes(rng.getrandbits(8) for _ in range(
                rng.randint(0, 40)))))
    return out


# pylint: disable=too-many-arguments,too-many-locals,too-many-statements
# pylint: disable=too-many-positional-arguments
def run_security_phases(
    user: str,
    sock_path: str,
    workdir: str,
    planted: set[str],
    bashenv_sentinel: str,
    results: Any,
    alive_check: Callable[[], bool],
    fuzz_count: int = 250,
) -> str:
    """Run the A/B/C/D security phases against an already-running daemon.

    Returns the environment the root action actually received, which
    e2e_systemd uses for its real-systemd environment assertions.

    ``alive_check`` returns True while the daemon is healthy; its meaning is
    backend-specific (subprocess liveness, or systemd active + no restart).
    """

    allow_sentinel: str = os.path.join(workdir, 'ALLOWED_RAN')
    deny_sentinel: str = os.path.join(workdir, 'DENIED_RAN')

    print('== A/B: authorized runs, unauthorized does NOT run ==')
    allow_msgs, _ = run_signal(user, 'e2e-allow')
    results.check('authorized action returns TRIGGER', 'TRIGGER' in allow_msgs)
    results.check(
        'authorized action reports exit code', 'RESULT_EXITCODE' in allow_msgs
    )
    results.check(
        "authorized action's command actually ran",
        os.path.exists(allow_sentinel),
    )

    deny_msgs, _ = run_signal(user, 'e2e-deny')
    results.check(
        'unauthorized action returns UNAUTHORIZED', 'UNAUTHORIZED' in deny_msgs
    )
    results.check(
        'unauthorized action returns no TRIGGER', 'TRIGGER' not in deny_msgs
    )
    results.check(
        "unauthorized action's command did NOT run (anti-ACE)",
        not os.path.exists(deny_sentinel),
    )

    print('== C: malformed-frame barrage must not crash/corrupt daemon ==')
    rng: random.Random = random.Random(1)
    for payload in fuzz_corpus(rng, fuzz_count):
        fuzz_socket_once(sock_path, payload)
        if not alive_check():
            break
    results.check('daemon still alive after fuzz barrage', alive_check())
    results.check(
        'comm socket still present after barrage', os.path.exists(sock_path)
    )

    if os.path.exists(allow_sentinel):
        os.unlink(allow_sentinel)
    post_allow, _ = run_signal(user, 'e2e-allow')
    results.check(
        'authorized action still works after barrage',
        'RESULT_EXITCODE' in post_allow and os.path.exists(allow_sentinel),
    )
    post_deny, _ = run_signal(user, 'e2e-deny')
    results.check(
        'unauthorized action still denied after barrage',
        'UNAUTHORIZED' in post_deny and not os.path.exists(deny_sentinel),
    )

    print('== D: PAM / env injection must not reach a root action ==')
    print(f"   (planted in: {', '.join(sorted(planted)) or 'nothing'})")
    env_msgs, env_out = run_signal(user, 'e2e-rootenv')
    env_text: str = env_out.decode('utf-8', errors='replace')
    results.check(
        'root action ran and returned its environment',
        'RESULT_EXITCODE' in env_msgs and 'USER=root' in env_text,
    )
    for marker in (INJECT_PAMENV, INJECT_ETCENV, 'LD_PRELOAD', 'BASH_ENV'):
        present: bool = any(
            line.split('=', 1)[0] == marker for line in env_text.splitlines()
        )
        results.check(
            f"injected '{marker}' absent from root action env", not present
        )
    results.check(
        'attacker BASH_ENV hook was NOT sourced by the action',
        not os.path.exists(bashenv_sentinel),
    )
    env_keys: list[str] = sorted(
        {
            line.split('=', 1)[0]
            for line in env_text.splitlines()
            if '=' in line
        }
    )
    print(f"   root action received env keys: {', '.join(env_keys)}")
    return env_text
