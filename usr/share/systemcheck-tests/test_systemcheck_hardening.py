#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Regression: systemcheck's W^X self-confinement -- the hardening self-check, the
single-source hardening drop-in, and the re-exec skip logic.

The interactive 'systemcheck' launcher re-execs into a transient hardened
'systemd --user' scope named systemcheck-run-<pid>; both it and the autostart unit
systemcheck-autostart.service inherit ONE hardening source -- the dash-prefix
drop-in systemcheck-.service.d/hardening.conf, which systemd merges into every
systemcheck-*.service. So a manually started run is sandboxed like the autostart
one from the same policy, with no second copy to drift. It is best-effort: a run
that could not be confined (no reachable user manager) continues UNCONFINED, and
check_systemcheck_hardening reports that honestly instead of passing silently.

NoNewPrivileges is deliberately NOT part of the policy: it makes the kernel deny
the AppArmor profile's helper transitions (man Px, pw-play Ux). W^X comes from
the seccomp directives (MemoryDenyWriteExecute + SystemCallFilter -> Seccomp: 2),
so the self-check keys on Seccomp, not no_new_privs.

Locked here:
  * check_systemcheck_hardening: OK (no warning) when a seccomp filter is active
    (Seccomp: 2); a WARNING when not (Seccomp: 0) -- via the SYSTEMCHECK_PROC_STATUS
    test seam.
  * SINGLE SOURCE: the hardening lives ONLY in the drop-in; the launcher carries
    NO --property hardening and names its transient unit with the systemcheck-run-
    prefix so the drop-in merges in. One policy, inherited by both entries, so
    there is nothing to keep in sync.
  * the re-exec SKIP guards: the launcher does NOT re-confine (no exec loop)
    when already confined / the autostart service (SYSTEMCHECK_HARDENED=true), or
    opted out (SYSTEMCHECK_CONFINE=false).
  * FS-view confinement: ProtectSystem=full + ProtectHome=read-only, with
    ReadWritePaths=%t re-granting ONLY the per-user runtime dir (/run/user/<uid>)
    that the spool + flock self-lock write under; no BindPaths, no broader
    carve-out. The drop-in is read as flat KEY=value lines; a line continuation
    (which could hide the [Service] header) is REFUSED rather than emulated, and
    the merged-config ground truth is `systemctl --user show`.
"""

import os
import re
import shlex
import subprocess
import tempfile
import unittest
import unittest.mock

from systemcheck_testlib import (
    ScenarioTestBase,
    applicable_dropin_confs,
    run_check_scenario,
    systemcheck_dir,
)


def _repo_root() -> str:
    ## systemcheck_dir() is <root>/usr/libexec/systemcheck.
    return os.path.dirname(os.path.dirname(os.path.dirname(systemcheck_dir())))


def _launcher_path() -> str:
    return os.path.join(_repo_root(), 'usr', 'bin', 'systemcheck')


def _autostart_unit_path() -> str:
    ## Renamed WITH a dash so the dash-prefix drop-in systemcheck-.service.d/ matches it.
    return os.path.join(_repo_root(), 'usr', 'lib', 'systemd', 'user',
                        'systemcheck-autostart.service')


def _dropin_path() -> str:
    ## The SINGLE hardening source: systemd merges this dash-prefix drop-in into every
    ## systemcheck-*.service (the autostart unit AND the transient systemcheck-run-<pid>).
    return os.path.join(_repo_root(), 'usr', 'lib', 'systemd', 'user',
                        'systemcheck-.service.d', 'hardening.conf')


def _apparmor_path() -> str:
    return os.path.join(_repo_root(), 'etc', 'apparmor.d', 'usr.bin.systemcheck')


def _apparmor_rule_lines() -> list:
    """Non-comment, non-blank rule lines of the shipped AppArmor profile."""
    with open(_apparmor_path(), encoding='utf-8') as fh:
        out = []
        for raw in fh:
            line = raw.strip()
            if line and not line.startswith('#'):
                out.append(line)
        return out


## systemd [Service] keys that are NOT hardening (lifecycle/metadata). The drop-in
## holds only hardening, but keeping this set makes the reader robust if a lifecycle
## key ever shares the file; every other [Service] directive is a hardening property.
_NON_HARDENING_KEYS = {'Type', 'ExecStart', 'RemainAfterExit',
                       'SuccessExitStatus', 'Description',
                       'Environment', 'IgnoreSIGPIPE'}


def _dropin_lines() -> list:
    """Physical lines of the shipped hardening drop-in, newline-stripped. utf-8-sig so
    a leading BOM is stripped like systemd does (else a BOM before [Service] would hide
    the header and make the section scan skip it)."""
    with open(_dropin_path(), encoding='utf-8-sig') as fh:
        return [raw.rstrip('\n') for raw in fh]


def _autostart_lines() -> list:
    """Physical lines of the shipped autostart unit, newline-stripped. utf-8-sig for
    the same leading-BOM reason as _dropin_lines (a BOM before [Service] would hide the
    header); every caller refuses a residual mid-file BOM via _residual_bom_lines."""
    with open(_autostart_unit_path(), encoding='utf-8-sig') as fh:
        return [raw.rstrip('\n') for raw in fh]


def _line_continuations(lines: list) -> list:
    """Physical lines ending in an ODD number of backslashes -- a systemd line
    continuation. This guard deliberately does NOT emulate systemd's continuation
    grammar (comment-line skipping across a join, backslash->space, leading-
    whitespace trimming): reproducing it faithfully is the reinvent-a-parser trap,
    and getting it wrong is itself a false-green (a '\\' on a [Unit] value can hide
    the [Service] header, making an UNCONFINED drop-in look confined). So the guard
    REFUSES a drop-in that uses continuation (FsViewConfinement.test_dropin_is_flat
    fails loud) and points at the effective-config ground truth,
    `systemctl --user show systemcheck-autostart.service -p ...` (it needs a live
    --user manager this strict no-skip CI suite cannot assume, hence the file check).
    The shipped drop-in is flat KEY=value lines, so this never fires in practice."""
    return [ln for ln in lines if (len(ln) - len(ln.rstrip('\\'))) % 2 == 1]


def _residual_bom_lines(lines: list) -> list:
    """Lines still containing a U+FEFF BOM after decode. utf-8-sig strips only a
    FILE-leading BOM, but systemd 257 strips a BOM at the start of ANY line, so a
    `<BOM>ExecStartPost=+...` or `<BOM>[Service]` line reads as an unknown key / a
    non-header to this flat scan while systemd honors it -- a fail-closed vector (a
    privileged Exec* or a hidden [Service] header slips the guard). Refuse it loud
    (like _line_continuations) rather than emulate systemd's per-line BOM stripping;
    the shipped units carry no BOM, so this never fires."""
    return [ln for ln in lines if '\ufeff' in ln]


## systemd ExecStart prefix chars (a leading run before the command path). ONLY '+'
## voids the namespacing/sandboxing: it runs the command fully privileged with
## ProtectSystem/ProtectHome/seccomp/... all skipped (systemd reports ExecStartEx
## flags=privileged). '!' (flags=no-setuid) and '!!' (flags=ambient) skip ONLY the
## uid/gid/supplementary-group change -- every sandboxing option STILL applies -- so
## they do NOT void the drop-in hardening. '@' (argv0 override), '-' (ignore failure),
## ':' (no env-var substitution) are likewise benign. Verified against
## `systemctl --user show -p ExecStartEx` on systemd 257: only '+' yields privileged.
## So only '+' is a bypass; '!'/'!!' stay in the prefix-char set (a '+' AFTER them is
## still caught, e.g. '!+/foo') but are not themselves bypasses -- flagging them was a
## false positive that would fail a legitimately-sandboxed '!' command.
_EXEC_PREFIX_CHARS = set('@-:+!')
_BYPASS_PREFIX_CHARS = set('+')


## Every command directive that carries an ExecStart-style privilege prefix. A '+' on
## ANY of these -- not just ExecStart -- voids THAT command's sandbox, so all are
## scanned (an ExecStartPre=+... in the drop-in would run privileged too).
_EXEC_KEYS = frozenset({
    'ExecStart', 'ExecStartPre', 'ExecStartPost',
    'ExecCondition', 'ExecReload', 'ExecStop', 'ExecStopPost',
})


def _code_only(text: str) -> str:
    """Drop full-line comments (first non-whitespace char # or ;) so a
    commented-out command cannot spoof a presence / absence / order regex run
    over the text. Mirrors the comment-skipping in _hardening_directives /
    _exec_directives. An inline trailing comment on a real command line is kept."""
    return '\n'.join(
        line for line in text.split('\n')
        if line.strip() and not line.lstrip().startswith(('#', ';')))


def _exec_directives(lines: list) -> list:
    """[(key, value)] for every Exec* command directive under [Service] (flat read,
    same grammar as _hardening_directives: skip '#'/';' comment lines, strip around
    the first '=')."""
    out = []
    in_service = False
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith('#') or line.startswith(';'):
            continue
        if line.startswith('['):
            in_service = line == '[Service]'
            continue
        if not in_service or '=' not in line:
            continue
        key, val = line.split('=', 1)
        if key.strip() in _EXEC_KEYS:
            out.append((key.strip(), val.strip()))
    return out


def _exec_start_values(lines: list) -> list:
    """Every ExecStart= value under [Service]."""
    return [val for key, val in _exec_directives(lines) if key == 'ExecStart']


def _unclassifiable_exec_shape(value):
    """A one-line reason iff VALUE uses a shape the flat prefix scan cannot classify
    correctly, else None. systemd applies the '+' privilege prefix AFTER unquoting the
    executable, across a ';' command separator, and across a '\\'-continuation, and an
    empty 'ExecStart=' RESETS the command list -- all verified on systemd 257 via
    `systemctl --user show -p ExecStartEx` (`"+x"`, `; +x` and a continuation each
    report flags=privileged; an empty reset makes systemd refuse the unit). Reproducing
    that grammar is the reinvent-a-parser trap, so instead REFUSE such a value loud --
    the same way test_dropin_is_flat refuses a continuation -- and point at the
    ExecStartEx ground truth. The shipped units are plain KEY=command, so this never
    fires in practice. (Continuation is a FILE-level shape, caught by _line_continuations
    before this per-value check.)"""
    if value == '':
        return 'empty value -- an ExecStart= reset clears the command list'
    if value[0] in '"\'':
        return 'quoted executable -- a quoted "+..." is still applied privileged'
    if ';' in value:
        return "';' command separator -- a '+' on a following command is still privileged"
    return None


def _bypass_prefix(value: str) -> set:
    """The sandbox-bypass prefix chars ('+' only) in the leading prefix run of an
    ExecStart value. Scans the leading run of known prefix chars (@ - : + !) and stops
    at the first non-prefix char (the command), so a '+' anywhere in the run (e.g.
    '!+/foo') is caught. '!'/'!!' are prefix chars but not bypasses, so they yield
    set(). Not a parser -- a leading-char scan of a fixed set."""
    found = set()
    for char in value:
        if char not in _EXEC_PREFIX_CHARS:
            break
        if char in _BYPASS_PREFIX_CHARS:
            found.add(char)
    return found


def _hardening_directives(lines: list) -> dict:
    """{key: [values]} for every [Service] directive that is not lifecycle/
    metadata. Per-key LIST (not last-write-wins): systemd directives repeat with
    append semantics (two SystemCallFilter= lines), and a dict would hide
    divergence in an earlier occurrence. Flat-line reading matching systemd: skip
    a line whose first non-whitespace char is '#' or ';', and strip whitespace
    around the KEY=VALUE '=' (the continuation case this does not join is refused
    by test_dropin_is_flat)."""
    out: dict = {}
    in_service = False
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith('#') or line.startswith(';'):
            continue
        if line.startswith('['):
            in_service = line == '[Service]'
            continue
        if not in_service or '=' not in line:
            continue
        key, val = line.split('=', 1)
        if key.strip() not in _NON_HARDENING_KEYS:
            out.setdefault(key.strip(), []).append(val.strip())
    return out


class SystemcheckHardeningSelfCheck(ScenarioTestBase):
    FILE = 'check_systemcheck_hardening.bsh'
    CALL = 'check_systemcheck_hardening'

    def _run_with_seccomp(self, seccomp_value: str):
        ## Feed the check a fixture /proc/self/status via the test-only
        ## SYSTEMCHECK_PROC_STATUS seam, so both regimes run without needing a
        ## real seccomp filter installed in the test process.
        fd, path = tempfile.mkstemp(suffix='.status')
        with os.fdopen(fd, 'w', encoding='utf-8') as fh:
            fh.write('Name:\tsystemcheck\nSeccomp:\t%s\n' % seccomp_value)
        try:
            return run_check_scenario(
                self.check(self.FILE), self.CALL,
                env_setup='verbose=1\nSYSTEMCHECK_PROC_STATUS=%s' % shlex.quote(path))
        finally:
            os.unlink(path)

    def test_confined_seccomp2_reports_ok_no_warning(self) -> None:
        r = self._run_with_seccomp('2')
        self.assertCleanRun(r)
        self.assertFalse(
            r.has_severity('warning'),
            'a confined run (Seccomp: 2) must not warn: %r' % r.joined())
        self.assertIn('seccomp filter is active', r.joined())

    def test_unconfined_seccomp0_warns_not_silent(self) -> None:
        r = self._run_with_seccomp('0')
        self.assertCleanRun(r)
        self.assertTrue(
            r.has_severity('warning'),
            'an unconfined run (Seccomp: 0) must warn, not pass silently: %r'
            % r.joined())
        ## Name the condition, not a stale token: the single unconfined branch
        ## says "no seccomp sandbox active" (same wording whether Seccomp:0 or no
        ## user manager was reachable).
        self.assertIn('no seccomp sandbox active', r.joined())


class LauncherSingleSource(unittest.TestCase):
    """The hardening is expressed ONCE (the drop-in), so this replaces the old
    drift guard: there is nothing to keep in sync. Instead, pin that the launcher
    RELIES on the drop-in rather than re-specifying -- it must carry NO --property
    hardening of its own and must name its transient unit with the systemcheck-run-
    prefix, which is what makes systemd merge the shared drop-in into it."""

    def _launcher_text(self) -> str:
        """The launcher's CODE text -- full-line comments stripped (see
        _code_only) so a commented-out command cannot spoof the presence /
        absence / order regexes run over it (mirrors _hardening_directives)."""
        with open(_launcher_path(), encoding='utf-8') as fh:
            return _code_only(fh.read())

    def test_launcher_carries_no_property_hardening(self) -> None:
        ## A systemd-run property line would be a SECOND copy of the policy -- the
        ## exact drift the single-source drop-in removes. None may exist, in ANY of
        ## systemd-run's property spellings: the long --property (with '=' or a
        ## space) AND its short alias -p, each optionally quoted. Matching only
        ## --property= missed `-p Key=` and `--property Key=` (grok #4).
        props = re.findall(
            r'(?:--property|-p)(?:=|\s+)["\']?([A-Za-z]+)=', self._launcher_text())
        self.assertEqual(
            props, [],
            'launcher re-specifies hardening via a systemd-run property (%r); the '
            'drop-in is the single source -- drop these and rely on the '
            'systemcheck-run-<pid>.service unit name' % props)

    def test_launcher_names_prefixed_transient_service_unit(self) -> None:
        ## The transient unit must be named systemcheck-run-<pid>.SERVICE so the
        ## dash-prefix drop-in systemcheck-.service.d/ merges into it -- that IS how
        ## it gets hardened now (no property lines). Two ways it could silently run
        ## UNCONFINED, both pinned here:
        ##  - an unprefixed / non-.service unit name: the .service.d drop-in would
        ##    not match it;
        ##  - systemd-run --scope: a transient SCOPE loads .scope.d drop-ins, never
        ##    the .service.d one (grok #5), so --scope must be absent.
        text = self._launcher_text()
        self.assertRegex(
            text,
            r'--unit=["\']?systemcheck-run-[^"\'\s]*\.service\b',
            'launcher does not name its transient unit systemcheck-run-<pid>.service;'
            ' the shared .service.d hardening drop-in would NOT merge into an '
            'unprefixed or non-.service unit')
        self.assertNotRegex(
            text, r'(?<!\S)--scope(?!\S)',
            'launcher uses systemd-run --scope; a transient scope loads .scope.d '
            'drop-ins, not systemcheck-.service.d -- the run would be UNCONFINED')

    def test_launcher_clears_stale_transient_unit_before_run(self) -> None:
        ## A systemd-run client killed mid-run leaves a 'failed' transient
        ## systemcheck-run-<pid>.service; a later run that REUSES that pid then hits
        ## 'unit already exists' and runs NO checks -- a SILENT skip (no error, no
        ## output). The launcher must reset-failed the same-named unit BEFORE the
        ## systemd-run so the collision self-heals; a reset AFTER the run cannot clear
        ## the stale unit before the colliding start. Pin both the clear AND its order.
        text = self._launcher_text()
        reset = re.search(
            r'systemctl\s+--user\s+reset-failed\s+'
            r'["\']?systemcheck-run-\$\$\.service',
            text)
        self.assertIsNotNone(
            reset,
            'launcher does not reset-failed the stale transient '
            'systemcheck-run-<pid>.service; a lingering failed unit from a killed '
            'client + pid reuse yields "unit already exists" and NO checks run')
        unit_arg = re.search(
            r'--unit=["\']?systemcheck-run-\$\$\.service', text)
        self.assertIsNotNone(
            unit_arg, 'launcher has no systemd-run --unit=systemcheck-run-<pid>')
        ## assertIsNotNone above already fails the test if either is None; narrow
        ## for mypy (assertIsNotNone is not a type guard) before .start().
        assert reset is not None and unit_arg is not None
        self.assertLess(
            reset.start(), unit_arg.start(),
            'reset-failed must PRECEDE the systemd-run --unit invocation; a reset '
            'after the run cannot clear the stale unit before the colliding start')

    def test_launcher_text_strips_commented_commands(self) -> None:
        ## Guards the spoofable checks above: _launcher_text must hand them CODE
        ## only, so a launcher that COMMENTED OUT its reset-failed / --unit /
        ## --scope reads as ABSENT, not present. Point the launcher at a fixture
        ## whose live commands are all commented; none may survive into the text,
        ## while a real command line (even with an inline comment) is kept.
        raw = ('#!/bin/bash\n'
               '  ## systemctl --user reset-failed systemcheck-run-$$.service\n'
               '  # systemd-run --unit=systemcheck-run-$$.service --scope\n'
               'echo real  ## inline comment kept\n')
        with tempfile.NamedTemporaryFile(
                'w', suffix='.sh', delete=False, encoding='utf-8') as fh:
            fh.write(raw)
            fixture = fh.name
        self.addCleanup(os.unlink, fixture)
        with unittest.mock.patch('{}._launcher_path'.format(__name__),
                        return_value=fixture):
            text = self._launcher_text()
        self.assertIn('echo real', text)
        self.assertNotIn('reset-failed', text)
        self.assertNotIn('--unit=', text)
        self.assertNotIn('--scope', text)


class AppArmorSpoolPath(unittest.TestCase):
    """The AppArmor profile must grant the msgcollector spool at its CURRENT
    location /run/user/<uid>/msgcollector. systemcheck execs the msgcollector
    client under its OWN profile (rix), so a profile missing the grant DENIES
    (EACCES) every spool write -- a silent autostart break independent of the
    systemd FS confinement. The grant is the shared fragment
    <abstractions/msgcollector-spool> shipped by the msgcollector package (single
    source of truth), which systemcheck includes -- NOT a per-profile inline copy
    that would drift. Static text-scan (no live AppArmor needed), the non-bwrap
    suite's model for profile checks."""

    def test_spool_abstraction_included(self) -> None:
        rules = _apparmor_rule_lines()
        ## Anchor at EOL: unanchored, re.match would pass
        ## 'include <abstractions/msgcollector-spool>/' and '... GARBAGE', both of
        ## which apparmor_parser REJECTS (profile fails to load -> no spool grant) --
        ## a false green on a broken profile.
        included = [r for r in rules
                    if re.match(r'include\s+<abstractions/msgcollector-spool>\s*$', r)]
        self.assertTrue(
            included,
            'AppArmor profile does not include <abstractions/msgcollector-spool>; '
            'the confined msgcollector client cannot write the spool '
            '/run/user/<uid>/msgcollector:\n%r' % (_apparmor_path(),))


class AppArmorFlockPath(unittest.TestCase):
    """The AppArmor profile must grant the flock self-lock dir at its CURRENT
    location /run/user/<uid>/flocker-temp-folder (lockfile.sh). A confined
    systemcheck re-execs itself under flock, so a profile missing this grant would
    DENY the lock and silently disable single-instance protection. The lock files
    need the 'k' (lock) permission specifically. Static text-scan, the non-bwrap
    suite's model."""

    def test_flock_dir_rules_present(self) -> None:
        rules = _apparmor_rule_lines()
        dir_rule = [r for r in rules
                    if re.match(r'owner\s+/run/user/\*/flocker-temp-folder/\s+'
                                r'[a-z]*w[a-z]*\s*,\s*$', r)]
        lock_rule = [r for r in rules
                     if re.match(r'owner\s+/run/user/\*/flocker-temp-folder/\*\s+'
                                 r'[a-z]*k[a-z]*\s*,\s*$', r)]
        self.assertTrue(
            dir_rule,
            'AppArmor profile lacks a writable owner rule for the flock dir '
            '/run/user/<uid>/flocker-temp-folder; the confined self-lock cannot '
            'create its lock files:\n%r' % (_apparmor_path(),))
        self.assertTrue(
            lock_rule,
            "AppArmor profile lacks the 'k' (lock) permission on "
            '/run/user/<uid>/flocker-temp-folder/*; flock() on the lock file would '
            'be DENIED:\n%r' % (_apparmor_path(),))


class FsViewConfinement(unittest.TestCase):
    """The single-source hardening drop-in must confine the FS view: /usr /boot /etc
    read-only (ProtectSystem=full) and /home + /run/user read-only
    (ProtectHome=read-only), with ReadWritePaths=%t re-granting ONLY the per-user
    runtime dir (/run/user/<uid>) that the flock self-lock
    (${XDG_RUNTIME_DIR}/flocker-temp-folder) and the msgcollector spool
    (${XDG_RUNTIME_DIR}/msgcollector) write under -- the AppArmor profile still
    confines which subpaths. This pins the VALUES in the one source, so a future
    edit cannot silently drop a protection or widen the carve-out beyond %t."""

    @staticmethod
    def _directives() -> dict:
        ## Flat-line read of the single-source drop-in (no continuation -- asserted
        ## by test_dropin_is_flat), then its [Service] hardening keys.
        return _hardening_directives(_dropin_lines())

    def test_system_tree_read_only(self) -> None:
        ## full: /usr /boot /etc read-only (integrity); /run /tmp /var stay writable,
        ## so the TEMP_DIR mktemp needs no carve-out. The /run/user spool + flock
        ## writes ARE re-granted by ReadWritePaths=%t (ProtectHome makes /run/user
        ## read-only) -- see test_runtime_dir_carveout_is_exactly_percent_t.
        self.assertEqual(
            self._directives().get('ProtectSystem'), ['full'],
            'ProtectSystem=full makes the integrity-critical tree read-only')

    def test_home_and_runtime_dir_read_only(self) -> None:
        ## read-only (NOT tmpfs/yes): check_logs READS ~/.msgcollector + ~/.cache/tb;
        ## hiding $HOME would make those existence tests false-report "absent".
        self.assertEqual(
            self._directives().get('ProtectHome'), ['read-only'])

    def test_no_runtime_dir_carveout(self) -> None:
        ## ProtectHome=read-only makes /run/user read-only; the spool + flock writes
        ## there are re-granted via ReadWritePaths=%t, NOT a RuntimeDirectory carve-out
        ## (which would create/own a NEW %t subdir and change the lifecycle). Assert no
        ## RuntimeDirectory is set.
        self.assertIsNone(
            self._directives().get('RuntimeDirectory'),
            'RuntimeDirectory carve-out is obsolete: /run/user is re-granted via '
            'ReadWritePaths=%t, not a RuntimeDirectory subdir')
        self.assertIsNone(
            self._directives().get('RuntimeDirectoryPreserve'),
            'RuntimeDirectoryPreserve is obsolete with no RuntimeDirectory carve-out')

    def test_dropin_is_flat(self) -> None:
        ## The file-based guard reads flat KEY=value lines; it does NOT emulate
        ## systemd's line-continuation grammar (a '\' hiding [Service] is a
        ## false-green vector, and a wrong emulation is one too). Refuse a
        ## continued drop-in here -- fail loud -- rather than mis-read it; validate
        ## such a file via `systemctl --user show`.
        cont = _line_continuations(_dropin_lines())
        self.assertEqual(
            cont, [],
            'the hardening drop-in uses line continuation this guard does not '
            'emulate (%r); un-wrap it or validate via `systemctl --user show`'
            % cont)
        ## Same fail-closed reason: a mid-file BOM systemd strips (honoring the line)
        ## would hide a [Service] header or a hardening key from this flat read.
        bom = _residual_bom_lines(_dropin_lines())
        self.assertEqual(
            bom, [],
            'the hardening drop-in has a U+FEFF BOM mid-file this flat guard does not '
            'strip (%r); remove it or validate via `systemctl --user show`' % bom)

    def test_runtime_dir_carveout_is_exactly_percent_t(self) -> None:
        ## ProtectHome=read-only makes /run/user read-only, so the spool + flock
        ## self-lock writes need it re-granted: ReadWritePaths=%t (the per-user
        ## runtime dir /run/user/<uid>). It must be EXACTLY %t -- a broader entry
        ## (e.g. /usr, /etc, or a bare /run) would bind the integrity tree back
        ## writable and defeat ProtectSystem=full (systemd applies the longer path
        ## LAST, so it wins). BindPaths must be absent for the same reason (a
        ## writable bind of the read-only tree).
        h = self._directives()
        self.assertEqual(
            h.get('ReadWritePaths'), ['%t'],
            'ReadWritePaths must be exactly %%t (the per-user runtime dir); a broader '
            'carve-out defeats ProtectSystem=full: %r' % (h.get('ReadWritePaths'),))
        binds = [v for v in h.get('BindPaths', []) if v.strip()]
        self.assertEqual(
            binds, [],
            'BindPaths carves the ProtectSystem=full tree back writable: %r' % (binds,))

    def test_dropin_is_the_only_hardening_source(self) -> None:
        ## Single-source invariant: the ONLY drop-in systemd merges into ANY of
        ## systemcheck's confinement units is systemcheck-.service.d/hardening.conf.
        ## Enumerate EVERY applicable drop-in (the service.d catch-all, the exact
        ## <unit>.d, and every dash-prefix template) for BOTH the autostart unit AND
        ## a representative transient systemcheck-run-<pid>.service, and assert the
        ## set is exactly {hardening.conf}. This closes the masking/clearing vectors
        ## a narrow single-dir glob missed: a more-specific systemcheck-autostart.
        ## service.d or systemcheck-run-.service.d (basename-masks the shared file),
        ## or a top-level service.d carrying SystemCallFilter= (clears it) -- systemd
        ## WOULD apply any of them, so any such dir must fail HERE. Merged ground
        ## truth stays `systemctl --user show systemcheck-autostart.service`.
        user_dir = os.path.dirname(_autostart_unit_path())
        confs = set(applicable_dropin_confs(user_dir, 'systemcheck-autostart.service'))
        confs |= set(applicable_dropin_confs(user_dir, 'systemcheck-run-0.service'))
        self.assertEqual(
            sorted(confs), [_dropin_path()],
            'expected the single drop-in %r to be the ONLY hardening source systemd '
            'merges into systemcheck-autostart.service or systemcheck-run-<pid>.'
            'service; found %r -- a second/overriding drop-in dir (basename-mask or '
            'a service.d clear) defeats the single source'
            % (_dropin_path(), sorted(confs)))
        ## The autostart UNIT body itself carries NO inline [Service] hardening -- a
        ## second copy would be the exact drift the drop-in removes.
        unit_lines = _autostart_lines()
        ## utf-8-sig stripped any file-leading BOM (so [Service] is recognized); refuse
        ## a residual mid-file BOM that would still hide the header or an inline key from
        ## this flat read while systemd strips it -- the same fail-closed vector as
        ## test_dropin_is_flat, which would otherwise read inline hardening as absent.
        bom = _residual_bom_lines(unit_lines)
        self.assertEqual(
            bom, [],
            'the autostart unit has a U+FEFF BOM mid-file this flat read does not strip '
            '(%r); remove it or validate via `systemctl --user show`' % bom)
        inline = _hardening_directives(unit_lines)
        self.assertEqual(
            inline, {},
            'the autostart unit carries inline [Service] hardening (%r); it must live '
            'ONLY in the drop-in (single source), not be duplicated here' % inline)


class DropinTemplateMatching(unittest.TestCase):
    """applicable_dropin_confs must match systemd's dash-prefix template rule:
    systemd derives a drop-in dir by truncating the unit name at an EXISTING dash,
    never by appending one. Hermetic (a tmp user dir), so it guards the matcher
    itself independent of the shipped units."""

    @staticmethod
    def _mk(user_dir: str, dirname: str) -> str:
        d = os.path.join(user_dir, dirname)
        os.mkdir(d)
        conf = os.path.join(d, 'z.conf')
        with open(conf, 'w', encoding='utf-8') as fh:
            fh.write('[Service]\n')
        return conf

    def test_dash_template_matches_only_on_a_real_dash_boundary(self) -> None:
        with tempfile.TemporaryDirectory() as user_dir:
            catch = self._mk(user_dir, 'service.d')
            tmpl = self._mk(user_dir, 'updatecheck-.service.d')

            ## A name WITHOUT a dash before the suffix must NOT match the dash
            ## template -- the regression: (stem + '-').startswith(prefix) wrongly
            ## accepted updatecheck.service <- updatecheck-.service.d.
            self.assertEqual(
                sorted(applicable_dropin_confs(user_dir, 'updatecheck.service')),
                sorted([catch]),
                'updatecheck.service must match only the service.d catch-all, '
                'never the updatecheck-.service.d template')

            ## A name truncating at a REAL dash to the template prefix DOES match.
            self.assertEqual(
                sorted(applicable_dropin_confs(
                    user_dir, 'updatecheck-daemon.service')),
                sorted([catch, tmpl]),
                'updatecheck-daemon.service must match the updatecheck-.service.d '
                'template (truncation at its dash)')


class ServiceUnitParseRobustness(unittest.TestCase):
    """The reader must match systemd on the flat shipped shape AND refuse the one
    construct it does not emulate (line continuation). Regression for the
    false-green paths grok/agy flagged: a '\' hiding [Service], a '#'/';' comment
    counted as a directive, and whitespace around '='."""

    def test_line_continuation_is_detected(self) -> None:
        ## A '\'-continued line (here a [Unit] value that would swallow the
        ## [Service] header) is FLAGGED so test_dropin_is_flat fails loud --
        ## the guard refuses it rather than mis-emulate systemd's join.
        cont = _line_continuations(
            '[Unit]\nDescription=p \\\n[Service]\nProtectSystem=full'.split('\n'))
        self.assertTrue(cont, 'a trailing-backslash continuation must be detected')

    def test_comment_lines_not_counted(self) -> None:
        ## '#' and ';' comments (systemd skips either, leading whitespace and all)
        ## must not be parsed as directives -- a naive '=' split made '; Key=val'
        ## a bogus key.
        h = _hardening_directives(
            '[Service]\n  ; ProtectSystem=full\n  # ProtectHome=yes'.split('\n'))
        self.assertEqual(h, {}, h)

    def test_whitespace_around_equals_stripped(self) -> None:
        ## systemd strips around '='; 'ProtectSystem = full' is ProtectSystem,
        ## not 'ProtectSystem ' -> a key the asserts would never match.
        h = _hardening_directives('[Service]\nProtectSystem = full'.split('\n'))
        self.assertEqual(h.get('ProtectSystem'), ['full'], h)

    def test_flat_directives_captured(self) -> None:
        ## the shipped flat shape: keys collected, carve-out visible for rejection.
        h = _hardening_directives(
            '[Service]\nProtectSystem=full\nReadWritePaths=/usr/bin'.split('\n'))
        self.assertEqual(h.get('ProtectSystem'), ['full'], h)
        self.assertEqual(h.get('ReadWritePaths'), ['/usr/bin'], h)

    def test_leading_bom_does_not_hide_service_header(self) -> None:
        ## Same '[Service]-hiding' class as the continuation case: the single-source
        ## check (test_dropin_is_the_only_hardening_source) once read the autostart unit
        ## as plain utf-8, so a file-leading BOM left '\ufeff[Service]' unmatched (U+FEFF
        ## is not Python whitespace, so .strip() keeps it) -- inline [Service] hardening
        ## read as ABSENT (false-green) while systemd strips the BOM and honors it. The
        ## shared _autostart_lines reader uses utf-8-sig; drive the REAL reader against a
        ## crafted leading-BOM unit and assert the hidden hardening is seen. Fails on the
        ## old plain-utf-8 read.
        with tempfile.NamedTemporaryFile(
                'wb', suffix='.service', delete=False) as fh:
            fh.write(b'\xef\xbb\xbf[Service]\nProtectSystem=full\n')
            crafted = fh.name
        orig = globals()['_autostart_unit_path']
        globals()['_autostart_unit_path'] = lambda: crafted
        try:
            self.assertEqual(
                _hardening_directives(_autostart_lines()),
                {'ProtectSystem': ['full']},
                'the autostart reader must strip a file-leading BOM (utf-8-sig) so inline '
                '[Service] hardening is detected, not hidden under the BOM')
        finally:
            globals()['_autostart_unit_path'] = orig
            os.unlink(crafted)


def _stub_path_lines(bindir: str) -> str:
    """Bash lines that put the stubs in bindir first on PATH, or exit.

    A stub that PATH lookup misses would let the launcher start the REAL
    systemd-run, and with it a full systemcheck run with GUI popups."""
    quoted = shlex.quote(bindir)
    return (f'export PATH={quoted}:$PATH\n'
            f'[ "$(type -P systemd-run)" = {quoted}/systemd-run ] || exit 97\n')


class LauncherConfineSkipLogic(unittest.TestCase):
    """The re-exec must be skipped (no exec, function returns) under each guard,
    so an already-confined / opted-out run never loops."""

    def _confine_returns(self, env_line: str) -> bool:
        ## Source the launcher (was_executed guard keeps main() from running) and
        ## call the confine function with a guard set. A correct skip returns and
        ## prints RETURNED without reaching the re-exec. systemd-run/systemctl are
        ## placed as REAL executables on PATH: the launcher reaches systemd-run via
        ## `exec`, which ignores shell functions, so only a PATH binary intercepts
        ## it. A regressed guard that falls through then runs the stub (printing
        ## EXEC_ATTEMPTED, caught below) instead of the host's real systemd-run.
        hs = os.environ.get('HELPER_SCRIPTS_PATH', '')
        with tempfile.TemporaryDirectory() as bindir:
            for name, body in (
                ('systemd-run', 'printf "EXEC_ATTEMPTED\\n"\nexit 0\n'),
                ('systemctl', 'exit 0\n'),
            ):
                path = os.path.join(bindir, name)
                with open(path, 'w', encoding='utf-8') as fh:
                    fh.write('#!/bin/bash\n' + body)
                os.chmod(path, 0o700)
            script = (
                f'{_stub_path_lines(bindir)}'
                f'export HELPER_SCRIPTS_PATH={shlex.quote(hs)}\n'
                f'source {shlex.quote(_launcher_path())}\n'
                f'{env_line}\n'
                ## Faithful to main(): errexit ARMED before confine runs. On a '&&'
                ## condition LHS the whole body runs errexit-OFF, so an unguarded
                ## failing command in the skip/fallback path is swallowed here while
                ## the real `#!/bin/bash -e` launcher ABORTS. Separate statements keep
                ## errexit live; RETURNED prints only if confine returned 0 cleanly.
                'set -o errexit\n'
                'systemcheck_confine_maybe arg1 arg2\n'
                'printf "RETURNED\\n"\n'
            )
            res = subprocess.run(['bash', '-c', script],
                                 capture_output=True, text=True, timeout=30)
        combined = res.stdout + res.stderr
        self.assertNotIn('EXEC_ATTEMPTED', combined,
                         'the guard must skip BEFORE reaching the re-exec')
        return 'RETURNED' in combined

    def test_skip_when_already_hardened(self) -> None:
        self.assertTrue(self._confine_returns('export SYSTEMCHECK_HARDENED=true'))

    def test_skip_when_opted_out(self) -> None:
        self.assertTrue(self._confine_returns('export SYSTEMCHECK_CONFINE=false'))


class StubPathGuard(unittest.TestCase):
    def test_missed_stub_exits(self) -> None:
        ## No stub in the directory: PATH lookup would reach the real systemd-run.
        with tempfile.TemporaryDirectory() as bindir:
            res = subprocess.run(
                ['bash', '-c', _stub_path_lines(bindir) + 'printf "REACHED\\n"\n'],
                capture_output=True, text=True, timeout=30)
        self.assertEqual((res.returncode, res.stdout), (97, ''), res.stderr)


class LauncherFailClosedWhenUnconfinable(unittest.TestCase):
    """When confinement is impossible (no reachable per-user systemd manager), the
    launcher must FAIL CLOSED: refuse with an explanation + the override and exit
    non-zero, NOT silently run unconfined. --allow-unconfined is the escape hatch."""

    def _run_confine(self, allow: bool) -> subprocess.CompletedProcess:
        ## systemd-run present but systemctl --user FAILS (rc 1) == no reachable
        ## per-user manager (the root / sessionless case). Both are REAL PATH
        ## binaries: the launcher reaches systemd-run via `exec`, which ignores a
        ## shell function, so only a PATH binary could intercept it -- systemd-run
        ## prints EXEC_ATTEMPTED if a regressed guard wrongly falls through to the
        ## re-exec instead of refusing/warning first.
        hs = os.environ.get('HELPER_SCRIPTS_PATH', '')
        with tempfile.TemporaryDirectory() as bindir:
            for name, body in (
                ('systemd-run', 'printf "EXEC_ATTEMPTED\\n"\nexit 0\n'),
                ('systemctl', 'exit 1\n'),
            ):
                path = os.path.join(bindir, name)
                with open(path, 'w', encoding='utf-8') as fh:
                    fh.write('#!/bin/bash\n' + body)
                os.chmod(path, 0o700)
            allow_line = ('systemcheck_allow_unconfined=true' if allow
                          else 'systemcheck_allow_unconfined=false')
            script = (
                f'{_stub_path_lines(bindir)}'
                f'export HELPER_SCRIPTS_PATH={shlex.quote(hs)}\n'
                f'source {shlex.quote(_launcher_path())}\n'
                f'{allow_line}\n'
                ## Faithful to main(): errexit ARMED (a '&&' LHS runs the body
                ## errexit-OFF, hiding an aborting command the real launcher hits).
                ## Refuse path exits/returns non-zero -> no RETURNED; warn-and-run
                ## path returns 0 -> RETURNED prints.
                'set -o errexit\n'
                'systemcheck_confine_maybe --ci\n'
                'printf "RETURNED\\n"\n'
            )
            return subprocess.run(['bash', '-c', script],
                                  capture_output=True, text=True, timeout=30)

    def test_refuses_and_exits_nonzero_without_override(self) -> None:
        res = self._run_confine(allow=False)
        out = res.stdout + res.stderr
        self.assertNotEqual(
            res.returncode, 0,
            f'must exit non-zero when it cannot confine:\n{out}')
        self.assertNotIn(
            'RETURNED', out,
            'must NOT run on unconfined without --allow-unconfined')
        self.assertNotIn(
            'EXEC_ATTEMPTED', out,
            'must refuse BEFORE reaching the systemd-run re-exec')
        self.assertIn(
            '--allow-unconfined', out, 'the refusal must show the override')
        self.assertIn(
            'cannot start sandbox: no reachable per-user systemd manager', out, 'the refusal must explain the cause')

    def test_allow_unconfined_runs_on_with_warning(self) -> None:
        res = self._run_confine(allow=True)
        out = res.stdout + res.stderr
        self.assertIn(
            'RETURNED', out,
            '--allow-unconfined must let the run proceed (confine returns)')
        self.assertIn('running unconfined', out, 'an unconfined run must warn loudly')
        self.assertNotIn(
            'EXEC_ATTEMPTED', out,
            'the unconfined path must not reach the re-exec')


class LauncherAllowUnconfinedExtraction(unittest.TestCase):
    """systemcheck_parse_launcher_args pulls the launcher-only
    --allow-unconfined out of the args (it is NOT an orchestrator option) and keeps
    everything else, honoring '--' as end-of-options."""

    def _extract(self, args: list, env: "dict | None" = None) -> tuple:
        ## Source the launcher (was_executed guard -> main() does not run), call the
        ## extractor, and print the resulting globals for parsing. `env`, if given,
        ## is overlaid on the child environment (e.g. to assert that a caller-preset
        ## SYSTEMCHECK_ALLOW_UNCONFINED / FLOCKER never changes the parse -- the
        ## extractor reads authorization only from argv).
        hs = os.environ.get('HELPER_SCRIPTS_PATH', '')
        quoted = ' '.join(shlex.quote(a) for a in args)
        script = (
            f'export HELPER_SCRIPTS_PATH={shlex.quote(hs)}\n'
            f'source {shlex.quote(_launcher_path())}\n'
            ## Faithful to the launcher's main(): it runs the extractor with errexit
            ## ARMED, so a non-zero return must ABORT here -- not be swallowed by the
            ## following printf, which would reset $? and hide it. Armed AFTER the
            ## source (sourcing a fragment need not be errexit-clean).
            'set -o errexit\n'
            f'systemcheck_parse_launcher_args {quoted}\n'
            'printf "ALLOW\\t%s\\n" "$systemcheck_allow_unconfined"\n'
            ## Emit the forwarded args ONE PER LINE, not "${arr[*]}" (which space-joins
            ## so a collapsed argv boundary -- a single element "--verbose --ci" --
            ## is byte-identical to two elements "--verbose" "--ci"). COUNT pins the
            ## array arity so an empty array and a lone empty-string element differ too.
            'printf "FWDCOUNT\\t%s\\n" "${#systemcheck_forward_args[@]}"\n'
            'for __a in '
            '${systemcheck_forward_args[@]+"${systemcheck_forward_args[@]}"}; '
            'do printf "FWD\\t%s\\n" "$__a"; done\n'
        )
        child_env = dict(os.environ)
        ## A caller-preset marker must not leak in from the test runner's own env.
        child_env.pop('SYSTEMCHECK_ALLOW_UNCONFINED', None)
        child_env.pop('FLOCKER', None)
        if env:
            child_env.update(env)
        res = subprocess.run(['bash', '-c', script], capture_output=True,
                             text=True, timeout=30, env=child_env)
        self.assertEqual(
            res.returncode, 0,
            f'extractor aborted under errexit (rc={res.returncode}):\n'
            f'{res.stdout}{res.stderr}')
        allow = None
        fwd: "list[str]" = []
        fwd_count = None
        for line in res.stdout.splitlines():
            if line.startswith('ALLOW\t'):
                allow = line.split('\t', 1)[1]
            elif line.startswith('FWDCOUNT\t'):
                fwd_count = int(line.split('\t', 1)[1])
            elif line.startswith('FWD\t'):
                fwd.append(line.split('\t', 1)[1])
        ## The number of FWD lines must equal the array length the shell reported, so
        ## a boundary collapse cannot hide behind the line-parsing.
        self.assertEqual(
            len(fwd), fwd_count,
            f'forward-arg count {fwd_count} != emitted lines {fwd!r}')
        return allow, fwd

    def test_flag_extracted_and_removed(self) -> None:
        allow, fwd = self._extract(['--allow-unconfined', '--verbose', '--ci'])
        self.assertEqual(allow, 'true')
        self.assertEqual(fwd, ['--verbose', '--ci'])

    def test_absent_flag_is_zero_and_args_untouched(self) -> None:
        allow, fwd = self._extract(['--verbose', '--ci'])
        self.assertEqual(allow, 'false')
        self.assertEqual(fwd, ['--verbose', '--ci'])

    def test_double_dash_protects_literal(self) -> None:
        ## After '--', an --allow-unconfined is a literal argument: kept, and NOT
        ## treated as the launcher override.
        allow, fwd = self._extract(['--', '--allow-unconfined'])
        self.assertEqual(allow, 'false')
        self.assertEqual(fwd, ['--', '--allow-unconfined'])

    def test_env_never_authorizes_regardless_of_flocker(self) -> None:
        ## Authorization is read ONLY from the --allow-unconfined flag, NEVER from the
        ## environment. A caller-preset SYSTEMCHECK_ALLOW_UNCONFINED must not
        ## authorize, at ANY FLOCKER value -- unset, a parent's path, or systemcheck's
        ## own $0 (a forged lockfile.sh sentinel). Regression for the FLOCKER-gated
        ## marker that a caller could flip with FLOCKER + the preset marker (the gate
        ## was no boundary anyway: SYSTEMCHECK_CONFINE=false is the documented opt-out).
        for flocker in (None, '/usr/bin/some-parent-wrapper', '/usr/bin/systemcheck'):
            env = {'SYSTEMCHECK_ALLOW_UNCONFINED': 'true',
                   'systemcheck_allow_unconfined': 'true'}
            if flocker is not None:
                env['FLOCKER'] = flocker
            allow, fwd = self._extract(['--verbose'], env=env)
            self.assertEqual(allow, 'false', f'env authorized with FLOCKER={flocker!r}')
            self.assertEqual(fwd, ['--verbose'])

    def test_flag_authorizes_regardless_of_inherited_flocker(self) -> None:
        ## The flag authorizes even when FLOCKER is already set by an outer
        ## flock/lockfile.sh user (a realistic inherited value). Regression for the
        ## gate that dropped authorization across the re-exec when FLOCKER was
        ## inherited -> a false fail-closed exit 1 despite --allow-unconfined.
        for flocker in ('/usr/bin/some-parent-wrapper', '/usr/bin/systemcheck'):
            allow, fwd = self._extract(
                ['--allow-unconfined', '--verbose'], env={'FLOCKER': flocker})
            self.assertEqual(allow, 'true', f'flag dropped with FLOCKER={flocker!r}')
            self.assertEqual(fwd, ['--verbose'])


class LauncherCleanEnvAllowlist(unittest.TestCase):
    """The confined re-exec starts from 'env -i' (empty) and receives ONLY the
    allowlist built by systemcheck_build_clean_env. Consequences locked here:

    1. The code-load injection class (LD_*, GCONV_PATH, BASH_ENV/SHELLOPTS, PYTHON*,
       PERL5*, IFS, ...) is absent by CONSTRUCTION -- it is simply not on the allowlist,
       so 'env -i' leaves it out. An allowlist cannot miss an injection var the way a
       denylist can.
    2. The vars systemcheck NEEDS are preserved: session/GUI (the in-process yad bar) +
       the user-manager transport that gates GUI output, identity/path, AND the
       DIAGNOSTIC vars the checks inspect (WHONIX/KICKSECURE, set by PAM/session and read
       by check_environment_variables). This is FAIL-CLOSED: a needed-but-unlisted var is
       gone, so these assertions guard against a regression that silently breaks a check.
    3. Same-uid re-exec: hygiene, not a privilege boundary.

    Two confinement entries share the one builder: the interactive path (systemd-run +
    'env -i' tail) and the autostart in-place path (SYSTEMCHECK_AUTOSTART_CONFINE=true ->
    'exec env -i', no nested transient scope)."""

    def _clean_env(self, env_line: str) -> list:
        ## Source the launcher (was_executed keeps main() from running) and call the
        ## clean-env builder with a controlled env; return the 'NAME=VALUE' args it emits.
        hs = os.environ.get('HELPER_SCRIPTS_PATH', '')
        script = (
            f'export HELPER_SCRIPTS_PATH={shlex.quote(hs)}\n'
            f'{env_line}\n'
            f'source {shlex.quote(_launcher_path())}\n'
            'systemcheck_build_clean_env\n'
            'printf "%s\\n" "${systemcheck_clean_env_args[@]}"\n'
        )
        ## errors='replace': a non-UTF-8 value that slipped through would otherwise
        ## raise on decode, masking the clean assertion failure.
        res = subprocess.run(['bash', '-c', script], capture_output=True,
                             text=True, errors='replace', timeout=30)
        return res.stdout.splitlines()

    @staticmethod
    def _names(args: list) -> set:
        return {a.split('=', 1)[0] for a in args}

    def _allowlist(self) -> set:
        ## The launcher's declared allowlist names, read from the REAL array (no second
        ## copy here to drift), so the subset assertion tracks the launcher.
        hs = os.environ.get('HELPER_SCRIPTS_PATH', '')
        script = (
            f'export HELPER_SCRIPTS_PATH={shlex.quote(hs)}\n'
            f'source {shlex.quote(_launcher_path())}\n'
            'printf "%s\\n" "${systemcheck_env_allowlist[@]}"\n'
        )
        res = subprocess.run(['bash', '-c', script], capture_output=True,
                             text=True, timeout=30)
        return set(res.stdout.split())

    def _assert_clean_env_i(self, after_i: list) -> None:
        ## after_i = what the confined 'env' receives after '-i'. It must be zero or more
        ## NAME=VALUE assignments, then /usr/bin/systemcheck as the FIRST non-assignment
        ## (nothing exec'd before it), and no assignment may carry an injection-var name.
        prog_idx = next((i for i, a in enumerate(after_i) if '=' not in a), None)
        self.assertIsNotNone(prog_idx, 'no program after env -i: %r' % after_i)
        assert prog_idx is not None  ## narrow for mypy; assertIsNotNone is the test
        self.assertEqual(
            after_i[prog_idx], '/usr/bin/systemcheck',
            'first non-assignment must be systemcheck, nothing exec d before it: %r'
            % after_i)
        assigns = {a.split('=', 1)[0] for a in after_i[:prog_idx]}
        for bad in ('LD_PRELOAD', 'LD_AUDIT', 'GCONV_PATH', 'BASH_ENV', 'PYTHONPATH',
                    'PERL5OPT'):
            self.assertNotIn(bad, assigns,
                             '%s injected into the env -i args: %r' % (bad, after_i))
        self.assertIn('SYSTEMCHECK_HARDENED', assigns,
                      'SYSTEMCHECK_HARDENED must be set in the confined env: %r'
                      % after_i)
        ## Pagers are forced OFF in the confined env (next to SYSTEMCHECK_HARDENED): a
        ## --pty run (serial console: all three std fds are terminals) gives the checks a
        ## TTY, so systemd clients / man auto-spawn a pager, and that pager exec -- which
        ## the AppArmor profile does not grant -- is a self-inflicted DENIED that
        ## check_journal then harvests as a false WARNING. cat is profile-granted; less /
        ## more are not. RED before the launcher forced these.
        for forced in ('SYSTEMD_PAGER=', 'PAGER=cat', 'MANPAGER=cat'):
            self.assertIn(
                forced, after_i[:prog_idx],
                'pager must be forced off in the confined env (%s): %r'
                % (forced, after_i))

    def _confine_argv(self, env_line: str):
        ## Stub BOTH exec targets -- systemd-run (interactive path) and env (autostart
        ## in-place path) -- to record a marker line + their argv; whichever the launcher
        ## exec's writes the file. Returns (marker, argv_list). systemctl is a real PATH
        ## binary that exits 0 so the user-manager reachability probe passes.
        hs = os.environ.get('HELPER_SCRIPTS_PATH', '')
        with tempfile.TemporaryDirectory() as bindir:
            argfile = os.path.join(bindir, 'argv.txt')
            quoted = shlex.quote(argfile)
            rec = f'printf "%s\\n" "$@" >> {quoted}\nexit 0\n'
            stubs = {
                'systemd-run': f'printf "SYSTEMD_RUN\\n" > {quoted}\n' + rec,
                'env': f'printf "ENV_EXEC\\n" > {quoted}\n' + rec,
                'systemctl': 'exit 0\n',
            }
            for name, body in stubs.items():
                path = os.path.join(bindir, name)
                with open(path, 'w', encoding='utf-8') as fh:
                    fh.write('#!/bin/bash\n' + body)
                os.chmod(path, 0o700)
            script = (
                f'{_stub_path_lines(bindir)}'
                f'export HELPER_SCRIPTS_PATH={shlex.quote(hs)}\n'
                f'{env_line}\n'
                f'source {shlex.quote(_launcher_path())}\n'
                'systemcheck_confine_maybe arg1 arg2\n'
            )
            subprocess.run(['bash', '-c', script],
                           capture_output=True, text=True, timeout=30)
            with open(argfile, encoding='utf-8', errors='replace') as fh:
                lines = fh.read().splitlines()
        return lines[0], lines[1:]

    def test_diagnostic_vars_preserved(self) -> None:
        ## Vars the checks INSPECT, set by PAM/session, never by systemcheck -- stripping
        ## any one false-fails its check (fail-closed). WHONIX/KICKSECURE ->
        ## check_environment_variables; TMP/TEMP/TEMPDIR -> check_tempdir (validates all
        ## four spellings, TMPDIR too); PROFILE_SCRIPTS_WERE_SOURCED ->
        ## check_login_environment.
        args = self._clean_env(
            'export WHONIX=1\nexport KICKSECURE=1\n'
            'export TMPDIR=/tmp/user/1000\nexport TMP=/tmp/user/1000\n'
            'export TEMP=/tmp/user/1000\nexport TEMPDIR=/tmp/user/1000\n'
            'export PROFILE_SCRIPTS_WERE_SOURCED=yes')
        for required in ('WHONIX=1', 'KICKSECURE=1', 'TMPDIR=/tmp/user/1000',
                         'TMP=/tmp/user/1000', 'TEMP=/tmp/user/1000',
                         'TEMPDIR=/tmp/user/1000', 'PROFILE_SCRIPTS_WERE_SOURCED=yes'):
            self.assertIn(required, args,
                          '%s must survive into the confined run: %r'
                          % (required, args))

    def test_session_transport_preserved_gui_vars_dropped(self) -> None:
        ## GUI output is rendered by the msgcollector session daemon (its OWN env), so the
        ## confined run forwards only the spool/transport vars: XDG_RUNTIME_DIR (the
        ## ${XDG_RUNTIME_DIR}/msgcollector spool IPC dir) + DBUS_SESSION_BUS_ADDRESS (the
        ## 'systemctl --user is-active' GUI probe). The former in-process yad bar is gone,
        ## so DISPLAY/WAYLAND_DISPLAY/XAUTHORITY/XDG_CURRENT_DESKTOP are NOT forwarded --
        ## re-adding one to the allowlist widens the confined env for nothing and fails here.
        args = self._clean_env(
            'export DISPLAY=:0\nexport WAYLAND_DISPLAY=wayland-0\n'
            'export XAUTHORITY=/run/user/1000/.mutter-Xwaylandauth\n'
            'export XDG_CURRENT_DESKTOP=KDE\nexport XDG_RUNTIME_DIR=/run/user/1000\n'
            'export DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus')
        self.assertIn('XDG_RUNTIME_DIR=/run/user/1000', args)
        self.assertIn('DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus', args)
        names = self._names(args)
        for dropped in ('DISPLAY', 'WAYLAND_DISPLAY', 'XAUTHORITY', 'XDG_CURRENT_DESKTOP'):
            self.assertNotIn(
                dropped, names,
                '%s must NOT be forwarded: all GUI is daemon-rendered: %r'
                % (dropped, args))

    def test_only_allowlisted_names_survive(self) -> None:
        ## Allowlist, not denylist: whatever the caller sets, the clean env contains ONLY
        ## declared names. ONE subset assertion catches ANY injection var leaking (no need
        ## to enumerate them) AND any future allowlist over-reach. IFS=x in the input is
        ## adversarial -- a builder that split on IFS would misbuild; the positive anchor
        ## (WHONIX survived) proves it did not silently emit nothing.
        env_line = (
            'export LD_PRELOAD=/evil.so\nexport LD_LIBRARY_PATH=/l\n'
            'export LD_AUDIT=/a.so\nexport GCONV_PATH=/g\nexport BASH_ENV=/b\n'
            'export ENV=/e\nexport BASHOPTS=x\nexport PS4=x\nexport PYTHONPATH=/p\n'
            'export PYTHONHOME=/ph\nexport PYTHONPLATLIBDIR=/pp\n'
            'export PYTHONPYCACHEPREFIX=/pc\nexport PERL5LIB=/pl\n'
            'export PERL5OPT=-Mevil\nexport COLORTERM=truecolor\nexport IFS=x\n'
            'export WHONIX=1')
        clean = self._clean_env(env_line)
        self.assertIn('WHONIX=1', clean,
                      'builder emitted nothing (IFS/abort regression?): %r' % clean)
        leaked = self._names(clean) - self._allowlist()
        self.assertEqual(set(), leaked,
                         'only allowlisted names may survive the clean env; '
                         'leaked: %r' % sorted(leaked))

    def test_empty_value_skipped(self) -> None:
        ## An allowlisted var set EMPTY is skipped -- an empty XDG_RUNTIME_DIR misroutes
        ## the msgcollector spool IPC dir and would silently break the GUI. The
        ## positive anchor proves the builder CONTINUES past the empty value.
        clean = self._clean_env('export WHONIX=\nexport KICKSECURE=1')
        self.assertNotIn('WHONIX', self._names(clean))
        self.assertIn('KICKSECURE=1', clean,
                      'builder must continue past an empty value: %r' % clean)

    def test_nonutf8_value_forwarded_not_silently_dropped(self) -> None:
        ## No UTF-8 validation: the AppArmor profile (an explicit exec allowlist) does not
        ## grant iconv, so an iconv check would be DENIED under confinement and silently
        ## drop EVERY var -> the nounset crash again. A non-UTF-8 value is therefore
        ## FORWARDED as-is; systemd-run then aborts the run LOUDLY, which beats silently
        ## dropping the var and letting its check mis-report. Assert on the NAME (the value
        ## readback is lossy under errors='replace').
        clean = self._clean_env("export WHONIX=$'\\377'\nexport KICKSECURE=1")
        self.assertIn('WHONIX', self._names(clean),
                      'a non-UTF-8 value must be forwarded, not silently dropped: %r'
                      % clean)
        self.assertIn('KICKSECURE=1', clean)

    def test_interactive_uses_env_i_no_denylist(self) -> None:
        ## Injection vars set in the caller env must NOT reach the env -i args.
        marker, argv = self._confine_argv(
            'export DISPLAY=:0\nexport LD_PRELOAD=/evil.so\nexport PYTHONPATH=/p')
        self.assertEqual(marker, 'SYSTEMD_RUN', 'argv=%r' % argv)
        self.assertIn('env', argv)
        i = argv.index('env')
        self.assertEqual(argv[i + 1], '-i',
                         'confined command must start from env -i: %r' % argv)
        self._assert_clean_env_i(argv[i + 2:])
        self.assertEqual(argv[-2:], ['arg1', 'arg2'])

    def test_confined_run_does_not_confine_again(self) -> None:
        ## The value the launcher SETS must be the one it TESTS for. Otherwise every
        ## confined run re-executes itself without end.
        for env_line in ('', 'export SYSTEMCHECK_AUTOSTART_CONFINE=true'):
            with self.subTest(env_line=env_line):
                _, argv = self._confine_argv(env_line)
                marker = next(a for a in argv if a.startswith('SYSTEMCHECK_HARDENED='))
                self.assertTrue(
                    LauncherConfineSkipLogic()._confine_returns(f'export {marker}'))

    def test_autostart_unit_selects_in_place_cleanup(self) -> None:
        ## Same for the value set by the autostart unit.
        unit = os.path.join(os.path.dirname(_launcher_path()), '..', 'lib', 'systemd',
                            'user', 'systemcheck-autostart.service')
        with open(unit, encoding='utf-8') as handle:
            settings = [line.strip().split('=', 1)[1] for line in handle
                        if line.startswith('Environment=SYSTEMCHECK_AUTOSTART_CONFINE=')]
        self.assertEqual(len(settings), 1, settings)
        marker, argv = self._confine_argv(f'export {settings[0]}')
        self.assertEqual(marker, 'ENV_EXEC', argv)

    def test_autostart_cleans_in_place(self) -> None:
        marker, argv = self._confine_argv(
            'export SYSTEMCHECK_AUTOSTART_CONFINE=true\nexport DISPLAY=:0\n'
            'export LD_PRELOAD=/evil.so\nexport PYTHONPATH=/p')
        self.assertEqual(
            marker, 'ENV_EXEC',
            'autostart must clean in place (env -i), not a nested systemd-run: %r'
            % argv)
        self.assertEqual(argv[0], '-i', 'env must run with -i: %r' % argv)
        self._assert_clean_env_i(argv[1:])
        self.assertEqual(argv[-2:], ['arg1', 'arg2'])


class ShellCodeInTmpdir(unittest.TestCase):
    """The helpers above put temporary paths into bash code; TMPDIR must stay data.

    Checks correct quoting only. TMPDIR belongs to the account running the tests
    (threat model Layer 3: same principal), so do not harden for further spellings."""

    def test_helpers_do_not_execute_tmpdir(self) -> None:
        for case in (
            SystemcheckHardeningSelfCheck('test_confined_seccomp2_reports_ok_no_warning'),
            LauncherConfineSkipLogic('test_skip_when_already_hardened'),
            LauncherCleanEnvAllowlist('test_interactive_uses_env_i_no_denylist'),
            LauncherCleanEnvAllowlist('test_autostart_cleans_in_place'),
        ):
            with self.subTest(case=case.id()), tempfile.TemporaryDirectory() as outer:
                marker = os.path.join(outer, 'marker')
                tmpdir = os.path.join(outer, "it's $(touch ${TMPDIR_TEST_MARKER})")
                os.mkdir(tmpdir)
                with unittest.mock.patch.object(tempfile, 'tempdir', tmpdir), \
                        unittest.mock.patch.dict(os.environ, TMPDIR_TEST_MARKER=marker):
                    ## A suite, not case.run(): only a suite calls setUpClass.
                    result = unittest.TestSuite([case]).run(unittest.TestResult())
                self.assertEqual(result.errors + result.failures, [])
                self.assertFalse(os.path.exists(marker), 'TMPDIR was executed')


class ExecStartNoPrivilegeBypassPrefix(unittest.TestCase):
    """Only a systemd '+' prefix voids the sandbox: it runs the command fully
    privileged with ProtectSystem/ProtectHome/seccomp all skipped (ExecStartEx
    flags=privileged). '!'/'!!' skip ONLY the uid/gid change and KEEP every sandboxing
    option, and '@'/'-'/':' are benign (verified against `systemctl --user show -p
    ExecStartEx` on systemd 257). A '+' on ANY Exec* directive (ExecStart,
    ExecStartPre/Post, ExecCondition, ExecReload, ExecStop/StopPost) in the hardened
    autostart unit OR the single-source drop-in would skip that command's confinement
    while the directive guard (which parses only hardening KEYS -- Exec* are in
    _NON_HARDENING_KEYS) stays green. This pins that neither ships a '+' on any Exec*
    line. The flat prefix scan is valid only for a plain KEY=command value, so a shape
    it cannot classify (quoted, ';'-separated, '\\'-continued, or an empty reset) is
    REFUSED loud and pointed at the ExecStartEx ground truth -- the same pattern as
    test_dropin_is_flat, never a reinvented systemd command parser. The transient
    systemcheck-run-<pid>.service's ExecStart is built by the launcher's systemd-run
    argv (no prefix) and pinned by LauncherSingleSource, so it needs no file check."""

    def _assert_no_bypass(self, label: str, path: str, lines: list) -> None:
        ## Refuse a continuation first: the flat scan would misread a value split across
        ## physical lines (test_dropin_is_flat refuses the same for the drop-in).
        cont = _line_continuations(lines)
        self.assertEqual(
            cont, [],
            '%s uses a line continuation this flat scan cannot classify (%r); validate '
            'via `systemctl --user show -p ExecStartEx`: %r' % (label, cont, path))
        bom = _residual_bom_lines(lines)
        self.assertEqual(
            bom, [],
            '%s has a U+FEFF BOM mid-file that systemd would strip (honoring the line) '
            'but this flat scan would not (%r) -- a BOM-prefixed Exec* key would slip '
            'the prefix guard; validate via `systemctl --user show -p ExecStartEx`: %r'
            % (label, bom, path))
        for key, val in _exec_directives(lines):
            reason = _unclassifiable_exec_shape(val)
            self.assertIsNone(
                reason,
                '%s %s=%r: %s -- validate via `systemctl --user show -p ExecStartEx` '
                '(%r)' % (label, key, val, reason, path))
            bad = _bypass_prefix(val)
            self.assertEqual(
                bad, set(),
                '%s %s carries a privilege-bypass prefix %r (%r) -- systemd would skip '
                'ALL drop-in sandboxing (ProtectSystem/ProtectHome/seccomp) for that '
                'command while this guard stays green' % (label, key, sorted(bad), val))

    def test_detector_flags_only_plus(self) -> None:
        ## Hermetic canary: only '+' is a bypass; '!'/'!!' keep the sandbox; a '+'
        ## anywhere in the leading run is caught; benign prefixes + a bare path clean.
        self.assertEqual(_bypass_prefix('+systemcheck --autostart'), {'+'})
        self.assertEqual(_bypass_prefix('!systemcheck'), set())
        self.assertEqual(_bypass_prefix('!!systemcheck'), set())
        self.assertEqual(_bypass_prefix('!+/usr/bin/systemcheck'), {'+'})
        self.assertEqual(_bypass_prefix('@-:+/usr/bin/systemcheck'), {'+'})
        self.assertEqual(_bypass_prefix('systemcheck --autostart'), set())
        self.assertEqual(_bypass_prefix('@/usr/bin/systemcheck'), set())
        self.assertEqual(_bypass_prefix('-/usr/bin/systemcheck'), set())
        self.assertEqual(_bypass_prefix(':/usr/bin/systemcheck'), set())
        ## Shape-refusal canary: the flat scan declines these loud, not silently.
        self.assertIsNotNone(_unclassifiable_exec_shape(''))
        self.assertIsNotNone(_unclassifiable_exec_shape('"+systemcheck"'))
        self.assertIsNotNone(_unclassifiable_exec_shape('; +systemcheck'))
        self.assertIsNone(_unclassifiable_exec_shape('systemcheck --autostart'))
        ## BOM-refusal canary: a residual U+FEFF (mid-file) line is flagged; clean lines
        ## are not. utf-8-sig removed any FILE-leading BOM, so a remaining one is the
        ## systemd-strips-but-we-do-not vector.
        self.assertEqual(
            _residual_bom_lines(['[Service]', '\ufeffExecStartPost=+/bin/true']),
            ['\ufeffExecStartPost=+/bin/true'])
        self.assertEqual(
            _residual_bom_lines(['[Service]', 'ExecStart=/usr/bin/systemcheck']), [])

    def test_autostart_exec_no_bypass_prefix(self) -> None:
        path = _autostart_unit_path()
        lines = _autostart_lines()
        self.assertTrue(
            [v for v in _exec_start_values(lines) if v],
            'systemcheck-autostart.service has no non-empty ExecStart -- the hardened '
            'unit must still define its command: %r' % (path,))
        self._assert_no_bypass('systemcheck-autostart.service', path, lines)

    def test_dropin_exec_no_bypass_prefix(self) -> None:
        ## The drop-in currently sets no Exec* (hardening-only); a future '+' on any
        ## Exec* directive would void that command's sandbox AND an ExecStart would
        ## override the unit command, so pin it in the single source too.
        self._assert_no_bypass(
            'systemcheck-.service.d hardening drop-in', _dropin_path(), _dropin_lines())


if __name__ == '__main__':
    unittest.main()
