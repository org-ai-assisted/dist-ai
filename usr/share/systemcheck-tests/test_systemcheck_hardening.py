#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Regression: systemcheck's W^X self-confinement -- the hardening self-check, the
launcher's transient-service drift guard, and the re-exec skip logic.

The interactive 'systemcheck' launcher re-execs into a transient hardened
'systemd --user' service (same seccomp W^X policy as systemcheck.service), so a
manually started run is sandboxed like the autostart one. It is best-effort: a
run that could not be confined (no reachable user manager) continues UNCONFINED,
and check_systemcheck_hardening reports that honestly instead of passing silently.

NoNewPrivileges is deliberately NOT part of the policy: it makes the kernel deny
the AppArmor profile's helper transitions (man Px, pw-play Ux). W^X comes from
the seccomp directives (MemoryDenyWriteExecute + SystemCallFilter -> Seccomp: 2),
so the self-check keys on Seccomp, not no_new_privs.

The environment is NEITHER cleaned nor forwarded: the transient --user service inherits
the user MANAGER's environment (like systemcheck.service), which already carries the
session's diagnostic state (WHONIX, KICKSECURE, TMPDIR, DISPLAY,
PROFILE_SCRIPTS_WERE_SOURCED, ...). The sandbox is the hardening; at same uid env hygiene
is no boundary -- whoever can set the env already runs as the user. Forwarding the caller
shell env via --setenv is deliberately NOT done: it would copy the caller's LD_PRELOAD in
and ABORT the re-exec on an exported bash function (BASH_FUNC_*%%, an invalid env name) --
both avoided by inheriting the manager env.

Locked here:
  * check_systemcheck_hardening: OK (no warning) when a seccomp filter is active
    (Seccomp: 2); a WARNING when not (Seccomp: 0) -- via the SYSTEMCHECK_PROC_STATUS
    test seam.
  * DRIFT GUARD: the launcher's transient --property hardening set
    (usr/bin/systemcheck) stays identical to systemcheck.service's hardening
    directives -- two copies of one W^X policy that must not diverge.
  * the re-exec SKIP guards: the launcher does NOT re-confine (no exec loop)
    when already confined / the autostart service (SYSTEMCHECK_HARDENED=1), or
    opted out (SYSTEMCHECK_CONFINE=0).
  * the interactive re-exec applies the W^X property set as a transient SERVICE
    (NOT a --scope, which would not apply the seccomp properties), sets ONLY the
    SYSTEMCHECK_HARDENED=1 loop guard via --setenv (no caller-env forwarding; the
    service inherits the manager env), and execs /usr/bin/systemcheck.
"""

import os
import re
import subprocess
import tempfile
import unittest

from systemcheck_testlib import (
    ScenarioTestBase,
    run_check_scenario,
    systemcheck_dir,
)


def _repo_root() -> str:
    ## systemcheck_dir() is <root>/usr/libexec/systemcheck.
    return os.path.dirname(os.path.dirname(os.path.dirname(systemcheck_dir())))


def _launcher_path() -> str:
    return os.path.join(_repo_root(), 'usr', 'bin', 'systemcheck')


def _service_path() -> str:
    return os.path.join(_repo_root(), 'usr', 'lib', 'systemd', 'user',
                        'systemcheck.service')


def _service_environment() -> dict:
    ## Parse the [Service] Environment= directives into {NAME: VALUE}. ACTIVE lines
    ## only: a comment or stray text containing 'Environment=' must NOT count (systemd
    ## would not set it), so the sentinel assertion cannot be fooled by a commented-out
    ## directive.
    env: dict = {}
    in_service = False
    with open(_service_path(), encoding='utf-8') as fh:
        for raw in fh:
            line = raw.strip()
            if line.startswith('['):
                in_service = line == '[Service]'
                continue
            if not in_service or line.startswith('#'):
                continue
            if line.startswith('Environment='):
                assignment = line.split('=', 1)[1]
                if '=' in assignment:
                    name, val = assignment.split('=', 1)
                    env[name] = val
    return env


## systemd unit keys that are NOT hardening (lifecycle/metadata); every other
## [Service] directive is a hardening property the launcher must mirror.
_NON_HARDENING_KEYS = {'Type', 'ExecStart', 'RemainAfterExit', 'Description',
                       'Environment'}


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
                env_setup='verbose=1\nSYSTEMCHECK_PROC_STATUS=%s' % path)
        finally:
            os.unlink(path)

    def test_confined_seccomp2_reports_ok_no_warning(self) -> None:
        r = self._run_with_seccomp('2')
        self.assertCleanRun(r)
        self.assertFalse(
            r.has_severity('warning'),
            'a confined run (Seccomp: 2) must not warn: %r' % r.joined())
        self.assertIn('confined', r.joined())

    def test_unconfined_seccomp0_warns_not_silent(self) -> None:
        r = self._run_with_seccomp('0')
        self.assertCleanRun(r)
        self.assertTrue(
            r.has_severity('warning'),
            'an unconfined run (Seccomp: 0) must warn, not pass silently: %r'
            % r.joined())
        self.assertIn('WITHOUT', r.joined())


class LauncherHardeningDriftGuard(unittest.TestCase):
    """The launcher's transient --property hardening set must match
    systemcheck.service's hardening directives exactly."""

    ## Accumulate per key into a LIST, not last-write-wins: systemd directives
    ## repeat with list-append semantics (e.g. two SystemCallFilter= lines), and
    ## a dict would hide divergence in an earlier occurrence -- the exact drift
    ## this guard exists to catch.
    @staticmethod
    def _service_hardening() -> dict:
        out: dict = {}
        in_service = False
        with open(_service_path(), encoding='utf-8') as fh:
            for raw in fh:
                line = raw.strip()
                if line.startswith('['):
                    in_service = line == '[Service]'
                    continue
                if not in_service or line.startswith('#') or '=' not in line:
                    continue
                key, val = line.split('=', 1)
                if key not in _NON_HARDENING_KEYS:
                    out.setdefault(key, []).append(val)
        return out

    @staticmethod
    def _launcher_hardening() -> dict:
        out: dict = {}
        with open(_launcher_path(), encoding='utf-8') as fh:
            for line in fh:
                ## '*' (not '+') so an empty-valued directive (CapabilityBoundingSet=,
                ## RestrictAddressFamilies=) matches, like the service parser's split.
                m = re.search(r'--property="?([A-Za-z]+)=([^"\\]*)"?', line)
                if m:
                    out.setdefault(m.group(1), []).append(m.group(2).strip())
        return out

    def test_launcher_matches_service_hardening(self) -> None:
        service = self._service_hardening()
        launcher = self._launcher_hardening()
        self.assertTrue(service, 'no hardening directives found in the service')
        self.assertEqual(
            service, launcher,
            'the launcher transient --property hardening has drifted from '
            'systemcheck.service; keep them identical:\n'
            'service=%r\nlauncher=%r' % (service, launcher))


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
                f'export PATH={bindir!r}:$PATH\n'
                f'export HELPER_SCRIPTS_PATH={hs!r}\n'
                f'source {_launcher_path()!r}\n'
                f'{env_line}\n'
                'systemcheck_confine_maybe arg1 arg2 && printf "RETURNED\\n"\n'
            )
            res = subprocess.run(['bash', '-c', script],
                                 capture_output=True, text=True, timeout=30)
        combined = res.stdout + res.stderr
        self.assertNotIn('EXEC_ATTEMPTED', combined,
                         'the guard must skip BEFORE reaching the re-exec')
        return 'RETURNED' in combined

    def test_skip_when_already_hardened(self) -> None:
        self.assertTrue(self._confine_returns('export SYSTEMCHECK_HARDENED=1'))

    def test_skip_when_opted_out(self) -> None:
        self.assertTrue(self._confine_returns('export SYSTEMCHECK_CONFINE=0'))


class LauncherConfineReexec(unittest.TestCase):
    """The interactive re-exec applies the W^X sandbox and sets ONLY the loop guard; it
    does NOT forward the caller's shell env. The transient --user SERVICE inherits the
    user manager's environment (which carries the session's diagnostic state), the same
    env the autostart unit runs under -- so the two paths are consistent, the caller's
    LD_PRELOAD is not copied in, and an exported bash function cannot abort the re-exec.
    Same uid: the sandbox is the hardening, the environment is not a boundary."""

    def _reexec_argv(self, env_line: str) -> list:
        ## Stub systemd-run to record its argv NUL-delimited (so a value containing a
        ## newline cannot forge extra argv entries in the oracle); systemctl exits 0 so
        ## the user-manager reachability probe passes. Source the launcher (was_executed
        ## keeps main() from running) and call the confine function.
        hs = os.environ.get('HELPER_SCRIPTS_PATH', '')
        with tempfile.TemporaryDirectory() as bindir:
            argfile = os.path.join(bindir, 'argv.txt')
            for name, body in (
                ('systemd-run', 'printf "%%s\\0" "$@" > %r\nexit 0\n' % argfile),
                ('systemctl', 'exit 0\n'),
            ):
                path = os.path.join(bindir, name)
                with open(path, 'w', encoding='utf-8') as fh:
                    fh.write('#!/bin/bash\n' + body)
                os.chmod(path, 0o700)
            script = (
                f'export PATH={bindir!r}:$PATH\n'
                f'export HELPER_SCRIPTS_PATH={hs!r}\n'
                f'{env_line}\n'
                f'source {_launcher_path()!r}\n'
                'systemcheck_confine_maybe arg1 arg2\n'
            )
            subprocess.run(['bash', '-c', script],
                           capture_output=True, text=True, timeout=30)
            with open(argfile, encoding='utf-8', errors='replace') as fh:
                data = fh.read()
        argv = data.split('\0')
        ## printf writes a trailing NUL after the last arg -> drop the empty tail field.
        if argv and argv[-1] == '':
            argv.pop()
        return argv

    @staticmethod
    def _setenvs(argv: list) -> list:
        ## A LIST, order preserved -- a later systemd --setenv overrides an earlier one,
        ## so collapsing to a set would hide which assignment actually wins.
        return [a[len('--setenv='):] for a in argv if a.startswith('--setenv=')]

    def test_reexec_applies_wx_sandbox_as_service(self) -> None:
        ## The W^X property set is the hardening; it must ride the re-exec, AND the re-exec
        ## must be a transient SERVICE, not a --scope: systemd applies MemoryDenyWriteExecute
        ## / SystemCallFilter / NoExecPaths to service units only, and a --scope would also
        ## inherit the caller env. (The drift guard proves the set equals the service's.)
        argv = self._reexec_argv('export DISPLAY=:0')
        self.assertNotIn('--scope', argv,
                         'must be a transient service, not a --scope: %r' % argv)
        for prop in ('--property=MemoryDenyWriteExecute=true',
                     '--property=SystemCallArchitectures=native',
                     '--property=LockPersonality=true',
                     '--property=SystemCallFilter=~memfd_create',
                     '--property=SystemCallErrorNumber=EPERM',
                     '--property=NoExecPaths=/tmp /var/tmp /dev/shm'):
            self.assertIn(prop, argv, 'missing W^X property: %r' % argv)

    def test_reexec_does_not_forward_caller_env(self) -> None:
        ## The ONLY --setenv is the loop guard: nothing from the caller's shell env is
        ## copied in (the service inherits the manager env instead). Locks the fix --
        ## forwarding would copy the caller's LD_PRELOAD into the sandbox AND abort the
        ## re-exec on an exported bash function (BASH_FUNC_*%%, an invalid env name). Both
        ## are present in the caller env here and must leave the re-exec unaffected.
        argv = self._reexec_argv(
            'myfn() { :; }\nexport -f myfn\n'
            'export LD_PRELOAD=/nonexistent.so\nexport DISPLAY=:0')
        self.assertEqual(
            self._setenvs(argv), ['SYSTEMCHECK_HARDENED=1'],
            'the re-exec must set ONLY the loop guard and forward nothing else: %r'
            % argv)

    def test_reexec_sets_loop_guard_and_target(self) -> None:
        ## SYSTEMCHECK_HARDENED=1 stops the confined run re-confining; the absolute
        ## systemcheck is the exec target, with the user args trailing it.
        argv = self._reexec_argv('export DISPLAY=:0')
        self.assertIn('SYSTEMCHECK_HARDENED=1', self._setenvs(argv))
        self.assertEqual(argv[-3:], ['/usr/bin/systemcheck', 'arg1', 'arg2'])

    def test_service_sets_hardened_sentinel(self) -> None:
        ## Autostart: systemcheck.service applies W^X statically AND sets the loop-guard
        ## sentinel as an ACTIVE [Service] Environment directive, so the launcher falls
        ## through (nothing to add) instead of re-exec'ing. Parsed, not substring-matched,
        ## so a commented-out directive cannot satisfy it. Paired with
        ## LauncherConfineSkipLogic (SYSTEMCHECK_HARDENED=1 returns).
        self.assertEqual(
            _service_environment().get('SYSTEMCHECK_HARDENED'), '1',
            'the autostart unit must set SYSTEMCHECK_HARDENED=1 as an active '
            '[Service] Environment directive')


if __name__ == '__main__':
    unittest.main()
