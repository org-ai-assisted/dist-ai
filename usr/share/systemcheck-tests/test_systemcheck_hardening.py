#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Regression: systemcheck's W^X self-confinement -- the hardening self-check, the
launcher's transient-scope drift guard, and the re-exec skip logic.

The interactive 'systemcheck' launcher re-execs into a transient hardened
'systemd --user' scope (same seccomp W^X policy as systemcheck.service), so a
manually started run is sandboxed like the autostart one. It is best-effort: a
run that could not be confined (no reachable user manager) continues UNCONFINED,
and check_systemcheck_hardening reports that honestly instead of passing silently.

NoNewPrivileges is deliberately NOT part of the policy: it makes the kernel deny
the AppArmor profile's helper transitions (man Px, pw-play Ux). W^X comes from
the seccomp directives (MemoryDenyWriteExecute + SystemCallFilter -> Seccomp: 2),
so the self-check keys on Seccomp, not no_new_privs.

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


class LauncherEnvForwardFilter(unittest.TestCase):
    """The launcher forwards the caller's env into the confined re-exec. Two jobs:

    1. systemd-run REJECTS any --setenv whose NAME is not [A-Za-z_][A-Za-z0-9_]* (or
       whose VALUE is not valid UTF-8) and aborts the whole run, so a caller's exported
       bash function ('BASH_FUNC_x%%=...' -- a common, valid env entry) or a stray-byte
       value would stop systemcheck from ever starting. Those are filtered out.
    2. The loader/shell code-injection class (LD_*, GCONV_PATH, BASH_ENV, SHELLOPTS,
       PS4, ...) is removed via a --property=UnsetEnvironment= directive, NOT by
       skipping the --setenv: a 'skip' only drops the caller's copy and leaves a
       manager-inherited one in place, whereas UnsetEnvironment deletes the name from
       every source as the final step. This is a SAME-UID re-exec, so it is NOT a full
       clean-env allowlist -- every other caller var (session/locale/identity) is still
       forwarded. (The launcher's UnsetEnvironment list is kept byte-identical to the
       service's by LauncherHardeningDriftGuard.)"""

    def _launcher_argv(self, env_line: str) -> list:
        ## Replace systemd-run with a stub that RECORDS its argv; source the launcher
        ## and call the confine function, which exec's the stub. Return the full argv.
        hs = os.environ.get('HELPER_SCRIPTS_PATH', '')
        with tempfile.TemporaryDirectory() as bindir:
            argfile = os.path.join(bindir, 'argv.txt')
            for name, body in (
                ('systemd-run', 'printf "%%s\\n" "$@" > %r\nexit 0\n' % argfile),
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
            ## errors='replace': a non-UTF-8 value that reached the stub would
            ## otherwise raise on decode, masking the clean assertion failure.
            with open(argfile, encoding='utf-8', errors='replace') as fh:
                return fh.read().splitlines()

    def _forwarded_setenv(self, env_line: str) -> list:
        return [a for a in self._launcher_argv(env_line)
                if a.startswith('--setenv=')]

    def _unset_environment(self, env_line: str) -> list:
        ## The names in the launcher's --property=UnsetEnvironment= directive.
        for arg in self._launcher_argv(env_line):
            if arg.startswith('--property=UnsetEnvironment='):
                return arg.split('=', 2)[2].split()
        return []

    def test_bash_function_export_is_filtered(self) -> None:
        setenv = self._forwarded_setenv(
            'probefunc() { :; }\nexport -f probefunc\n'
            'export SYSTEMCHECK_TESTVAR=ok')
        joined = '\n'.join(setenv)
        self.assertNotIn('BASH_FUNC', joined,
                         'an invalid env-var name must not be forwarded: %r' % setenv)
        self.assertIn('--setenv=SYSTEMCHECK_TESTVAR=ok', setenv,
                      'a valid var must still be forwarded: %r' % setenv)

    def test_invalid_utf8_value_is_filtered(self) -> None:
        ## A valid NAME with a non-UTF-8 VALUE (stray 0xFF) is also rejected by
        ## systemd-run and would abort the run; the launcher must drop it too.
        setenv = self._forwarded_setenv(
            "export POISON=$'\\377'\nexport SYSTEMCHECK_TESTVAR=ok")
        joined = '\n'.join(setenv)
        self.assertNotIn('POISON', joined,
                         'a non-UTF-8 value must not be forwarded: %r' % setenv)
        self.assertIn('--setenv=SYSTEMCHECK_TESTVAR=ok', setenv,
                      'a valid var must still be forwarded: %r' % setenv)

    def test_injection_class_in_unset_environment(self) -> None:
        ## The loader/shell code-injection class is removed by UnsetEnvironment=
        ## (deletes from EVERY source -- caller --setenv, manager-inherited block,
        ## PAM -- as the final step), NOT by skipping the --setenv (which would
        ## leave a manager-set copy in place). Lock that the directive lists the
        ## code-load vectors for the three interpreters the confined tree runs:
        ## LD_* / GCONV_PATH (.so injection), BASH_ENV/ENV (bash startup source),
        ## SHELLOPTS/BASHOPTS/PS4 (xtrace exec), PYTHON* (python module/stdlib/.pyc),
        ## PERL5* (perl via vrms), IFS. Best-effort same-uid hygiene, not exhaustive.
        names = set(self._unset_environment('export SYSTEMCHECK_TESTVAR=ok'))
        for required in ('LD_PRELOAD', 'LD_LIBRARY_PATH', 'LD_AUDIT', 'GCONV_PATH',
                         'BASH_ENV', 'ENV', 'SHELLOPTS', 'BASHOPTS', 'PS4', 'IFS',
                         'PYTHONPATH', 'PYTHONHOME', 'PYTHONPLATLIBDIR',
                         'PYTHONPYCACHEPREFIX', 'PERL5LIB', 'PERL5OPT'):
            self.assertIn(
                required, names,
                '%s must be in the launcher UnsetEnvironment: %r'
                % (required, sorted(names)))

    def test_session_var_is_kept(self) -> None:
        ## Not a clean-env allowlist: an ordinary session var (same-uid, no
        ## privilege boundary) is forwarded untouched and is NOT in the unset list.
        ## Locks the decision that we remove ONLY the injection class, not
        ## everything outside a safe set.
        setenv = self._forwarded_setenv('export COLORTERM=truecolor')
        self.assertIn('--setenv=COLORTERM=truecolor', setenv,
                      'an innocent session var must be forwarded: %r' % setenv)
        self.assertNotIn(
            'COLORTERM', self._unset_environment('export COLORTERM=truecolor'),
            'an innocent session var must not be in the unset list')


if __name__ == '__main__':
    unittest.main()
