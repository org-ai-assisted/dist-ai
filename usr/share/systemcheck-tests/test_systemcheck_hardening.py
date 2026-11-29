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
    'env -i' tail) and the autostart in-place path (SYSTEMCHECK_AUTOSTART_CONFINE=1 ->
    'exec env -i', no nested transient scope)."""

    def _clean_env(self, env_line: str) -> list:
        ## Source the launcher (was_executed keeps main() from running) and call the
        ## clean-env builder with a controlled env; return the 'NAME=VALUE' args it emits.
        hs = os.environ.get('HELPER_SCRIPTS_PATH', '')
        script = (
            f'export HELPER_SCRIPTS_PATH={hs!r}\n'
            f'{env_line}\n'
            f'source {_launcher_path()!r}\n'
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

    def _confine_argv(self, env_line: str):
        ## Stub BOTH exec targets -- systemd-run (interactive path) and env (autostart
        ## in-place path) -- to record a marker line + their argv; whichever the launcher
        ## exec's writes the file. Returns (marker, argv_list). systemctl is a real PATH
        ## binary that exits 0 so the user-manager reachability probe passes.
        hs = os.environ.get('HELPER_SCRIPTS_PATH', '')
        with tempfile.TemporaryDirectory() as bindir:
            argfile = os.path.join(bindir, 'argv.txt')
            rec = 'printf "%%s\\n" "$@" >> %r\nexit 0\n' % argfile
            stubs = {
                'systemd-run': 'printf "SYSTEMD_RUN\\n" > %r\n' % argfile + rec,
                'env': 'printf "ENV_EXEC\\n" > %r\n' % argfile + rec,
                'systemctl': 'exit 0\n',
            }
            for name, body in stubs.items():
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

    def test_session_gui_vars_preserved(self) -> None:
        ## The in-process yad progress bar + the 'systemctl --user is-active' GUI gate.
        args = self._clean_env(
            'export DISPLAY=:0\nexport XDG_RUNTIME_DIR=/run/user/1000\n'
            'export DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus')
        self.assertIn('DISPLAY=:0', args)
        self.assertIn('XDG_RUNTIME_DIR=/run/user/1000', args)
        self.assertIn('DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus', args)

    def test_injection_class_absent(self) -> None:
        ## Never allowlisted -> env -i leaves the whole code-load class out.
        inj = ('export LD_PRELOAD=/evil.so\nexport LD_LIBRARY_PATH=/l\n'
               'export LD_AUDIT=/a.so\nexport GCONV_PATH=/g\nexport BASH_ENV=/b\n'
               'export SHELLOPTS=xtrace\nexport PS4=x\nexport PYTHONPATH=/p\n'
               'export PYTHONPLATLIBDIR=/pp\nexport PYTHONPYCACHEPREFIX=/pc\n'
               'export PERL5LIB=/pl\nexport PERL5OPT=-Mevil\nexport IFS=x')
        names = self._names(self._clean_env(inj + '\nexport WHONIX=1'))
        for bad in ('LD_PRELOAD', 'LD_LIBRARY_PATH', 'LD_AUDIT', 'GCONV_PATH',
                    'BASH_ENV', 'SHELLOPTS', 'PS4', 'PYTHONPATH', 'PYTHONPLATLIBDIR',
                    'PYTHONPYCACHEPREFIX', 'PERL5LIB', 'PERL5OPT', 'IFS'):
            self.assertNotIn(bad, names,
                             '%s must be absent from the clean env: %r'
                             % (bad, sorted(names)))

    def test_non_allowlisted_var_dropped(self) -> None:
        ## A true allowlist, not a denylist: an unlisted session var is dropped.
        names = self._names(self._clean_env('export COLORTERM=truecolor'))
        self.assertNotIn('COLORTERM', names,
                         'an unlisted var must be dropped (allowlist): %r'
                         % sorted(names))

    def test_empty_value_skipped(self) -> None:
        ## An allowlisted var set EMPTY is skipped -- an empty DISPLAY/XDG_RUNTIME_DIR
        ## reads as "no display"/misroutes IPC and would silently break the GUI.
        names = self._names(self._clean_env('export WHONIX='))
        self.assertNotIn('WHONIX', names)

    def test_invalid_utf8_value_skipped(self) -> None:
        ## A non-UTF-8 value makes systemd-run reject the unit arg and abort the run;
        ## the builder drops it.
        names = self._names(self._clean_env("export WHONIX=$'\\377'"))
        self.assertNotIn('WHONIX', names)

    def test_interactive_uses_env_i_no_denylist(self) -> None:
        marker, argv = self._confine_argv('export DISPLAY=:0')
        self.assertEqual(marker, 'SYSTEMD_RUN', 'argv=%r' % argv)
        self.assertFalse(
            any(a.startswith('--property=UnsetEnvironment=') for a in argv),
            'the UnsetEnvironment denylist property must be gone: %r' % argv)
        self.assertIn('env', argv)
        i = argv.index('env')
        self.assertEqual(argv[i + 1], '-i',
                         'confined command must start from env -i: %r' % argv)
        self.assertIn('SYSTEMCHECK_HARDENED=1', argv[i:])
        self.assertIn('/usr/bin/systemcheck', argv[i:])
        self.assertEqual(argv[-2:], ['arg1', 'arg2'])

    def test_autostart_cleans_in_place(self) -> None:
        marker, argv = self._confine_argv(
            'export SYSTEMCHECK_AUTOSTART_CONFINE=1\nexport DISPLAY=:0')
        self.assertEqual(
            marker, 'ENV_EXEC',
            'autostart must clean in place (env -i), not a nested systemd-run: %r'
            % argv)
        self.assertEqual(argv[0], '-i', 'env must run with -i: %r' % argv)
        self.assertIn('SYSTEMCHECK_HARDENED=1', argv)
        self.assertIn('/usr/bin/systemcheck', argv)
        self.assertEqual(argv[-2:], ['arg1', 'arg2'])


if __name__ == '__main__':
    unittest.main()
