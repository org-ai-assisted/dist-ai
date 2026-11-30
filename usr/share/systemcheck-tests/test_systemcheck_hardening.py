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


class FsViewConfinement(unittest.TestCase):
    """systemcheck.service must confine the FS view: /usr /boot /etc read-only
    (ProtectSystem=full) and /home + /run/user read-only (ProtectHome=read-only),
    with the flock self-lock dir carved back writable via
    RuntimeDirectory=flocker-temp-folder (+ Preserve for cross-run lock stability).
    The launcher parity is LauncherHardeningDriftGuard's job; this pins the VALUES
    so a future edit cannot drop a protection in BOTH places at once and still
    pass. (strict is NOT used: its ReadWritePaths needs %U/%t specifiers the
    systemd-run launcher cannot expand -- see systemcheck.service.)"""

    @staticmethod
    def _directives() -> dict:
        # pylint: disable=protected-access
        return LauncherHardeningDriftGuard._service_hardening()

    def test_system_tree_read_only(self) -> None:
        ## full: /usr /boot /etc read-only (integrity); /run + /tmp + /var writable,
        ## so the spool / mktemp writes need no ReadWritePaths carve-out.
        self.assertEqual(
            self._directives().get('ProtectSystem'), ['full'],
            'ProtectSystem=full makes the integrity-critical tree read-only')

    def test_home_and_runtime_dir_read_only(self) -> None:
        ## read-only (NOT tmpfs/yes): check_logs READS ~/.msgcollector + ~/.cache/tb;
        ## hiding $HOME would make those existence tests false-report "absent".
        self.assertEqual(
            self._directives().get('ProtectHome'), ['read-only'])

    def test_flock_dir_carved_back_writable(self) -> None:
        ## ProtectHome makes /run/user read-only; the flock self-lock dir lives there
        ## (lockfile.sh), so RuntimeDirectory carves exactly it back writable and
        ## Preserve keeps the lock inode stable for cross-run mutual exclusion.
        self.assertEqual(
            self._directives().get('RuntimeDirectory'), ['flocker-temp-folder'])
        self.assertEqual(
            self._directives().get('RuntimeDirectoryPreserve'), ['yes'])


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

    def _allowlist(self) -> set:
        ## The launcher's declared allowlist names, read from the REAL array (no second
        ## copy here to drift), so the subset assertion tracks the launcher.
        hs = os.environ.get('HELPER_SCRIPTS_PATH', '')
        script = (
            f'export HELPER_SCRIPTS_PATH={hs!r}\n'
            f'source {_launcher_path()!r}\n'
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

    def test_autostart_cleans_in_place(self) -> None:
        marker, argv = self._confine_argv(
            'export SYSTEMCHECK_AUTOSTART_CONFINE=1\nexport DISPLAY=:0\n'
            'export LD_PRELOAD=/evil.so\nexport PYTHONPATH=/p')
        self.assertEqual(
            marker, 'ENV_EXEC',
            'autostart must clean in place (env -i), not a nested systemd-run: %r'
            % argv)
        self.assertEqual(argv[0], '-i', 'env must run with -i: %r' % argv)
        self._assert_clean_env_i(argv[1:])
        self.assertEqual(argv[-2:], ['arg1', 'arg2'])


if __name__ == '__main__':
    unittest.main()
