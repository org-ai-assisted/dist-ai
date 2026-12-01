#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
msgdispatcher_spool_fail_closed() (preparation.bsh).

systemcheck fails closed when a msgcollector daemon is LIVE but its resolved
spool IPC directory (${msgcollector_run_dir}, set by msgdispatcher_init ->
folder_init) is not usable, instead of letting a later spool write fail
cryptically or strand messages the daemon never reads:

  * new spool directory ABSENT while a daemon runs  -> the daemon is bound to
    the pre-upgrade spool location; advise 'systemctl --user restart
    msgcollector-gui.service' or reboot, then exit non-zero.
  * spool directory present but NOT accessible        -> exit non-zero.

The check is GATED on daemon liveness: with no daemon, CLI output takes
msgcollector's --onlyecho path and never touches the spool, so an absent spool
is harmless and must NOT error (headless / CLI / chroot). A regression that
drops the gate would break every daemonless run; one that drops the daemon-live
branch would let messages strand silently.

Drives the REAL function by SOURCING preparation.bsh (siblings resolve via
${SYSTEMCHECK_REPO}/${HELPER_SCRIPTS_PATH}); no msgcollector sourcing is needed
because the function only reads globals the harness sets.
"""

import os
import shlex
import subprocess
import tempfile
import unittest

from systemcheck_testlib import SystemcheckTestBase


class TestMsgdispatcherSpoolFailClosed(SystemcheckTestBase):
    def _run(self, running_x: str, running_cli: str, spool_dir: str) -> subprocess.CompletedProcess:
        """Source preparation.bsh, preset the liveness flags + resolved spool
        path, call msgdispatcher_spool_fail_closed, and (when it does not exit)
        print SURVIVED. Return the finished process."""
        script = '\n'.join([
            'set -o errexit',
            'set -o nounset',
            'set -o pipefail',
            'set -o errtrace',
            'shopt -s inherit_errexit',
            'export LC_ALL=C',
            ## has.bsh: 'has' is called at source time by uwt_tool.bsh.
            'source "${HELPER_SCRIPTS_PATH:-}/usr/libexec/helper-scripts/has.bsh"',
            ## Globals preparation.bsh appends to / the function reads.
            'systemcheck_autostart_functions=""',
            'input_auto=""',
            'input_msg=""',
            'output_x=""',
            'output_cli=""',
            f'source {shlex.quote(self.preparation)}',
            f'msgdispatcher_running_x={shlex.quote(running_x)}',
            f'msgdispatcher_running_cli={shlex.quote(running_cli)}',
            f'msgcollector_run_dir={shlex.quote(spool_dir)}',
            'msgdispatcher_spool_fail_closed',
            'printf "SURVIVED\\n"',
        ])
        return subprocess.run(['bash', '-c', script], capture_output=True,
                              text=True, stdin=subprocess.DEVNULL, timeout=30)

    def test_no_daemon_absent_spool_survives(self) -> None:
        ## The gate: no live daemon -> spool unused (--onlyecho) -> must NOT
        ## error even though the spool directory does not exist.
        with tempfile.TemporaryDirectory() as tmp:
            absent = os.path.join(tmp, 'does-not-exist')
            proc = self._run('false', 'false', absent)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn('SURVIVED', proc.stdout, proc.stderr)

    def test_no_daemon_unusable_spool_survives(self) -> None:
        ## Same gate for a present-but-broken spool with no daemon.
        with tempfile.TemporaryDirectory() as tmp:
            proc = self._run('false', 'false', tmp)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn('SURVIVED', proc.stdout, proc.stderr)

    def test_daemon_x_absent_spool_errors_with_relogin_advice(self) -> None:
        ## The new spool is a per-login mount, NOT provisioned by the user
        ## daemon -- so the advice must be re-login / reboot, never a daemon
        ## restart (which would only crash-loop it against the missing dir).
        with tempfile.TemporaryDirectory() as tmp:
            absent = os.path.join(tmp, 'does-not-exist')
            proc = self._run('true', 'false', absent)
        self.assertNotEqual(proc.returncode, 0, proc.stdout)
        self.assertNotIn('SURVIVED', proc.stdout)
        self.assertIn('Log out and', proc.stderr)
        self.assertIn('reboot', proc.stderr)
        ## Must NOT advise a user-daemon restart (ineffective, crash-loops).
        self.assertNotIn('systemctl --user restart', proc.stderr)

    def test_daemon_cli_absent_spool_errors(self) -> None:
        ## A CLI-only live daemon (no GUI) is just as load-bearing.
        with tempfile.TemporaryDirectory() as tmp:
            absent = os.path.join(tmp, 'does-not-exist')
            proc = self._run('false', 'true', absent)
        self.assertNotEqual(proc.returncode, 0, proc.stdout)
        self.assertIn('Log out and', proc.stderr)

    def test_unset_liveness_globals_do_not_abort_under_nounset(self) -> None:
        ## Regression: systemcheck runs under nounset, and the three globals this
        ## function reads are set only by msgdispatcher_init -- which honors
        ## --skip. 'systemcheck --skip msgdispatcher_init' leaves them unset, so
        ## bare reads would abort with a raw 'unbound variable' (not caught by
        ## set +e, no ERR trap). With defaults, it must instead return cleanly.
        script = '\n'.join([
            'set -o errexit',
            'set -o nounset',
            'set -o pipefail',
            'set -o errtrace',
            'shopt -s inherit_errexit',
            'export LC_ALL=C',
            'source "${HELPER_SCRIPTS_PATH:-}/usr/libexec/helper-scripts/has.bsh"',
            'systemcheck_autostart_functions=""',
            'input_auto=""',
            'input_msg=""',
            'output_x=""',
            'output_cli=""',
            f'source {shlex.quote(self.preparation)}',
            ## Deliberately do NOT set msgdispatcher_running_x / _cli /
            ## msgcollector_run_dir -- the skipped-msgdispatcher_init state.
            'set +e',
            'trap "echo TRAP_FIRED" ERR',
            'msgdispatcher_spool_fail_closed',
            'printf "SURVIVED rc=%s\\n" "$?"',
        ])
        proc = subprocess.run(['bash', '-c', script], capture_output=True,
                              text=True, stdin=subprocess.DEVNULL, timeout=30)
        self.assertNotIn('unbound variable', proc.stderr, proc.stderr)
        self.assertIn('SURVIVED rc=0', proc.stdout,
                      f'stdout={proc.stdout!r} stderr={proc.stderr!r}')

    def test_daemon_usable_spool_survives(self) -> None:
        ## Healthy post-pivot state: daemon live, new spool present + writable.
        with tempfile.TemporaryDirectory() as tmp:
            proc = self._run('true', 'false', tmp)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn('SURVIVED', proc.stdout, proc.stderr)

    @unittest.skipIf(os.geteuid() == 0,
                     'root bypasses the -w permission bit, so a non-writable '
                     'directory cannot be simulated as root')
    def test_daemon_present_unwritable_spool_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            os.chmod(tmp, 0o500)
            try:
                proc = self._run('true', 'false', tmp)
            finally:
                os.chmod(tmp, 0o700)
        self.assertNotEqual(proc.returncode, 0, proc.stdout)
        self.assertNotIn('SURVIVED', proc.stdout)
        self.assertIn('not accessible', proc.stderr)
        ## The accessible-but-unwritable case is NOT the pre-pivot case, so it
        ## must not carry the restart/reboot advice.
        self.assertNotIn('pre-upgrade spool location', proc.stderr)


if __name__ == '__main__':
    unittest.main()
