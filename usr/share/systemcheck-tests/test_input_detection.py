#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
input_detection() GUI/CLI auto-detection (preparation.bsh).

The stdin-not-a-terminal AUTO branch emits GUI output only when a CONSUMER --
the msgcollector GUI daemon -- is present to render AND reap it, probed via
msgdispatcher_pid_check ('systemctl --user is-active msgcollector-gui.service'),
NOT via DISPLAY (the confined run does not receive it; the daemon is the
authority on consumption, and its unit is Type=notify so is-active is
authoritative). Without a consumer, GUI output would drop spool files nothing
reaps -- so the auto branch sets GUI=false there. Explicit --gui/--cli stay hard
overrides.

Drives the REAL input_detection by SOURCING preparation.bsh (siblings resolve via
${SYSTEMCHECK_REPO}/${HELPER_SCRIPTS_PATH}) and stubbing the msgcollector consumer
probe; stdin is /dev/null so '[ -t 0 ]' is false (the auto branch, not the tty
branch).
"""

import shlex
import subprocess
import unittest

from systemcheck_testlib import SystemcheckTestBase


class TestInputDetectionConsumerGate(SystemcheckTestBase):
    def _detect(self, pid_rc: int, cli: str, gui: str) -> dict:
        """Source preparation.bsh, stub the consumer probe to return pid_rc,
        preset CLI/GUI, run input_detection with stdin NOT a tty, and return the
        resolved CLI / GUI / input_auto."""
        script = '\n'.join([
            'set -o errexit',
            'set -o nounset',
            'set -o pipefail',
            'set -o errtrace',
            'shopt -s inherit_errexit',
            'export LC_ALL=C',
            ## has.bsh: 'has' is called at source time by uwt_tool.bsh.
            'source "${HELPER_SCRIPTS_PATH:-}/usr/libexec/helper-scripts/has.bsh"',
            ## Globals input_detection reads/writes (systemcheck owns them live).
            'systemcheck_autostart_functions=""',
            'input_auto=""',
            'input_msg=""',
            'output_x=""',
            'output_cli=""',
            f'source {shlex.quote(self.preparation)}',
            ## Shadow the msgcollector consumer probe (systemcheck sources it
            ## separately; here it is the stub that selects daemon-present (0) vs
            ## no-daemon (1)).
            f'msgdispatcher_pid_check() {{ return {pid_rc}; }}',
            f'CLI={shlex.quote(cli)}',
            f'GUI={shlex.quote(gui)}',
            'input_detection </dev/null',
            'printf "CLI=%s\\nGUI=%s\\nINPUT_AUTO=%s\\n" '
            + '"${CLI}" "${GUI}" "${input_auto}"',
        ])
        proc = subprocess.run(['bash', '-c', script], capture_output=True,
                              text=True, stdin=subprocess.DEVNULL, timeout=30)
        self.assertNotIn('unbound variable', proc.stderr, proc.stderr)
        self.assertEqual(
            proc.returncode, 0,
            f'input_detection harness failed (rc={proc.returncode}):\n{proc.stderr}')
        out = {}
        for line in proc.stdout.splitlines():
            key, sep, value = line.partition('=')
            if sep:
                out[key] = value
        return out

    def test_auto_daemon_active_enables_gui(self) -> None:
        res = self._detect(pid_rc=0, cli='', gui='')
        self.assertEqual(res['GUI'], 'true', res)
        self.assertEqual(res['CLI'], 'true', res)
        self.assertEqual(res['INPUT_AUTO'], 'true', res)

    def test_auto_no_daemon_disables_gui(self) -> None:
        ## The regression guard: no consuming daemon -> no GUI output (no orphan
        ## spool files), but CLI output stays. Old code set GUI=true here
        ## unconditionally.
        res = self._detect(pid_rc=1, cli='', gui='')
        self.assertEqual(res['GUI'], 'false', res)
        self.assertEqual(res['CLI'], 'true', res)
        self.assertEqual(res['INPUT_AUTO'], 'true', res)

    def test_explicit_gui_overrides_probe(self) -> None:
        ## --gui is a hard override: GUI on even when the probe says no daemon.
        res = self._detect(pid_rc=1, cli='', gui='true')
        self.assertEqual(res['GUI'], 'true', res)
        self.assertEqual(res['CLI'], 'false', res)
        self.assertEqual(res['INPUT_AUTO'], 'false', res)

    def test_explicit_cli_overrides_probe(self) -> None:
        ## --cli is a hard override: GUI off even when the probe says daemon up.
        res = self._detect(pid_rc=0, cli='true', gui='')
        self.assertEqual(res['GUI'], 'false', res)
        self.assertEqual(res['CLI'], 'true', res)
        self.assertEqual(res['INPUT_AUTO'], 'false', res)

    def test_explicit_both_gui_and_cli(self) -> None:
        res = self._detect(pid_rc=1, cli='true', gui='true')
        self.assertEqual(res['GUI'], 'true', res)
        self.assertEqual(res['CLI'], 'true', res)
        self.assertEqual(res['INPUT_AUTO'], 'false', res)


if __name__ == '__main__':
    unittest.main()
