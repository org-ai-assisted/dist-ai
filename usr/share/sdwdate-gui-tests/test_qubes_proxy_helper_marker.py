#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
sdwdate-gui-qubes-proxy-helper must remove its failure marker when it starts.

sdwdate-gui.ConnectCheck answers 'q' (server disabled) while the marker exists,
so a marker left by a failed attempt would disable the client during the next one.
"""

# pylint: disable=invalid-name

import unittest

from bash_harness_common import locate_script, run_sourced

MARKER = '/run/sdwdate-gui-qubes-proxy-helper-failed'


class TestFailureMarker(unittest.TestCase):
    """The marker is cleared at startup and set again on failure."""

    def test_marker_cleared_before_new_attempt(self) -> None:
        """Startup removes the marker before the failing attempt sets it."""

        ## safe-rm and touch are shadowed: the real marker path needs root.
        ## The first config read is shadowed to fail: it marks where the attempt
        ## begins and ends the script before its endless wait for the socket.
        result = run_sourced(
            locate_script('sdwdate-gui-qubes-proxy-helper'),
            '''
            safe-rm() { printf 'REMOVE %s\\n' "${@: -1}"; }
            touch() { printf 'CREATE %s\\n' "${@: -1}"; }
            exec 3>&1
            /usr/libexec/sdwdate-gui/sdwdate-gui-config-read() {
              printf 'ATTEMPT %s\\n' "/run/sdwdate-gui-qubes-proxy-helper-failed" >&3
              return 1
            }
            source "${SDWDATE_GUI_SCRIPT}"
            ''',
        )
        events = [
            line for line in result.stdout.splitlines() if MARKER in line
        ]
        self.assertEqual(
            events,
            [f'REMOVE {MARKER}', f'ATTEMPT {MARKER}', f'CREATE {MARKER}'],
            result.stderr,
        )
        self.assertNotEqual(result.returncode, 0, result.stderr)


if __name__ == '__main__':
    unittest.main()
