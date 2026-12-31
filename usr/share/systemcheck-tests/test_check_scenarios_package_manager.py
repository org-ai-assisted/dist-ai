#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Scenario tests for check_package_manager_running: the text and the progress bar
shown while another package manager is in use.
"""

import re
import unittest

from systemcheck_testlib import (
    ScenarioTestBase,
    run_check_scenario,
)

FILE = 'check_package_manager_running.bsh'

## Prints every call to the graphical output; the time passes without waiting.
STUBS = (
    'output_x=window\n'
    'window() { __systemcheck_rec "$@"; '
    'while [ "$#" -gt 0 ]; do '
    'if [ "$1" = "--progressx" ]; then printf "PROGRESS %s\\n" "$2"; fi; '
    'shift; done; }\n'
    'sleep() { :; }\n'
    'TITLE_X=title\n'
    'polls=0\n'
)
ALWAYS_BUSY = 'check_package_manager_running_helper() { return 1; }\n'
BUSY_TWICE = ('check_package_manager_running_helper() { '
              'polls="$(( polls + 1 ))"; [ "${polls}" -gt 2 ]; }\n')


class TestPackageManagerWait(ScenarioTestBase):
    def _run(self, helper: str, wait_max: str):
        r = run_check_scenario(
            self.check(FILE), 'check_package_manager_running',
            env_setup=f'verbose=1\nsystemcheck_package_manager_wait_max={wait_max}',
            stubs=STUBS + helper)
        self.assertCleanRun(r)
        progress = [int(p) for p in re.findall(r'^PROGRESS (\d+)$', r.stdout,
                                               re.MULTILINE)]
        return r, progress

    def test_bar_advances_and_closes_only_at_the_end(self) -> None:
        ## msgcollector closes the progress bar at 100.
        r, progress = self._run(ALWAYS_BUSY, '40')
        self.assertEqual([25, 50, 75, 99, 100], progress)
        self.assertTrue(r.has_severity('warning'))
        self.assertIn('still appears to be in use after about 40 seconds',
                      r.joined())

    def test_limit_that_is_no_multiple_of_the_interval(self) -> None:
        _r, progress = self._run(ALWAYS_BUSY, '15')
        self.assertEqual([66, 99, 100], progress)

    def test_finished_in_time(self) -> None:
        r, progress = self._run(BUSY_TWICE, '1200')
        self.assertEqual([0, 1, 100], progress)
        self.assertFalse(r.has_severity('warning'))
        self.assertIn('None running', r.joined())

    def test_text_names_the_limit(self) -> None:
        for wait_max, expected in (('1200', 'about 20 minutes at the latest'),
                                   ('1201', 'about 21 minutes at the latest'),
                                   ## 2^64: not usable, so the default applies
                                   ('18446744073709551616',
                                    'about 20 minutes at the latest'),
                                   ('90', 'about 90 seconds at the latest')):
            with self.subTest(wait_max=wait_max):
                r, _progress = self._run(BUSY_TWICE, wait_max)
                self.assertEqual(
                    2, r.joined().count(expected),
                    'expected in the window and in the terminal text')
                self.assertEqual(1, r.joined().count('The bar shows'),
                                 'the terminal has no bar')


if __name__ == '__main__':
    unittest.main()
