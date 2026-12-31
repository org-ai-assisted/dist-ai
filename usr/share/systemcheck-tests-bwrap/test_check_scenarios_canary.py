#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Isolated scenarios for check_warrant_canary: each reason to skip it, and a
missing, unsafe, invalid, outdated and valid canary file.

They run in a bubblewrap mount namespace with their own /var/lib/canary and
/etc/systemcheck.d. 'stat' is a stub because the file must belong to the account
'canary', which the test host may not have.
"""

import time
import unittest

from systemcheck_testlib import (
    ScenarioTestBase,
    run_check_scenario_isolated,
)

FOLDER = '/var/lib/canary/'
STAMP = FOLDER + 'canary-unixtime.txt'
TEMPLATEVM = ('/run/qubes/this-is-templatevm', '', False)
FOUR_WEEKS = 2419200


class TestWarrantCanary(ScenarioTestBase):
    FILE = 'check_warrant_canary.bsh'

    def _run(self, stamp: str | None = None, env: str = '', stubs: str = '',
             owner: str = 'canary', place=()):
        place = list(place)
        if stamp is not None:
            place.append((STAMP, stamp, False))
        r = run_check_scenario_isolated(
            self.check(self.FILE), 'check_warrant_canary',
            env_setup='unset canary_run SYSTEMCHECK_HARDENED\n'
                      'vm_lower_case_short=gateway\nVM=Whonix-Gateway\n'
                      'live_status_detected=false\nqubes_vm_persistence=\n' + env,
            stubs='leaprun() { return 0; }\n'
                  f"stat() {{ printf '{owner}\\t990\\t{owner}\\t990\\t644\\n'; }}\n"
                  + stubs,
            hide_dirs=['/run/qubes', '/var/lib', '/etc/systemcheck.d',
                       '/usr/local/etc/systemcheck.d'],
            place=place, nounset=True)
        self.assertCleanRun(r)
        return r

    def test_skip_reasons(self) -> None:
        ## The canary is outdated, so a check that is not skipped would fail.
        for text, kwargs in (
                ('Disabled in settings',
                 {'place': [('/etc/systemcheck.d/50_user.conf',
                             'canary=false\n', False)]}),
                ('Skipping on', {'env': 'vm_lower_case_short=workstation'}),
                ('Skipping in live mode', {'env': 'live_status_detected=true'}),
                ('Skipping in Template', {'place': [TEMPLATEVM]}),
                ('Skipping in DispVM', {'env': 'qubes_vm_persistence=none'}),
                ('not running', {'stubs': 'leaprun() { return 1; }'})):
            with self.subTest(text=text):
                r = self._run('1000000000', **kwargs)
                self.assertEqual({'info'}, r.severities())
                self.assertIn(text, r.joined())
                self.assertEqual('0', r.exit_code)

    def test_missing_folder(self) -> None:
        r = self._run()
        self.assertEqual({'info'}, r.severities())
        self.assertIn('permissions issue', r.joined())

    def test_missing_file_does_not_fail_the_run(self) -> None:
        r = self._run(place=[(FOLDER + 'canary.txt', '', False)])
        self.assertEqual({'warning'}, r.severities())
        self.assertIn('does not exist yet', r.joined())
        self.assertEqual('0', r.exit_code)

    def test_file_of_another_account_is_not_used(self) -> None:
        r = self._run(str(int(time.time())), owner='user')
        self.assertIn('permissions issue', r.joined())
        self.assertNotIn('OK.', r.joined())

    def test_read_timeout_fails(self) -> None:
        r = self._run('1000000000', stubs='timeout() { return 124; }')
        self.assertEqual({'error'}, r.severities())
        self.assertIn('timeout reading file', r.joined())
        self.assertEqual('1', r.exit_code)

    def test_invalid_content_fails(self) -> None:
        for stamp, text in (('', 'Unexpected string length'),
                            ('12345', 'Unexpected string length'),
                            ('12345678901', 'Unexpected string length'),
                            ('12345abcde', 'not numeric')):
            with self.subTest(stamp=stamp):
                r = self._run(stamp)
                self.assertEqual({'warning'}, r.severities())
                self.assertIn(text, r.joined())
                self.assertEqual('1', r.exit_code)

    def test_valid_until_four_weeks_old(self) -> None:
        for age, valid in ((0, True), (FOUR_WEEKS - 3600, True),
                           (FOUR_WEEKS + 3600, False)):
            with self.subTest(age=age):
                r = self._run(f'{int(time.time()) - age}\n')
                self.assertEqual(valid, 'OK.' in r.joined())
                self.assertEqual(not valid, 'Stale' in r.joined())
                self.assertEqual(not valid, r.has_severity('warning'))
                self.assertEqual('0' if valid else '1', r.exit_code)

    def test_problems_are_reported_only_when_verbose(self) -> None:
        for stamp in ('1000000000', '12345'):
            with self.subTest(stamp=stamp):
                r = self._run(stamp, env='verbose=0')
                self.assertEqual([], r.records)
                self.assertEqual('0', r.exit_code)


if __name__ == '__main__':
    unittest.main()
