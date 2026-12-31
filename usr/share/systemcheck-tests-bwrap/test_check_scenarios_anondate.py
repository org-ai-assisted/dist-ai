#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Isolated scenarios for check_anondate_do and check_anondate_show: the state of
the Tor consensus, the clock compared with it, and the owner of the Tor folder.

They run in a bubblewrap mount namespace because both functions are gated on the
Whonix-Gateway marker and the Qubes TemplateVM marker. leaprun is a stub that
answers like the 'anondate' actions.
"""

import unittest

from systemcheck_testlib import (
    ScenarioTestBase,
    run_check_scenario_isolated,
)

GATEWAY = ('/usr/share/anon-gw-base-files/gateway', '', False)
TEMPLATEVM = ('/run/qubes/this-is-templatevm', '', False)
MIDDLE = '2026-01-01 12:00:00'


class TestAnondate(ScenarioTestBase):
    FILE = 'check_anondate.bsh'

    def _run(self, consensus: str = 'verified', in_range: bool = True,
             owner: str = 'debian-tor', verbose: int = 1,
             call: str = 'check_anondate_do', place=(GATEWAY,)):
        stubs = (
            'cleanup() { echo "CLEANUP $*"; }\n'
            'leaprun() {\n'
            '  case "$1" in\n'
            f'    anondate-{consensus}-only-has-consensus) return 0 ;;\n'
            f'    anondate-{consensus}-only-current-time-in-valid-range)'
            f' return {0 if in_range else 1} ;;\n'
            f'    anondate-{consensus}-only-show-middle-range)'
            f' echo "{MIDDLE}" ;;\n'
            f'    anondate-{consensus}-only-show-valid-*) echo "$1" ;;\n'
            f'    anondate-{consensus}-only-user-permission) echo "{owner}" ;;\n'
            f'    anondate-{consensus}-only-group-permission)'
            ' echo "debian-tor" ;;\n'
            '    *) return 1 ;;\n'
            '  esac\n'
            '}')
        r = run_check_scenario_isolated(
            self.check(self.FILE),
            f'{call}; echo "date=${{anondate_suggested_date:-}}"; '
            'echo "advice=${anondate_recommendation:+set}"; '
            'echo "debug=${anondate_debugging_information:-}"',
            env_setup=f'export LC_ALL=C\nverbose={verbose}\n'
                      'start_menu_instructions_system_first_part="Start Menu"',
            stubs=stubs, hide_dirs=['/run/qubes', '/usr/share/anon-gw-base-files'],
            place=place, nounset=True)
        self.assertCleanRun(r)
        return r

    def test_verified_and_in_range_needs_no_advice(self) -> None:
        r = self._run(verbose=0)
        self.assertEqual([], r.records)
        self.assertIn('advice=\n', r.stdout)
        self.assertEqual('0', r.exit_code)

    def test_wrong_time_gives_advice(self) -> None:
        for consensus in ('verified', 'unverified'):
            with self.subTest(consensus=consensus):
                r = self._run(consensus, in_range=False, verbose=0)
                self.assertIn('advice=set\n', r.stdout)
                self.assertIn(f'date={MIDDLE}\n', r.stdout)
                self.assertEqual('0', r.exit_code)

    def test_debugging_information(self) -> None:
        for consensus, in_range in (('verified', True), ('verified', False),
                                    ('unverified', True)):
            with self.subTest(consensus=consensus, in_range=in_range):
                r = self._run(consensus, in_range)
                self.assertIn(f'<code>{consensus}</code>', r.stdout)
                self.assertIn('current_time_in_valid_range: '
                              f'<code>{str(in_range).lower()}</code>', r.stdout)
                self.assertIn(f'<code>{MIDDLE}</code>', r.stdout)

    def test_no_consensus_suggests_the_current_time(self) -> None:
        r = self._run('none')
        self.assertEqual([], r.records)
        self.assertIn('tor_consensus_status       : <code>none</code>', r.stdout)
        self.assertRegex(r.stdout, r'date=\w+ \w+ .* UTC 20\d\d\n')
        self.assertEqual('0', r.exit_code)

    def test_wrong_folder_owner_fails(self) -> None:
        r = self._run('unverified', owner='root')
        self.assertEqual({'error'}, r.severities())
        self.assertIn('faulty permissions', r.joined())
        self.assertIn('<code>root</code>', r.joined())
        self.assertIn('CLEANUP 1\n', r.stdout)
        self.assertEqual('1', r.exit_code)

    def test_only_on_a_running_gateway(self) -> None:
        for call in ('check_anondate_do', 'check_anondate_show'):
            for place in ((), (GATEWAY, TEMPLATEVM)):
                with self.subTest(call=call, place=place):
                    r = self._run('unverified', owner='root', call=call,
                                  place=place)
                    self.assertEqual([], r.records)
                    self.assertIn('debug=\n', r.stdout)
                    self.assertEqual('0', r.exit_code)

    def test_show_prints_only_when_verbose(self) -> None:
        r = self._run(call='check_anondate_show')
        self.assertEqual({'info'}, r.severities())
        self.assertIn('tor_consensus_status', r.joined())
        r = self._run(call='check_anondate_show', verbose=0)
        self.assertEqual([], r.records)


if __name__ == '__main__':
    unittest.main()
