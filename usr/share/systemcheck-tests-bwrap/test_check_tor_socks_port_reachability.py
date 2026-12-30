#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
check_tor_socks_port_reachability while the firewall of Whonix-Workstation blocks
networking until time synchronization is done (whonix-firewall-timesync.path):
the test is left out with a message, not reported as an unexpected error.
"""

import unittest

from systemcheck_testlib import (
    ScenarioResult,
    ScenarioTestBase,
    run_check_scenario_isolated,
)

SYNCED = ('/run/sdwdate/first_success', '', False)


class TestTorSocksPortReachability(ScenarioTestBase):
    FILE = 'check_tor_socks_port_reachability.bsh'

    def run_check(self, vm: str, setting: str, curl_rc: int,
                  synced: bool = False) -> ScenarioResult:
        r = run_check_scenario_isolated(
            self.check(self.FILE), 'check_tor_socks_port_reachability',
            env_setup=(f'verbose=1\nVM={vm}\nCURL=fake_curl\nCURL_VERBOSE=""\n'
                       'TEMP_DIR=/nonexistent\ncheck_socks_port_open_test=0'),
            ## is-enabled exits zero for a static unit, too, which is not an enabled one.
            ## With --root=/ the AppArmor profile would deny reading the unit files.
            stubs=(f'fake_curl() {{ return {curl_rc}; }}\n'
                   'systemctl() {\n'
                   '  [ "$*" = "is-enabled whonix-firewall-timesync.path" ] || return 99\n'
                   f'  echo "{setting}"\n'
                   f'  case "{setting}" in enabled*|static) return 0 ;; esac\n'
                   '  return 1\n'
                   '}'),
            hide_dirs=['/run/qubes', '/run/sdwdate'],
            place=[SYNCED] if synced else [], nounset=True)
        self.assertCleanRun(r)
        return r

    def test_blocked_workstation_is_skipped(self) -> None:
        for setting in ('enabled', 'enabled-runtime'):
            with self.subTest(setting=setting):
                r = self.run_check('Whonix-Workstation', setting, 56)
                self.assertEqual(r.severities(), {'info'})
                self.assertIn('Skipped', r.joined())
                self.assertIn('until time synchronization is done', r.joined())
                self.assertEqual(r.exit_code, '0')

    def test_failure_is_reported_when_not_blocked(self) -> None:
        ## A skip here would hide a real failure.
        for vm, setting, synced in (
                ('Whonix-Workstation', 'enabled', True),
                ('Whonix-Workstation', 'disabled', False),
                ('Whonix-Workstation', 'masked', False),
                ('Whonix-Workstation', 'static', False),
                ('Whonix-Workstation', 'not-found', False),
                ('Whonix-Gateway', 'enabled', False)):
            with self.subTest(vm=vm, setting=setting, synced=synced):
                r = self.run_check(vm, setting, 56, synced)
                self.assertTrue(r.has_severity('error'))
                self.assertIn('Unexpected error', r.joined())
                self.assertEqual(r.exit_code, '1')

    def test_blocked_gateway_is_still_tested(self) -> None:
        r = self.run_check('Whonix-Gateway', 'enabled', 22)
        self.assertIn('Reachable.', r.joined())
        self.assertEqual(r.exit_code, '0')

    def test_timeout_blames_the_gateway_only_on_the_workstation(self) -> None:
        for vm, blamed in (('Whonix-Workstation', True), ('Whonix-Gateway', False)):
            with self.subTest(vm=vm):
                r = self.run_check(vm, 'disabled', 28)
                self.assertTrue(r.has_severity('warning'))
                self.assertEqual('Gateway likely powered off' in r.joined(), blamed)
                self.assertEqual(r.exit_code, '1')


if __name__ == '__main__':
    unittest.main()
