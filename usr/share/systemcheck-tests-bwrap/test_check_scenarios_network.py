#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Isolated scenarios for check_stream_isolation, check_control_port_filter_running
and check_network_interfaces. They run in a bubblewrap mount namespace because
all of them look for the Qubes TemplateVM marker, and check_network_interfaces
calls a program by its absolute path.
"""

import unittest

from systemcheck_testlib import (
    ScenarioTestBase,
    run_check_scenario_isolated,
)

HIDE_QUBES = ['/run/qubes']
TEMPLATEVM = ('/run/qubes/this-is-templatevm', '', False)


class TestStreamIsolation(ScenarioTestBase):
    FILE = 'check_stream_isolation.bsh'
    ENV = ('vm_lower_case_short=workstation\nVM=Whonix-Workstation\n'
           'leak_tests=true\nNOT_USING_TOR=0\n'
           'CHECK_TOR_RESULT_SOCKS_PORT=True\nCHECK_TOR_RESULT_TRANS_PORT=True\n'
           'IP_SOCKS_PORT=192.0.2.1\nIP_TRANS_PORT=192.0.2.2\n')

    def _run(self, env: str = '', place=()):
        r = run_check_scenario_isolated(
            self.check(self.FILE), 'check_stream_isolation',
            env_setup=self.ENV + env, hide_dirs=HIDE_QUBES, place=place,
            nounset=True)
        self.assertCleanRun(r)
        return r

    def test_not_applicable_or_silent(self) -> None:
        for env in ('vm_lower_case_short=machine', 'silent=3', 'silent=2'):
            with self.subTest(env=env):
                r = self._run(env)
                self.assertEqual([], r.records)
                self.assertEqual('0', r.exit_code)

    def test_skipped_without_leak_tests(self) -> None:
        r = self._run('leak_tests=false')
        self.assertEqual({'info'}, r.severities())
        self.assertIn('--leak-tests', r.joined())
        self.assertEqual('0', r.exit_code)

    def test_different_addresses_are_functional(self) -> None:
        r = self._run()
        self.assertEqual({'info'}, r.severities())
        self.assertIn('Functional', r.joined())
        self.assertEqual('0', r.exit_code)

    def test_different_addresses_without_tor(self) -> None:
        r = self._run('NOT_USING_TOR=1')
        self.assertIn('Tor not detected', r.joined())
        self.assertNotIn('Functional', r.joined())

    def test_same_address_is_not_called_functional(self) -> None:
        r = self._run('IP_TRANS_PORT=192.0.2.1')
        self.assertEqual({'info'}, r.severities())
        self.assertIn('have the same IP', r.joined())
        self.assertNotIn('Functional', r.joined())

    def test_socks_port_failure_fails(self) -> None:
        r = self._run('CHECK_TOR_RESULT_SOCKS_PORT=')
        self.assertEqual({'error'}, r.severities())
        self.assertIn('SocksPort test failed', r.joined())
        self.assertEqual('1', r.exit_code)

    def test_socks_port_failure_in_template_is_expected(self) -> None:
        r = self._run('CHECK_TOR_RESULT_SOCKS_PORT=', place=[TEMPLATEVM])
        self.assertEqual({'info'}, r.severities())
        self.assertEqual('0', r.exit_code)

    def test_trans_port_failure(self) -> None:
        for vm, severity in (('Whonix-Gateway', 'info'),
                             ('Whonix-Workstation', 'error')):
            with self.subTest(vm=vm):
                r = self._run(f'VM={vm}\nCHECK_TOR_RESULT_TRANS_PORT=')
                self.assertEqual({severity}, r.severities())
                self.assertIn('TransPort test failed', r.joined())


class TestControlPortFilter(ScenarioTestBase):
    FILE = 'check_control_port_filter.bsh'

    def _run(self, answers: str, env: str = '', place=()):
        """answers: bash run for each status query; 'calls' is its number."""
        r = run_check_scenario_isolated(
            self.check(self.FILE),
            'check_control_port_filter_running; echo "calls=${calls}"',
            env_setup='VM=Whonix-Gateway\ncalls=0\nlastpid=\n'
                      'booted_in_sysmaint_session=false\n'
                      'user_sysmaint_split_installed=true\n' + env,
            stubs='leaprun() { calls=$(( calls + 1 )); ' + answers + '; }\n'
                  'sleep() { :; }',
            hide_dirs=HIDE_QUBES, place=place, nounset=True)
        self.assertCleanRun(r)
        return r

    def test_running(self) -> None:
        r = self._run('return 0')
        self.assertEqual({'info'}, r.severities())
        self.assertIn('OK.', r.joined())
        self.assertIn('calls=1\n', r.stdout)
        self.assertEqual('0', r.exit_code)

    def test_starts_late(self) -> None:
        r = self._run('[ "${calls}" -ge 3 ]')
        self.assertFalse(r.has_severity('error'))
        self.assertIn('Waiting up to 30 seconds', r.joined())
        self.assertIn('OK.', r.joined())
        self.assertIn('calls=3\n', r.stdout)
        self.assertEqual('0', r.exit_code)

    def test_never_starts_fails_after_the_limit(self) -> None:
        r = self._run('return 1')
        self.assertTrue(r.has_severity('error'))
        self.assertIn('onion-grater service not running', r.joined())
        self.assertIn('systemctl restart onion-grater', r.joined())
        self.assertIn('calls=30\n', r.stdout)
        self.assertEqual('1', r.exit_code)

    def test_only_on_a_running_gateway(self) -> None:
        for env, place in (('VM=Whonix-Workstation', ()), ('', [TEMPLATEVM])):
            with self.subTest(env=env):
                r = self._run('return 1', env, place)
                self.assertEqual([], r.records)
                self.assertIn('calls=0\n', r.stdout)
                self.assertEqual('0', r.exit_code)


class TestNetworkInterfaces(ScenarioTestBase):
    FILE = 'check_network_interfaces.bsh'

    def _run(self, vm: str, down: str = '', network: bool = True, env: str = '',
             place=()):
        """down: the interfaces whose carrier cannot be read."""
        access = ('/usr/libexec/helper-scripts/check-network-access',
                  f'#!/bin/bash\nexit {0 if network else 1}\n', True)
        r = run_check_scenario_isolated(
            self.check(self.FILE),
            'check_network_interfaces; '
            'echo "found=${systemcheck_external_network_found}"',
            env_setup=f'vm_lower_case_short={vm}\nqubes_detected=false\n'
                      'systemcheck_external_network_found=unknown\n'
                      'booted_in_sysmaint_session=false\n'
                      f'user_sysmaint_split_installed=true\n{env}',
            stubs=f'leaprun() {{ [[ " {down} " != *" ${{1%-carrier}} "* ]]; }}',
            hide_dirs=HIDE_QUBES, bind_files=[access], place=place, nounset=True)
        self.assertCleanRun(r)
        return r

    def test_kicksecure(self) -> None:
        r = self._run('machine')
        self.assertEqual({'info'}, r.severities())
        self.assertIn('found=true\n', r.stdout)
        self.assertEqual('0', r.exit_code)
        r = self._run('machine', network=False)
        self.assertEqual({'warning'}, r.severities())
        self.assertIn('No external network interface', r.joined())
        self.assertIn('found=false\n', r.stdout)
        self.assertEqual('1', r.exit_code)

    def test_whonix_interfaces_up(self) -> None:
        ## A Workstation has no eth1, so its state must not matter.
        for vm, down in (('gateway', ''), ('workstation', 'eth1')):
            with self.subTest(vm=vm):
                r = self._run(vm, down)
                self.assertEqual({'info'}, r.severities())
                self.assertIn('found=true\n', r.stdout)
                self.assertEqual('0', r.exit_code)

    def test_eth0_down(self) -> None:
        for vm in ('gateway', 'workstation'):
            with self.subTest(vm=vm):
                r = self._run(vm, 'eth0')
                self.assertEqual({'warning'}, r.severities())
                self.assertIn('<code>eth0</code> not up', r.joined())
                self.assertIn('found=false\n', r.stdout)
                self.assertEqual('1', r.exit_code)

    def test_eth1_down_on_gateway(self) -> None:
        for qubes in ('false', 'true'):
            with self.subTest(qubes=qubes):
                r = self._run('gateway', 'eth1', env=f'qubes_detected={qubes}')
                self.assertEqual({'warning'}, r.severities())
                self.assertIn('<code>eth1</code> not up', r.joined())
                self.assertEqual(qubes == 'true',
                                 'provides network' in r.joined())
                self.assertIn('found=unknown\n', r.stdout)
                self.assertEqual('1', r.exit_code)

    def test_template_is_not_checked(self) -> None:
        r = self._run('gateway', 'eth0 eth1', place=[TEMPLATEVM])
        self.assertEqual([], r.records)
        self.assertIn('found=unknown\n', r.stdout)
        self.assertEqual('0', r.exit_code)


if __name__ == '__main__':
    unittest.main()
