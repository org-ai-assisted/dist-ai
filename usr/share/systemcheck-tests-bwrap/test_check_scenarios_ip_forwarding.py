#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Isolated scenario tests for check_ip_forwarding_disabled, which runs on
Whonix-Gateway only. The values are supplied by a 'cat' stub that answers only
for the paths the kernel really has, so a check of a wrong path is not hidden.
"""

import os
import unittest

from systemcheck_testlib import (
    ScenarioTestBase,
    run_check_scenario_isolated,
)

FILE = 'check_ip_forwarding_disabled.bsh'
IPV4 = '/proc/sys/net/ipv4/ip_forward'
IPV6 = '/proc/sys/net/ipv6/conf/all/forwarding'
IPV4_INTERFACE = '/proc/sys/net/ipv4/conf/*/forwarding'
IPV6_INTERFACE = '/proc/sys/net/ipv6/conf/*/force_forwarding'


class TestIpForwarding(ScenarioTestBase):
    def _run(self, ipv4: str, ipv6: str, ipv6_exists: bool = True,
             ipv4_interface: str = '0', ipv6_interface: str = '0',
             ipv6_interface_exists: bool = True, vanish: bool = False,
             ipv4_default: str = '0', ipv6_default: str = '0'):
        ## '[' is a builtin: a function of that name shadows it, so that the
        ## result does not depend on the IPv6 support of the test machine.
        ## An unmatched pattern stays as it is, so the stub also answers for the
        ## pattern on a kernel without 'force_forwarding'.
        ipv6_rc = 0 if ipv6_exists else 1
        interface_rc = 0 if ipv6_interface_exists else 1
        ## An empty value stands for a file that exists but cannot be read.
        ipv4_read = (f'echo {ipv4}' if ipv4 else
                     'echo "cat: Permission denied" >&2; return 1')
        return run_check_scenario_isolated(
            self.check(FILE), 'check_ip_forwarding_disabled',
            env_setup='verbose=1\nNO_EXIT_ON_IP_FORWARDING_DETECTION=0',
            stubs=('declare -A seen\n'
                   f'cat() {{ case "$1" in {IPV4}) {ipv4_read} ;; '
                   f'{IPV6}) echo {ipv6} ;; '
                   ## 'all' must not decide.
                   '/proc/sys/net/*/conf/all/*) echo 1 ;; '
                   f'/proc/sys/net/ipv4/conf/default/*) echo {ipv4_default} ;; '
                   f'/proc/sys/net/ipv6/conf/default/*) echo {ipv6_default} ;; '
                   f'{IPV4_INTERFACE}) echo {ipv4_interface} ;; '
                   f'{IPV6_INTERFACE}) echo {ipv6_interface} ;; *) command cat "$@" ;; esac; }}\n'
                   f'[() {{ local a=("$@"); if builtin [ "${{a[-2]}}" = "{IPV6}" ] '
                   '&& builtin [ "${a[-3]}" = "-f" ]; then '
                   f'if builtin [ "${{a[0]}}" = "!" ]; then return {1 - ipv6_rc}; fi; '
                   f'return {ipv6_rc}; fi; '
                   ## The first look finds an interface, the next one does not.
                   f'if {str(vanish).lower()} && [[ "${{a[-2]}}" = {IPV4_INTERFACE} ]] '
                   '&& builtin [ "${a[-3]}" = "-f" ]; then '
                   'local path="${a[-2]}"; seen[${path}]=$(( ${seen[${path}]:-0} + 1 )); '
                   'if builtin [ "${a[0]}" = "!" ]; then builtin [ "${seen[${path}]}" -gt 1 ]; '
                   'else builtin [ "${seen[${path}]}" -le 1 ]; fi; return; fi; '
                   f'if [[ "${{a[-2]}}" = {IPV6_INTERFACE} ]] '
                   '&& builtin [ "${a[-3]}" = "-f" ]; then '
                   f'if builtin [ "${{a[0]}}" = "!" ]; then return {1 - interface_rc}; fi; '
                   f'return {interface_rc}; fi; builtin [ "$@"; }}\n'
                   'cleanup() { printf "CLEANUP %s\\n" "$1"; }'),
            place=[('/usr/share/anon-gw-base-files/gateway', '', False)])

    def test_both_disabled_is_ok(self) -> None:
        r = self._run('0', '0')
        self.assertCleanRun(r)
        self.assertIn(f'{IPV4} is 0', r.joined())
        self.assertIn(f'{IPV6} is 0', r.joined())
        self.assertFalse(r.has_severity('error'))
        self.assertEqual(r.exit_code, '0')

    def test_either_enabled_aborts(self) -> None:
        for ipv4, ipv6 in (('1', '0'), ('0', '1')):
            with self.subTest(ipv4=ipv4, ipv6=ipv6):
                r = self._run(ipv4, ipv6)
                self.assertCleanRun(r)
                self.assertTrue(r.has_severity('error'))
                self.assertIn('CLEANUP 1', r.stdout)
                self.assertEqual(r.exit_code, '1')

    def test_one_interface_enabled_aborts(self) -> None:
        for ipv4, ipv6, name in (('1', '0', 'ipv4/conf/'),
                                 ('0', '1', 'ipv6/conf/')):
            with self.subTest(name=name):
                r = self._run('0', '0', ipv4_interface=ipv4,
                              ipv6_interface=ipv6)
                self.assertCleanRun(r)
                self.assertTrue(r.has_severity('error'))
                self.assertRegex(r.joined(), f'Detected: <code>[^<]*{name}(?!all/)')
                self.assertIn('CLEANUP 1', r.stdout)
                self.assertEqual(r.exit_code, '1')

    def test_value_for_new_interfaces_aborts(self) -> None:
        ipv4_default = IPV4_INTERFACE.replace('*', 'default')
        ipv6_default = IPV6_INTERFACE.replace('*', 'default')
        cases = [('1', '0', ipv4_default)]
        ## The stub cannot add a file that the running kernel does not have.
        if os.path.isfile(ipv6_default):
            cases.append(('0', '1', ipv6_default))
        for ipv4, ipv6, path in cases:
            with self.subTest(path=path):
                r = self._run('0', '0', ipv4_default=ipv4, ipv6_default=ipv6)
                self.assertCleanRun(r)
                self.assertTrue(r.has_severity('error'))
                self.assertIn(f'Detected: <code>{path} is 1.', r.joined())
                self.assertIn('CLEANUP 1', r.stdout)
                self.assertEqual(r.exit_code, '1')

    def test_unreadable_value_aborts_and_says_so(self) -> None:
        r = self._run('', '0')
        self.assertCleanRun(r)
        self.assertTrue(r.has_severity('error'))
        self.assertIn(f'{IPV4} could not be read.', r.joined())
        self.assertIn('CLEANUP 1', r.stdout)
        self.assertEqual(r.exit_code, '1')

    def test_removed_interface_is_ignored(self) -> None:
        r = self._run('0', '0', ipv4_interface='1', vanish=True)
        self.assertCleanRun(r)
        self.assertFalse(r.has_severity('error'))
        self.assertEqual(r.exit_code, '0')

    def test_kernel_without_force_forwarding_is_ok(self) -> None:
        r = self._run('0', '0', ipv6_interface_exists=False)
        self.assertCleanRun(r)
        self.assertNotIn('force_forwarding', r.joined())
        self.assertFalse(r.has_severity('error'))
        self.assertEqual(r.exit_code, '0')

    def test_kernel_without_ipv6_is_ok(self) -> None:
        r = self._run('0', '0', ipv6_exists=False,
                      ipv6_interface_exists=False)
        self.assertCleanRun(r)
        self.assertIn('IPv6 is disabled', r.joined())
        self.assertFalse(r.has_severity('error'))
        self.assertEqual(r.exit_code, '0')

    def test_paths_exist_on_a_real_kernel(self) -> None:
        self.assertTrue(os.path.isfile(IPV4))
        if os.path.isdir('/proc/sys/net/ipv6'):
            self.assertTrue(os.path.isfile(IPV6))


if __name__ == '__main__':
    unittest.main()
