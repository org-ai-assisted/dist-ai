#!/usr/bin/python3 -Bsu

## Copyright (C) 2027 - 2027 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
check_privleap_group_membership: "no action needed" and the warning that asks for an
action never appear together. /run is an empty tmpfs; the privleapd socket is created in it.
"""

import unittest

from systemcheck_testlib import (
    ScenarioTestBase,
    run_check_scenario_isolated,
)

FILE = 'check_privilege_escalation_tool.bsh'

SOCKET = (
    'mkdir -p /run/privleapd/comm\n'
    'python3 -c \'import os, socket; '
    'socket.socket(socket.AF_UNIX).bind("/run/privleapd/comm/%d" % os.getuid())\'\n'
)


class TestPrivleapGroup(ScenarioTestBase):

    def _run(self, groups: str, stubs: str = ''):
        r = run_check_scenario_isolated(
            self.check(FILE), 'check_privleap_group_membership',
            env_setup='verbose=1\nwho_ami="$(id -u)"\n'
                      'id() { command id -u; }\n',
            stubs='groups() { echo "%s"; }\n' % groups + stubs,
            hide_dirs=['/run'])
        self.assertCleanRun(r)
        return r

    def test_member(self) -> None:
        r = self._run('user privleap')
        self.assertIn('<font color="green">Yes</font>', r.joined())
        self.assertFalse(r.has_severity('warning'))

    def test_no_member_with_access_needs_no_action(self) -> None:
        r = self._run('user sudo', SOCKET)
        self.assertIn('<font color="orange">No</font> (no action needed)', r.joined())
        self.assertFalse(r.has_severity('warning'))

    def test_no_member_without_access_only_warns(self) -> None:
        r = self._run('user')
        self.assertTrue(r.has_severity('warning'))
        self.assertIn('cannot use', r.joined())
        self.assertNotIn('no action needed', r.joined())


if __name__ == '__main__':
    unittest.main()
