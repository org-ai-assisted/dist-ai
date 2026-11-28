#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Regression: check_privilege_escalation_tool.bsh checks sudo/pkexec on BOTH paths.

- The privleap stack is verified via leaprun (non-setuid socket client), in any
  case: privleapd --check-config, leaprun check-privleap,
  leaprun check-privleap-environment-variables, leaprun check-sudo, and (gated by
  use_pkexec) leaprun check-pkexec.
- The USER-FACING setuid path is ALSO verified DIRECTLY (sudo / pkexec run as the
  user). leaprun runs the tool through root-owned privleapd (effective UID 0),
  where sudo/pkexec skip their setuid-installation self-check -- so a stripped
  setuid bit is invisible to the leaprun checks; the direct probes catch it.
  systemcheck does NOT run under no_new_privs, so a setuid exec works normally.

Locked here:
  * both the leaprun checks AND the direct sudo/pkexec probes run;
  * the direct probe uses the real command (sudo ... ; pkexec pkexec-test), not a
    leaprun action;
  * use_pkexec=no suppresses BOTH pkexec checks (direct and leaprun), but leaves
    the sudo checks.

The subject is resolved by systemcheck_testlib (SYSTEMCHECK_REPO).
"""

import unittest

from systemcheck_testlib import (
    ScenarioTestBase,
    run_check_scenario,
)

## The privleap-stack checks that run unconditionally (check-pkexec is gated).
PRIVLEAP_CHECKS = (
    'privleapd --check-config',
    'leaprun check-privleap',
    'leaprun check-privleap-environment-variables',
    'leaprun check-sudo',
)
LEAPRUN_PKEXEC = 'leaprun check-pkexec'
## check_privilege_escalation_tool_do labels a 'sudo' command as just 'sudo', and
## any other command as "<arg1> <arg2>"; so the DIRECT probes render distinctly
## from the leaprun actions.
DIRECT_SUDO = "'<code>sudo</code>'"
DIRECT_PKEXEC = 'pkexec /usr/libexec/systemcheck/pkexec-test'

## privleapd/leaprun/sudo/pkexec all succeed SILENTLY: the worker treats ANY
## output as a failure, so a passing stub emits nothing and exits 0.
OK_STUBS = (
    'privleapd() { return 0; }\n'
    'leaprun() { return 0; }\n'
    'sudo() { return 0; }\n'
    'pkexec() { return 0; }\n'
)


class PrivescToolChecks(ScenarioTestBase):
    FILE = 'check_privilege_escalation_tool.bsh'
    CALL = 'check_privilege_escalation_tools'

    def _run(self, use_pkexec: str):
        return run_check_scenario(
            self.check(self.FILE), self.CALL,
            env_setup='use_sudo=yes\nuse_pkexec=%s\nverbose=1' % use_pkexec,
            stubs=OK_STUBS)

    def test_both_paths_checked(self) -> None:
        r = self._run(use_pkexec='yes')
        self.assertCleanRun(r)
        self.assertFalse(
            r.has_severity('error'),
            'a clean system must not raise an error: %r' % r.joined())
        self.assertEqual(r.exit_code, '0')
        joined = r.joined()
        for check in PRIVLEAP_CHECKS + (LEAPRUN_PKEXEC, DIRECT_PKEXEC):
            self.assertIn(check, joined, '%r did not run' % check)
        self.assertIn(DIRECT_SUDO, joined, 'the direct sudo probe did not run')

    def test_pkexec_fully_gated_off(self) -> None:
        r = self._run(use_pkexec='no')
        self.assertCleanRun(r)
        self.assertEqual(r.exit_code, '0')
        joined = r.joined()
        for check in PRIVLEAP_CHECKS:
            self.assertIn(check, joined, 'mandatory check %r did not run' % check)
        self.assertIn(DIRECT_SUDO, joined, 'the direct sudo probe did not run')
        self.assertNotIn(
            LEAPRUN_PKEXEC, joined,
            'leaprun check-pkexec must be gated off when use_pkexec=no')
        self.assertNotIn(
            'pkexec-test', joined,
            'the direct pkexec probe must be gated off when use_pkexec=no')


if __name__ == '__main__':
    unittest.main()
