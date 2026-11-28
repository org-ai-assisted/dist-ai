#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Regression: check_privilege_escalation_tool.bsh verifies sudo AND pkexec
THROUGH privleap (leaprun), never by a direct setuid invocation.

systemcheck runs under no_new_privs hardening (systemcheck.service is W^X; the
interactive run is confined in a transient hardened systemd scope too). Under
no_new_privs the kernel refuses the setuid bit, so a DIRECT `sudo`/`pkexec`
aborts by design and would false-fail. privleapd is a non-setuid socket client
unaffected by no_new_privs and runs the action as root (bypassing the polkit
agent for pkexec), so routing both checks through `leaprun` makes them work in
every regime -- with no no_new_privs detector, no N/A skip, and no direct
setuid call.

Locked here:
  * the four privleap checks always run (privleapd --check-config,
    leaprun check-privleap, leaprun check-privleap-environment-variables,
    leaprun check-sudo);
  * pkexec is checked via `leaprun check-pkexec`, gated by use_pkexec;
  * use_pkexec=no -> no pkexec check (a system without pkexec is not flagged);
  * the fragment never calls sudo/pkexec directly: a direct setuid call is
    stubbed to fail loudly, and the run must stay clean -- proving the result
    does not depend on the no_new_privs kernel bit.

The subject is resolved by systemcheck_testlib (SYSTEMCHECK_REPO).
"""

import unittest

from systemcheck_testlib import (
    ScenarioTestBase,
    run_check_scenario,
)

## Every privilege-escalation check now goes through privleap. check-pkexec is
## gated by use_pkexec; the rest are unconditional.
PRIVLEAP_CHECKS = (
    'privleapd --check-config',
    'leaprun check-privleap',
    'leaprun check-privleap-environment-variables',
    'leaprun check-sudo',
)
PKEXEC_CHECK = 'leaprun check-pkexec'

## privleapd/leaprun succeed silently: the worker treats ANY output as a
## failure, so a passing stub emits nothing and exits 0.
LEAPRUN_OK_STUBS = (
    'privleapd() { return 0; }\n'
    'leaprun() { return 0; }\n'
)

## A DIRECT setuid call must never happen. Stub sudo/pkexec to fail loudly: if
## the fragment invoked either directly, the worker would raise an error and the
## run would not be clean.
DIRECT_SETUID_TRAP_STUBS = (
    'sudo() { printf "%s\\n" "FAIL: direct sudo invoked" >&2; return 1; }\n'
    'pkexec() { printf "%s\\n" "FAIL: direct pkexec invoked" >&2; return 1; }\n'
)


class PrivescToolsViaPrivleap(ScenarioTestBase):
    FILE = 'check_privilege_escalation_tool.bsh'
    CALL = 'check_privilege_escalation_tools'

    def _run(self, use_pkexec: str):
        return run_check_scenario(
            self.check(self.FILE), self.CALL,
            env_setup=f'use_sudo=yes\nuse_pkexec={use_pkexec}\nverbose=1',
            stubs=LEAPRUN_OK_STUBS + DIRECT_SETUID_TRAP_STUBS)

    def test_all_checks_route_through_privleap(self) -> None:
        r = self._run(use_pkexec='yes')
        self.assertCleanRun(r)
        self.assertFalse(
            r.has_severity('error'),
            'routing every check through privleap must not raise an error on a '
            'clean system: %r' % r.joined())
        self.assertEqual(r.exit_code, '0')
        joined = r.joined()
        for check in PRIVLEAP_CHECKS + (PKEXEC_CHECK,):
            self.assertIn(
                check, joined,
                'privleap check %r did not run' % check)

    def test_pkexec_gated_off_when_use_pkexec_no(self) -> None:
        r = self._run(use_pkexec='no')
        self.assertCleanRun(r)
        self.assertEqual(r.exit_code, '0')
        joined = r.joined()
        for check in PRIVLEAP_CHECKS:
            self.assertIn(check, joined, 'mandatory check %r did not run' % check)
        self.assertNotIn(
            PKEXEC_CHECK, joined,
            'pkexec must not be checked when use_pkexec=no')

    def test_no_direct_setuid_invocation(self) -> None:
        ## The loud-failing sudo/pkexec stubs stay untriggered: a clean run proves
        ## the fragment never calls either directly (only via leaprun), so the
        ## result is independent of the no_new_privs kernel bit.
        r = self._run(use_pkexec='yes')
        self.assertCleanRun(r)
        self.assertNotIn('direct sudo invoked', r.joined() + r.stderr)
        self.assertNotIn('direct pkexec invoked', r.joined() + r.stderr)
        self.assertFalse(r.has_severity('error'))


if __name__ == '__main__':
    unittest.main()
