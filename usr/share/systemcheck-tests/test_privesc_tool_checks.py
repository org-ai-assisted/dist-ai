#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Regression: check_privilege_escalation_tool.bsh routes the privesc RUN checks
through privleap (never a direct setuid exec), splits them by target, and
classifies the results per session model.

systemcheck runs W^X-confined (seccomp), where a setuid sudo/pkexec cannot elevate,
so the tools are run via leaprun (a non-setuid socket client that works under the
sandbox); the UNCONFINED privleapd runs each action.

Locked here:
  * the privleap stack always runs (privleapd --check-config, leaprun
    check-privleap, leaprun check-privleap-environment-variables);
  * per tool, gated on the tool's PRESENCE at its fixed path (NOT on
    caller-executability -- under user-sysmaint-split sudo/pkexec are mode 4750
    root:sysmaint, so account 'user' cannot exec them, yet the root invariant and
    the setuid-bit check MUST still run in a user session):
      - a setuid-BIT check: a missing setuid bit is ALWAYS an error (F7/F8);
      - check-*-root (TargetUser=root): a failure is ALWAYS an error (root must
        escalate in every session);
      - check-*-user (TargetUser=user): a failure is EXPECTED under
        user-sysmaint-split (account 'user' is unprivileged in both sessions), and
        an ERROR only on a non-split system;
      - check-*-sysmaint (TargetUser=sysmaint): the authentic admin test, run ONLY
        under the split (gated on user_sysmaint_split_installed); a failure is an
        error;
  * NO direct `sudo` / `pkexec` command is run (it would false-fail under the sandbox);
  * the six privleap actions carry the right TargetUser, asserted against systemcheck.conf.

The tool path is overridden via SYSTEMCHECK_SUDO_PATH / SYSTEMCHECK_PKEXEC_PATH so
the real `[ -e ]` / `[ -u ]` checks run against a controlled fixture. The subject
is resolved by systemcheck_testlib (SYSTEMCHECK_REPO).
"""

import os
import re
import unittest

from systemcheck_testlib import (
    ScenarioTestBase,
    run_check_scenario,
    systemcheck_dir,
)

## Always-run privleap-stack checks (not gated by tool presence).
PRIVLEAP_STACK = (
    'privleapd --check-config',
    'leaprun check-privleap',
    'leaprun check-privleap-environment-variables',
)
SUDO_ROOT = 'leaprun check-sudo-root'
SUDO_USER = 'leaprun check-sudo-user'
SUDO_SYSMAINT = 'leaprun check-sudo-sysmaint'
PKEXEC_ROOT = 'leaprun check-pkexec-root'
PKEXEC_USER = 'leaprun check-pkexec-user'
PKEXEC_SYSMAINT = 'leaprun check-pkexec-sysmaint'
SUDO_SETUID = 'sudo setuid bit'
PKEXEC_SETUID = 'pkexec setuid bit'
## A DIRECT setuid exec would render distinctly; neither must ever appear.
DIRECT_SUDO = "'<code>sudo</code>'"
DIRECT_PKEXEC = 'pkexec /usr/libexec/systemcheck/pkexec-test'

## privleapd/leaprun succeed SILENTLY: the worker treats ANY output as failure, so
## a passing stub emits nothing and exits 0. Variants fail a selected action.
STUB_ALL_OK = (
    'privleapd() { return 0; }\n'
    'leaprun() { return 0; }\n'
)
STUB_USER_DENIED = (
    'privleapd() { return 0; }\n'
    'leaprun() {\n'
    '  case "$1" in\n'
    '    check-sudo-user|check-pkexec-user) printf "%s\\n" "not authorized"; return 1 ;;\n'
    '    *) return 0 ;;\n'
    '  esac\n'
    '}\n'
)
STUB_ROOT_BROKEN = (
    'privleapd() { return 0; }\n'
    'leaprun() {\n'
    '  case "$1" in\n'
    '    check-sudo-root|check-pkexec-root) printf "%s\\n" "sudo broken"; return 1 ;;\n'
    '    *) return 0 ;;\n'
    '  esac\n'
    '}\n'
)
STUB_SYSMAINT_BROKEN = (
    'privleapd() { return 0; }\n'
    'leaprun() {\n'
    '  case "$1" in\n'
    '    check-sudo-sysmaint|check-pkexec-sysmaint) printf "%s\\n" "sysmaint denied"; return 1 ;;\n'
    '    *) return 0 ;;\n'
    '  esac\n'
    '}\n'
)


def _systemcheck_conf() -> str:
    ## systemcheck_dir() is <repo>/usr/libexec/systemcheck (FATAL if unset).
    repo = os.path.dirname(os.path.dirname(os.path.dirname(systemcheck_dir())))
    return os.path.join(repo, 'usr/lib/privleap/conf.d/systemcheck.conf')


def _tool_path(name: str, state: str) -> str:
    ## state: 'present' (exists, setuid bit set), 'nosetuid' (exists, no setuid
    ## bit), 'absent' (path does not exist). The temp file + chmod u+s (no root
    ## needed on one's own file) give the real `[ -e ]` / `[ -u ]` a fixture.
    var = 'SYSTEMCHECK_%s_PATH' % name.upper()
    if state == 'absent':
        return '%s="/nonexistent-%s-$$"' % (var, name)
    make = '__p="$(mktemp)"'
    if state == 'present':
        make += ' && chmod u+s "$__p"'
    return '%s="$(%s && printf "%%s" "$__p")"' % (var, make)


def _env(sudo: str = 'present', pkexec: str = 'present',
         split: str = 'false') -> str:
    return (
        '%s\n%s\nuser_sysmaint_split_installed=%s\n'
        % (_tool_path('sudo', sudo), _tool_path('pkexec', pkexec), split)
    )


class PrivescToolChecks(ScenarioTestBase):
    FILE = 'check_privilege_escalation_tool.bsh'
    CALL = 'check_privilege_escalation_tools'

    def _run(self, env_setup: str, stubs: str):
        ## nounset armed: the orchestrator runs each check under it, so an unguarded
        ## optional-global read is caught here too.
        return run_check_scenario(
            self.check(self.FILE), self.CALL,
            env_setup=env_setup, stubs=stubs, nounset=True)

    def _assert_no_direct_exec(self, joined: str) -> None:
        self.assertNotIn(
            DIRECT_SUDO, joined, 'sudo must not be run directly, only via privleap')
        self.assertNotIn(
            DIRECT_PKEXEC, joined, 'pkexec must not be run directly, only via privleap')

    def test_healthy_nonsplit_all_pass(self) -> None:
        r = self._run(_env('present', 'present', 'false'), STUB_ALL_OK)
        self.assertCleanRun(r)
        self.assertFalse(
            r.has_severity('error'),
            'a healthy non-split system must not error: %r' % r.joined())
        self.assertEqual(r.exit_code, '0')
        joined = r.joined()
        for label in PRIVLEAP_STACK + (
                SUDO_SETUID, SUDO_ROOT, SUDO_USER,
                PKEXEC_SETUID, PKEXEC_ROOT, PKEXEC_USER):
            self.assertIn(label, joined, '%r did not run' % label)
        ## No sysmaint account on a non-split system -> the sysmaint checks are
        ## gated out (and privleapd would not register those actions anyway).
        for label in (SUDO_SYSMAINT, PKEXEC_SYSMAINT):
            self.assertNotIn(label, joined, '%r must be gated out on non-split' % label)
        self._assert_no_direct_exec(joined)

    def test_split_user_denied_is_expected(self) -> None:
        ## Under user-sysmaint-split, account 'user' being denied is EXPECTED: no
        ## error, and the -user lines say so. The root invariant still passes.
        r = self._run(_env('present', 'present', 'true'), STUB_USER_DENIED)
        self.assertCleanRun(r)
        self.assertFalse(
            r.has_severity('error'),
            'a denied user under user-sysmaint-split must not error: %r' % r.joined())
        self.assertEqual(r.exit_code, '0')
        joined = r.joined()
        self.assertIn('as expected under user-sysmaint-split', joined)
        for label in (SUDO_ROOT, PKEXEC_ROOT, SUDO_SYSMAINT, PKEXEC_SYSMAINT):
            self.assertIn(label, joined, '%r did not run under the split' % label)

    def test_sysmaint_failure_is_error(self) -> None:
        ## The authentic admin test: under the split, sysmaint MUST be able to
        ## elevate, so a sysmaint failure (e.g. nosuid mount, broken sudoers) is a
        ## real bug even though the matching -user failure would be expected.
        r = self._run(_env('present', 'absent', 'true'), STUB_SYSMAINT_BROKEN)
        self.assertCleanRun(r)
        self.assertTrue(
            r.has_severity('error'),
            'a sysmaint escalation failure must error under the split: %r' % r.joined())
        self.assertEqual(r.exit_code, '1')

    def test_root_invariant_runs_even_when_caller_cannot_exec(self) -> None:
        ## The split USER-session regression: account 'user' cannot exec the mode
        ## 4750 tool, but the presence gate still runs the root invariant + the
        ## setuid-bit check (a caller-exec gate would have skipped them).
        r = self._run(_env('present', 'present', 'true'), STUB_ALL_OK)
        self.assertCleanRun(r)
        self.assertEqual(r.exit_code, '0')
        joined = r.joined()
        for label in (SUDO_SETUID, SUDO_ROOT, PKEXEC_SETUID, PKEXEC_ROOT):
            self.assertIn(label, joined, '%r must run regardless of caller exec' % label)

    def test_nonsplit_user_denied_is_error(self) -> None:
        ## On a non-split system, account 'user' is expected to escalate, so a
        ## denial IS a real error.
        r = self._run(_env('present', 'absent', 'false'), STUB_USER_DENIED)
        self.assertCleanRun(r)
        self.assertTrue(
            r.has_severity('error'),
            'a denied user on a non-split system must error: %r' % r.joined())
        self.assertEqual(r.exit_code, '1')

    def test_root_failure_always_errors(self) -> None:
        ## The root invariant must hold in every session, so a root failure errors
        ## even under user-sysmaint-split.
        r = self._run(_env('present', 'absent', 'true'), STUB_ROOT_BROKEN)
        self.assertCleanRun(r)
        self.assertTrue(
            r.has_severity('error'),
            'a root escalation failure must always error: %r' % r.joined())
        self.assertEqual(r.exit_code, '1')

    def test_stripped_setuid_bit_errors_even_when_split(self) -> None:
        ## F7/F8: a missing setuid bit is a real misconfiguration, caught in any
        ## session -- including a user-sysmaint-split one where the run checks can't.
        r = self._run(_env('nosetuid', 'absent', 'true'), STUB_ALL_OK)
        self.assertCleanRun(r)
        self.assertTrue(
            r.has_severity('error'),
            'a stripped setuid bit must error: %r' % r.joined())
        self.assertEqual(r.exit_code, '1')
        self.assertIn('setuid bit', r.joined())

    def test_tools_gated_by_presence(self) -> None:
        r = self._run(_env('absent', 'absent', 'false'), STUB_ALL_OK)
        self.assertCleanRun(r)
        self.assertEqual(r.exit_code, '0')
        joined = r.joined()
        for label in PRIVLEAP_STACK:
            self.assertIn(label, joined, 'mandatory stack check %r did not run' % label)
        for label in (SUDO_ROOT, SUDO_USER, SUDO_SETUID,
                      PKEXEC_ROOT, PKEXEC_USER, PKEXEC_SETUID):
            self.assertNotIn(label, joined, '%r must be gated off when absent' % label)


class PrivleapActionTargetUser(unittest.TestCase):
    """The split actions MUST carry the right TargetUser: *-root as root (the
    always-functional invariant), *-user as the account 'user' (the per-account,
    session-dependent check)."""

    def _action_target_user(self, action: str) -> str:
        with open(_systemcheck_conf(), encoding='utf-8') as fh:
            text = fh.read()
        ## Isolate the [action:<name>] block: header to the next [section].
        m = re.search(r'(?ms)^\[action:%s\]\s*\n(.*?)(?=^\[|\Z)' % re.escape(action),
                      text)
        if m is None:
            self.fail('action %r not found in systemcheck.conf' % action)
        tm = re.search(r'(?m)^TargetUser=(\S+)\s*$', m.group(1))
        return tm.group(1) if tm else ''

    def test_sudo_root_runs_as_root(self) -> None:
        self.assertEqual(self._action_target_user('check-sudo-root'), 'root')

    def test_sudo_user_runs_as_user(self) -> None:
        self.assertEqual(self._action_target_user('check-sudo-user'), 'user')

    def test_sudo_sysmaint_runs_as_sysmaint(self) -> None:
        self.assertEqual(self._action_target_user('check-sudo-sysmaint'), 'sysmaint')

    def test_pkexec_root_runs_as_root(self) -> None:
        self.assertEqual(self._action_target_user('check-pkexec-root'), 'root')

    def test_pkexec_user_runs_as_user(self) -> None:
        self.assertEqual(self._action_target_user('check-pkexec-user'), 'user')

    def test_pkexec_sysmaint_runs_as_sysmaint(self) -> None:
        self.assertEqual(self._action_target_user('check-pkexec-sysmaint'), 'sysmaint')


if __name__ == '__main__':
    unittest.main()
