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
  * the privleap stack always runs (leaprun privleapd-check-config, leaprun
    check-privleap, leaprun check-privleap-environment-variables) -- --check-config
    via the UNCONFINED daemon, not a direct privleapd call (which the confinement
    userns would make false-fail on conf.d ownership);
  * per tool, gated on the tool's PRESENCE at its fixed path (NOT on
    caller-executability -- under user-sysmaint-split sudo/pkexec are mode 4750
    root:sysmaint, so account 'user' cannot exec them, yet the root invariant and
    the setuid-bit check MUST still run in a user session):
      - a setuid-BIT check: a missing setuid bit is ALWAYS an error (F7/F8);
      - check-*-root (TargetUser=root): a failure is ALWAYS an error (root must
        escalate in every session);
      - check-*-user (TargetUser=user): verified BOTH ways -- under
        user-sysmaint-split account 'user' MUST be refused (a refusal is expected,
        a SUCCESS is an error: the split is defeated); in unrestricted admin mode
        (user-sysmaint-split not installed) it MUST be allowed (a refusal is an error);
      - check-{sudo,pkexec}-sysmaint (TargetUser=sysmaint): the authentic non-root
        setuid probes, run ONLY under the split (gated on user_sysmaint_split_installed
        + the tool's presence); their actions (and the scoped NOPASSWD sudoers rule
        the sudo one needs) are shipped by the user-sysmaint-split package, not
        systemcheck. A failure is a real bug;
  * NO direct `sudo` / `pkexec` command is run (it would false-fail under the sandbox);
  * the four systemcheck privleap actions carry the right TargetUser, asserted against
    systemcheck.conf (check-pkexec-sysmaint lives in the user-sysmaint-split package).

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

## Always-run privleap-stack checks (not gated by tool presence). --check-config
## runs via leaprun (privleapd-check-config action), NOT a direct privleapd call:
## a direct 'privleapd --check-config' inside the confinement userns reads conf.d
## as nobody-owned and false-reports "insecure permissions".
PRIVLEAP_STACK = (
    'leaprun privleapd-check-config',
    'leaprun check-privleap',
    'leaprun check-privleap-environment-variables',
)
SUDO_ROOT = 'leaprun check-sudo-root'
SUDO_USER = 'leaprun check-sudo-user'
PKEXEC_ROOT = 'leaprun check-pkexec-root'
PKEXEC_USER = 'leaprun check-pkexec-user'
## Authentic non-root setuid probes, run only under user-sysmaint-split. The actions
## (and the scoped NOPASSWD sudoers rule the sudo one needs) are shipped by the
## user-sysmaint-split package, so they exist only where the 'sysmaint' account does;
## systemcheck calls them gated on the split (+ the tool's presence).
SUDO_SYSMAINT = 'leaprun check-sudo-sysmaint'
PKEXEC_SYSMAINT = 'leaprun check-pkexec-sysmaint'
SUDO_SETUID = 'sudo setuid bit'
PKEXEC_SETUID = 'pkexec setuid bit'
## A DIRECT setuid exec would render distinctly; neither must ever appear.
DIRECT_SUDO = "'<code>sudo</code>'"
DIRECT_PKEXEC = 'pkexec /usr/libexec/systemcheck/pkexec-test'

## leaprun succeeds SILENTLY: the worker treats ANY output as failure, so a passing
## stub emits nothing and exits 0. Variants fail a selected action. (--check-config
## now runs via leaprun privleapd-check-config, so no direct privleapd stub is needed.)
STUB_ALL_OK = (
    'leaprun() { return 0; }\n'
)
STUB_USER_DENIED = (
    'leaprun() {\n'
    '  case "$1" in\n'
    '    check-sudo-user|check-pkexec-user) printf "%s\\n" "not authorized"; return 1 ;;\n'
    '    *) return 0 ;;\n'
    '  esac\n'
    '}\n'
)
## Root broken on an otherwise-healthy split: 'user' is correctly denied, so the
## ONLY error is the root invariant -- keeps test_root_failure_always_errors
## single-cause now that a 'user' that CAN escalate under the split also errors.
STUB_ROOT_BROKEN = (
    'leaprun() {\n'
    '  case "$1" in\n'
    '    check-sudo-root|check-pkexec-root) printf "%s\\n" "sudo broken"; return 1 ;;\n'
    '    check-sudo-user|check-pkexec-user) printf "%s\\n" "not authorized"; return 1 ;;\n'
    '    *) return 0 ;;\n'
    '  esac\n'
    '}\n'
)


## Healthy split EXCEPT the authentic non-root escalation is broken (e.g. a nosuid
## mount or non-root owner): 'user' correctly denied, root OK, but sysmaint cannot
## elevate -- a real bug the root/mode-bit checks miss.
STUB_SYSMAINT_BROKEN = (
    'leaprun() {\n'
    '  case "$1" in\n'
    '    check-sudo-sysmaint|check-pkexec-sysmaint)'
    ' printf "%s\\n" "sysmaint cannot escalate"; return 1 ;;\n'
    '    check-sudo-user|check-pkexec-user) printf "%s\\n" "not authorized"; return 1 ;;\n'
    '    *) return 0 ;;\n'
    '  esac\n'
    '}\n'
)
## A SUCCESSFUL escalation (exit 0) that still prints a benign warning, e.g. an
## unresolvable host. Success must be judged by the exit code, not emptiness of
## output, or this leaks past the split's -user check. host.invalid is RFC 6761.
STUB_USER_NOISY_SUCCESS = (
    'leaprun() {\n'
    '  case "$1" in\n'
    '    check-sudo-user|check-pkexec-user)'
    ' printf "%s\\n" "sudo: unable to resolve host host.invalid"; return 0 ;;\n'
    '    *) return 0 ;;\n'
    '  esac\n'
    '}\n'
)

## An INVARIANT probe (sysmaint target, via _do) that exits 0 but writes a benign
## warning to stderr -- a successful escalation that must NOT be reported as a
## misconfiguration. User probes deny (expected under the split).
STUB_SYSMAINT_NOISY_SUCCESS = (
    'leaprun() {\n'
    '  case "$1" in\n'
    '    check-sudo-sysmaint)'
    ' printf "%s\\n" "sudo: unable to resolve host host.invalid" >&2; return 0 ;;\n'
    '    check-sudo-user|check-pkexec-user) printf "%s\\n" "not authorized"; return 1 ;;\n'
    '    *) return 0 ;;\n'
    '  esac\n'
    '}\n'
)


def _systemcheck_repo() -> str:
    ## systemcheck_dir() is <repo>/usr/libexec/systemcheck (FATAL if unset).
    return os.path.dirname(os.path.dirname(os.path.dirname(systemcheck_dir())))


def _systemcheck_conf() -> str:
    return os.path.join(_systemcheck_repo(),
                        'usr/lib/privleap/conf.d/systemcheck.conf')


def _systemcheck_sudoers() -> str:
    return os.path.join(_systemcheck_repo(), 'etc/sudoers.d/systemcheck')


def _tool_path(name: str, state: str) -> str:
    ## state: 'present' (exists, setuid bit set), 'nosetuid' (exists, no setuid
    ## bit), 'absent' (path does not exist), 'broken' (a DANGLING symlink -- a link
    ## whose target is missing), 'directory' (not a file). The temp file + chmod u+s (no root needed on one's
    ## own file) give the real `[ -e ]` / `[ -u ]` / `[ -L ]` a fixture.
    var = 'SYSTEMCHECK_%s_PATH' % name.upper()
    if state == 'absent':
        return '%s="/nonexistent-%s-$$"' % (var, name)
    if state == 'broken':
        ## mktemp -u reserves a name without creating it, then ln -s makes a link
        ## to a nonexistent target: [ -e ] false, [ -L ] true.
        return (
            '%s="$(__p="$(mktemp -u)" && ln -s /nonexistent-target-%s "$__p"'
            ' && printf "%%s" "$__p")"' % (var, name)
        )
    if state == 'directory':
        return '%s="$(mktemp -d)"' % var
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

    def test_healthy_unrestricted_all_pass(self) -> None:
        r = self._run(_env('present', 'present', 'false'), STUB_ALL_OK)
        self.assertCleanRun(r)
        self.assertFalse(
            r.has_severity('error'),
            'a healthy unrestricted-admin system must not error: %r' % r.joined())
        self.assertEqual(r.exit_code, '0')
        joined = r.joined()
        for label in PRIVLEAP_STACK + (
                SUDO_SETUID, SUDO_ROOT, SUDO_USER,
                PKEXEC_SETUID, PKEXEC_ROOT, PKEXEC_USER):
            self.assertIn(label, joined, '%r did not run' % label)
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
        for label in (SUDO_ROOT, PKEXEC_ROOT):
            self.assertIn(label, joined, 'root invariant %r did not run' % label)

    def test_root_invariant_runs_even_when_caller_cannot_exec(self) -> None:
        ## The split USER-session regression: account 'user' cannot exec the mode
        ## 4750 tool (healthy split: 'user' is denied), but the presence gate still
        ## runs the root invariant + the setuid-bit check (a caller-exec gate would
        ## have skipped them).
        r = self._run(_env('present', 'present', 'true'), STUB_USER_DENIED)
        self.assertCleanRun(r)
        self.assertEqual(r.exit_code, '0')
        joined = r.joined()
        for label in (SUDO_SETUID, SUDO_ROOT, PKEXEC_SETUID, PKEXEC_ROOT):
            self.assertIn(label, joined, '%r must run regardless of caller exec' % label)

    def test_split_user_escalation_is_error(self) -> None:
        ## The inverse invariant: under user-sysmaint-split account 'user' MUST be
        ## refused. If it CAN escalate, the split's core protection is defeated --
        ## a real misconfiguration, not an expected denial.
        r = self._run(_env('present', 'present', 'true'), STUB_ALL_OK)
        self.assertCleanRun(r)
        self.assertTrue(
            r.has_severity('error'),
            "account 'user' escalating under the split must error: %r" % r.joined())
        self.assertEqual(r.exit_code, '1')

    def test_unrestricted_user_denied_is_error(self) -> None:
        ## In unrestricted admin mode (user-sysmaint-split not installed), account
        ## 'user' is expected to escalate, so a denial IS a real error.
        r = self._run(_env('present', 'absent', 'false'), STUB_USER_DENIED)
        self.assertCleanRun(r)
        self.assertTrue(
            r.has_severity('error'),
            'a denied user in unrestricted admin mode must error: %r' % r.joined())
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

    def test_tool_output_adds_no_markup(self) -> None:
        stub = STUB_ROOT_BROKEN.replace(
            'sudo broken', 'sudo <img src=/etc/hostname>broken')
        r = self._run(_env('present', 'absent', 'true'), stub)
        self.assertCleanRun(r)
        self.assertEqual(r.exit_code, '1')
        self.assertIn('sudo broken', r.stdout)
        self.assertNotIn('<img', r.stdout)

    def test_stripped_setuid_bit_errors_even_when_split(self) -> None:
        ## F7/F8: a missing setuid bit is a real misconfiguration, caught in any
        ## session -- including a user-sysmaint-split one where the run checks can't.
        r = self._run(_env('nosetuid', 'absent', 'true'), STUB_USER_DENIED)
        self.assertCleanRun(r)
        self.assertTrue(
            r.has_severity('error'),
            'a stripped setuid bit must error: %r' % r.joined())
        self.assertEqual(r.exit_code, '1')
        self.assertIn('setuid bit', r.joined())

    def test_split_runs_authentic_sysmaint_check(self) -> None:
        ## Under user-sysmaint-split (sudo + pkexec present), both authentic non-root
        ## probes run AS 'sysmaint' and, on a healthy system, pass with no error.
        r = self._run(_env('present', 'present', 'true'), STUB_USER_DENIED)
        self.assertCleanRun(r)
        self.assertEqual(r.exit_code, '0')
        joined = r.joined()
        for label in (SUDO_SYSMAINT, PKEXEC_SYSMAINT):
            self.assertIn(label, joined,
                          '%r authentic sysmaint probe must run under the split' % label)

    def test_split_sysmaint_noisy_success_is_not_error(self) -> None:
        ## An invariant sysmaint probe that exits 0 with a benign stderr warning is
        ## a SUCCESS, not a misconfiguration: _do judges by exit code, not output.
        r = self._run(_env('present', 'present', 'true'),
                      STUB_SYSMAINT_NOISY_SUCCESS)
        self.assertCleanRun(r)
        self.assertEqual(r.exit_code, '0')
        self.assertIn(SUDO_SYSMAINT, r.joined(),
                      'the authentic sysmaint probe must run under the split')

    def test_unrestricted_has_no_sysmaint_check(self) -> None:
        ## In unrestricted admin mode there is no 'sysmaint' account, so the probes
        ## are gated out (and their actions are not even defined there).
        r = self._run(_env('present', 'present', 'false'), STUB_ALL_OK)
        self.assertCleanRun(r)
        joined = r.joined()
        for label in (SUDO_SYSMAINT, PKEXEC_SYSMAINT):
            self.assertNotIn(label, joined,
                             '%r must not run outside the split' % label)

    def test_sysmaint_escalation_failure_is_error(self) -> None:
        ## The authentic test's payoff: if 'sysmaint' cannot actually elevate (a
        ## nosuid mount, non-root owner, broken polkit), that IS a real bug, even
        ## though the matching -user denial on the same system is expected.
        r = self._run(_env('present', 'present', 'true'), STUB_SYSMAINT_BROKEN)
        self.assertCleanRun(r)
        self.assertTrue(
            r.has_severity('error'),
            'a broken sysmaint escalation must error under the split: %r' % r.joined())
        self.assertEqual(r.exit_code, '1')

    def test_split_user_noisy_escalation_is_error(self) -> None:
        ## A successful escalation (exit 0) that merely PRINTS a benign warning must
        ## still be caught as a privilege leak under the split -- the empty-output
        ## contract must not mask it as an expected denial.
        r = self._run(_env('present', 'absent', 'true'), STUB_USER_NOISY_SUCCESS)
        self.assertCleanRun(r)
        self.assertTrue(
            r.has_severity('error'),
            'a noisy successful escalation under the split must error: %r' % r.joined())
        self.assertEqual(r.exit_code, '1')

    def test_broken_symlink_tool_errors(self) -> None:
        ## A dangling escalation-tool symlink is a BROKEN tool, not "not installed":
        ## report it rather than silently skipping every sudo check (EXIT_CODE=0).
        r = self._run(_env('broken', 'absent', 'false'), STUB_ALL_OK)
        self.assertCleanRun(r)
        self.assertTrue(
            r.has_severity('error'),
            'a broken sudo symlink must error: %r' % r.joined())
        self.assertEqual(r.exit_code, '1')
        self.assertIn('broken symlink', r.joined())

    def test_non_file_tool_errors(self) -> None:
        ## Something other than a file at the tool path is broken, not "not installed".
        r = self._run(_env('directory', 'absent', 'false'), STUB_ALL_OK)
        self.assertCleanRun(r)
        self.assertTrue(r.has_severity('error'), r.joined())
        self.assertEqual(r.exit_code, '1')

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

    def test_pkexec_root_runs_as_root(self) -> None:
        self.assertEqual(self._action_target_user('check-pkexec-root'), 'root')

    def test_pkexec_user_runs_as_user(self) -> None:
        self.assertEqual(self._action_target_user('check-pkexec-user'), 'user')


class SudoProbeRunasRoot(unittest.TestCase):
    """The sudo probe must pin root at BOTH ends: the privleap Command passes
    --user=root AND the sudoers rule carries an explicit (root) Runas. If only the
    probe pins root, a non-default 'Defaults runas_default=nobody' flips the rule's
    implicit runas and denies the probe (false 'sudo broken'). They must agree."""

    def _sudo_commands(self) -> list:
        with open(_systemcheck_conf(), encoding='utf-8') as fh:
            text = fh.read()
        return re.findall(r'(?m)^Command=(/usr/bin/sudo .*)$', text)

    def test_sudo_probe_commands_pin_user_root(self) -> None:
        cmds = self._sudo_commands()
        self.assertTrue(cmds, 'no sudo probe Command found in systemcheck.conf')
        for cmd in cmds:
            self.assertIn('--user=root', cmd,
                          'sudo probe must pin runas root: %r' % cmd)

    def test_test_probe_sudoers_rules_pin_root_runas(self) -> None:
        ## Every NOPASSWD rule for the probe command must authorize runas (root),
        ## so --user=root matches regardless of runas_default.
        with open(_systemcheck_sudoers(), encoding='utf-8') as fh:
            rules = [ln for ln in fh.read().splitlines()
                     if '/usr/bin/test -x /usr/bin/test' in ln
                     and not ln.lstrip().startswith('#')]
        self.assertTrue(rules, 'no test-probe sudoers rule found')
        for rule in rules:
            self.assertRegex(
                rule, r'=\(root\)\s+NOPASSWD:',
                'probe sudoers rule must pin (root) runas: %r' % rule)


if __name__ == '__main__':
    unittest.main()
