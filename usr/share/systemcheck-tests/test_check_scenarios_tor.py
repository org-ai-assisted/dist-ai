#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Scenario tests for the systemcheck Tor bootstrap privleap guard
(check_tor_bootstrap_require_leaprun). They need no absolute-path fixture.
check_tor_config / check_tor_running / check_tor_enabled are gated on
absolute-path markers: systemcheck-tests-bwrap
test_check_scenarios_tor_isolated.py.
"""

import unittest

from systemcheck_testlib import (
    ScenarioTestBase,
    fragment_sources,
    function_definition,
    run_check_scenario,
    run_sourced,
)


class TestTorBootstrapLeaprunGuard(ScenarioTestBase):
    """check_tor_bootstrap_require_leaprun: the #100 fail-fast guard.

    systemcheck reads Tor's bootstrap percentage and circuit status via privleap
    (leaprun). When privleapd is unreachable for the account running systemcheck
    (e.g. a session with no /run/privleapd/comm/<user> socket), those reads fail
    and, without this guard, are indistinguishable from "Tor not established
    yet": the check_tor_bootstrap loop then waits out the whole budget and
    systemcheck is SIGTERMed with an ambiguous CI_EXIT=124 that hides the real
    cause (exactly the mis-diagnosis #100 chased for multiple sessions). The
    guard must instead FAIL FAST with the specific privleapd-unavailable message.

    These drive the RESOLVED `use_leaprun` global directly -- the same variable
    the real use_leaprun.sh sets -- so no bubblewrap/absolute-path fixture is
    needed (the guard only sources use_leaprun.sh when the global is unset).
    """

    FILE = 'check_tor_bootstrap.bsh'
    ## cleanup() (-> ex_funct -> exit) is a bare-name call; a no-op stub lets the
    ## function return so the scenario can record EXIT_CODE instead of exiting.
    CLEANUP = 'cleanup() { :; }'
    ## The guard RE-PROBES via leaprun_useable_test every call (never trusting a
    ## stale use_leaprun global), so drive that function -- the same seam the real
    ## use_leaprun.sh defines -- rather than presetting the variable.
    PROBE_NO = (
        'leaprun_useable_test() { use_leaprun=no; '
        "leaprun_useable_result=\"WARNING: Cannot communicate with privleapd. "
        "File '/run/privleapd/comm/1001' does not exist. Cannot use privleap.\"; }")
    PROBE_YES = 'leaprun_useable_test() { use_leaprun=yes; }'

    def test_privleap_unusable_fails_fast_with_diagnosis(self) -> None:
        ## privleap unusable -> error emitted, the specific privleapd diagnosis is
        ## surfaced (not swallowed), EXIT_CODE 1. On pre-fix code the guard is
        ## absent, so assertCleanRun catches the "command not found" (canary).
        r = run_check_scenario(
            self.check(self.FILE), 'check_tor_bootstrap_require_leaprun',
            stubs=self.CLEANUP + '\n' + self.PROBE_NO)
        self.assertCleanRun(r)
        self.assertTrue(r.has_severity('error'))
        self.assertFalse(r.has_severity('info'))
        self.assertIn('Cannot query', r.joined())
        self.assertIn('privleap', r.joined())
        self.assertIn('/run/privleapd/comm/1001', r.joined())
        self.assertEqual(r.exit_code, '1')

    def test_privleap_usable_is_noop(self) -> None:
        ## privleap usable -> guard returns 0, emits nothing, EXIT_CODE stays 0
        ## (the normal-session path: the real Tor bootstrap/circuit checks then
        ## run exactly as before).
        r = run_check_scenario(
            self.check(self.FILE), 'check_tor_bootstrap_require_leaprun',
            stubs=self.CLEANUP + '\n' + self.PROBE_YES)
        self.assertCleanRun(r)
        self.assertEqual(r.records, [])
        self.assertEqual(r.exit_code, '0')

    def test_reprobes_not_trusting_stale_use_leaprun(self) -> None:
        ## Regression for the stale-global bug: even if use_leaprun is already
        ## 'yes' in the environment (as it is at systemcheck runtime, set once at
        ## startup), a fresh probe reporting privleap now unusable must still fail
        ## fast. A guard that trusted the cached 'yes' would wrongly return 0 here.
        r = run_check_scenario(
            self.check(self.FILE), 'check_tor_bootstrap_require_leaprun',
            env_setup='use_leaprun=yes', stubs=self.CLEANUP + '\n' + self.PROBE_NO)
        self.assertCleanRun(r)
        self.assertTrue(r.has_severity('error'))
        self.assertEqual(r.exit_code, '1')

    def test_guard_is_wired_before_tor_query(self) -> None:
        ## A correct guard that is never CALLED would still pass the two tests
        ## above while the runtime re-enters the wait->timeout. Assert the public
        ## check_tor_bootstrap loop invokes check_tor_bootstrap_require_leaprun,
        ## and does so BEFORE check_tor_bootstrap_init (which sources the leaprun
        ## helper and begins the Tor-query/wait path) -- so a privleap-unusable
        ## session fails fast rather than looping. Pre-fix, the guard name is
        ## absent from the loop body and assertIn fails (canary).
        body = function_definition(
            fragment_sources(self.check(self.FILE)), 'check_tor_bootstrap')
        self.assertIn('check_tor_bootstrap_require_leaprun', body)
        self.assertLess(
            body.index('check_tor_bootstrap_require_leaprun'),
            body.index('check_tor_bootstrap_init'),
            'the leaprun guard must run before check_tor_bootstrap_init')

    def test_privleap_usable_guard_returns_zero(self) -> None:
        ## run_check_scenario discards the guard's own $? (it runs under `set +e`),
        ## so test_privleap_usable_is_noop cannot see it. Source the real fragment
        ## and call the guard: a `return 1` usable-branch -- which would make
        ## `check_tor_bootstrap_require_leaprun || break` wrongly skip the whole Tor
        ## check -- is caught here. The usable path returns before any emit/cleanup,
        ## so only the probe stub is needed. The `if` suspends errexit for the guard
        ## body so a non-zero return is captured rather than aborting the run.
        status = run_sourced(
            fragment_sources(self.check(self.FILE)),
            'if check_tor_bootstrap_require_leaprun; then echo "RET:0";'
            ' else echo "RET:nonzero"; fi',
            setup=self.PROBE_YES)
        self.assertEqual(status, 'RET:0')

    def test_privleap_unusable_guard_returns_nonzero(self) -> None:
        ## The fail-fast guarantee needs the guard to RETURN non-zero so the loop's
        ## `|| break` fires; the wiring test proves it is CALLED before init but not
        ## that it breaks. An unusable branch that set EXIT_CODE=1 yet `return 0`
        ## would pass test_privleap_unusable_fails_fast_with_diagnosis (which checks
        ## the EXIT_CODE global) while the loop kept waiting -- the exact #100 hang.
        ## emit_message is the REAL preparation.bsh helper; only its output channel
        ## is redirected via the production output_x/output_cli command-name seam.
        status = run_sourced(
            fragment_sources(self.check(self.FILE)),
            'if check_tor_bootstrap_require_leaprun; then echo "RET:0";'
            ' else echo "RET:nonzero"; fi',
            setup='\n'.join([self.CLEANUP, self.PROBE_NO, 'output_x=true',
                             'output_cli=true', 'output_opts=()']))
        self.assertEqual(status, 'RET:nonzero')


class TestTorBootstrapLoopStateNounsetInit(ScenarioTestBase):
    """check_tor_bootstrap_init must initialize every persistent loop-state flag
    that the later wait-path functions read BARE (no ${x:-}) on the first loop
    iteration. systemcheck runs under `set -o nounset`, so an uninitialized flag
    read ABORTS systemcheck mid-run -- and under --gui the user then never gets a
    result popup. Two flags shipped unguarded and crashed a live --gui run on a
    Tor-waiting Kicksecure qube:
      - TOR_BOOTSTRAP_PERCENT_OLD (read in check_tor_bootstrap_wait_longer_maybe)
      - tor_bootstrap_in_progress_passive_popup_shown (read in
        check_tor_bootstrap_show_wait_notification_maybe)
    The loop (check_tor_bootstrap) calls check_tor_bootstrap_init before both, so
    the fix initializes them there, beside PROGRESS / started_* / the
    systemcheck_tor_bootstrap_* vars.

    Static (function_definition) like test_guard_is_wired_before_tor_query: a
    behavioral full-loop drive needs the bwrap orchestrator suite --
    check_tor_bootstrap_init sources a HARDCODED /usr/libexec/helper-scripts path
    and queries Tor, so it cannot run in this non-bwrap suite. Pre-fix the `[ -v
    FLAG ]` guards are absent from check_tor_bootstrap_init and assertIn fails
    (canary)."""

    FILE = 'check_tor_bootstrap.bsh'

    def test_init_guards_wait_path_loop_state_flags(self) -> None:
        init_body = function_definition(
            fragment_sources(self.check(self.FILE)), 'check_tor_bootstrap_init')
        for flag in ('TOR_BOOTSTRAP_PERCENT_OLD',
                     'tor_bootstrap_in_progress_passive_popup_shown'):
            ## Match the test-and-INITIALIZE idiom `[ -v FLAG ] || FLAG=`, not a bare
            ## `[ -v FLAG ]`: a read-only guard elsewhere in the function also contains
            ## the latter, so the weaker substring would pass even if the flag is never
            ## actually initialized -- the exact nounset gap this test exists to catch.
            self.assertIn(
                '[ -v {0} ] || {0}='.format(flag), init_body,
                '{0} must be INITIALIZED (`[ -v {0} ] || {0}=...`) in '
                'check_tor_bootstrap_init: systemcheck runs under nounset and the '
                'wait-path functions read it bare on the first loop '
                'iteration'.format(flag))


class TestTorBootstrapUnknownFailureNounset(ScenarioTestBase):
    """check_tor_bootstrap_unknown_failure_cases builds a bug-report message that
    NAMES the privleap action that failed. The helper (tor_bootstrap_check.bsh)
    sets that name in check_bootstrap_privleap_action, but a stale `## sets:`
    comment and the message referenced the OLD name check_bootstrap_script, which
    nothing sets any more. On the unknown-exit-code path (circuit-check exit code
    >100 -- e.g. 126 from an exec/permission failure) systemcheck, running under
    `set -o nounset`, then ABORTED on `check_bootstrap_script: unbound variable`
    (exit 127) instead of emitting the error + closing the progress bar.

    Behavioral: this is a LEAF function (reads globals, no hardcoded helper
    source), so run_check_scenario drives it directly under nounset with every
    OTHER read satisfied -- the action name is the only variable in play. New code
    emits an error naming the action; pre-fix code aborts on the unbound
    check_bootstrap_script (assertCleanRun canary)."""

    FILE = 'check_tor_bootstrap.bsh'
    ## exit code 126 (>100) selects the unknown-failure error branch; every other
    ## global the branch reads is set so only the action name differs old-vs-new.
    ## started_..._progress_bar=0 skips the progressbar emit. The recording
    ## output_x/output_cli stubs, output_opts and EXIT_CODE come from the scenario
    ## preamble -- do NOT override them here, or emit_message records nothing.
    ## emit_message is the REAL preparation.bsh helper.
    ENV = '\n'.join([
        'tor_circuit_established_check_exit_code=126',
        'check_bootstrap_privleap_action=tor-circuit-established-check',
        'tor_bootstrap_status=stub-status',
        'check_socks_port_open_test=stub-socks',
        'tor_circuit_established_word="not established"',
        'started_tor_bootstrap_progress_bar=0',
    ])

    def test_unknown_failure_names_action_not_unbound(self) -> None:
        r = run_check_scenario(
            self.check(self.FILE), 'check_tor_bootstrap_unknown_failure_cases',
            env_setup=self.ENV, stubs='cleanup() { :; }', nounset=True)
        self.assertCleanRun(r)
        self.assertTrue(r.has_severity('error'))
        self.assertIn('tor-circuit-established-check', r.joined())
        self.assertEqual(r.exit_code, '1')


class TestTorNotDetected(ScenarioTestBase):
    """The first Tor test sets NOT_USING_TOR, so that the ones after it are left out."""

    def test_next_test_is_left_out_with_a_message(self) -> None:
        r = run_check_scenario(
            self.check('check_tor_socks_or_trans_port.bsh'),
            'check_tor_socks_or_trans_port TransPort',
            env_setup='leak_tests=true; silent=0; NOT_USING_TOR=1',
            nounset=True)
        self.assertCleanRun(r)
        self.assertIn('TransPort: Not testing', r.joined())


if __name__ == '__main__':
    unittest.main()
