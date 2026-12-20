#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Regression: the real systemcheck orchestrator runs its top-level checks under
its baked-in `set -o nounset` without an unbound-variable abort.

systemcheck_main enables `set -o nounset`, so a reintroduced read of an UNSET
variable on a real run (preparation -> one check -> cleanup) aborts with
`<var>: unbound variable`. The classic trap is a global set only conditionally
(a detection flag, a progress-bar id, a CLI-only option var, the exit-status
accumulator) but read unconditionally -- fixed at the source with the R-028
`[ -v VAR ] || VAR=...` idiom. This runs the orchestrator end to end via
`--cli --function <check>` for a representative check per global-setting
fragment the sweep touched and asserts no such abort.

Drift-free: exec_orchestrator runs the REAL orchestrator binary, not a copy.
Each `--function` run also exercises parse_cmd, the orchestrator defaults block,
msgcollector dispatch and cleanup, so these guard the shared infrastructure too.

bwrap-only: the orchestrator sources ~40 fragments + msgcollector at top level
via hardcoded /usr/libexec paths, staged by exec_orchestrator's bubblewrap bind.
"""

import unittest

from systemcheck_testlib import exec_orchestrator

## One representative check per global-setting fragment the nounset sweep
## touched. check_apparmor is the plain case (no conditional globals of its own)
## that still drives parse_cmd + preparation + msgcollector + cleanup; the rest
## each cover a fragment that reads a conditionally-set global:
##   check_virtualizer             -> preparation systemcheck_virtualizer_tool_unavailable
##   check_warrant_canary          -> canary-run-or-not canary_run source-default
##   root_check                    -> ROOT_CHECK env override
##   check_package_manager_running -> systemcheck_package_manager_waiting
##   check_network_interfaces      -> systemcheck_external_network_found
##   show_versions / check_system_ready -> message/version globals + cleanup path
## The network-blocking tor checks are deliberately excluded (slow); the shared
## cleanup/EXIT_CODE/progressbaridx path they would exercise is covered by every
## check here.
CHECKS = (
    'check_apparmor',
    'check_virtualizer',
    'check_warrant_canary',
    'root_check',
    'check_package_manager_running',
    'check_network_interfaces',
    'show_versions',
    'check_system_ready',
    'check_systemcheck_hardening',
    ## check_kernel_hardening_cmdline reads a branch-local (kernel_cmdline) that
    ## is set only when /proc/cmdline exists but read unconditionally just after.
    'check_kernel_hardening_cmdline',
)


class OrchestratorNounsetClean(unittest.TestCase):
    """Every representative check runs under the orchestrator's live nounset
    without an unbound-variable abort."""

    def _assert_nounset_clean(self, args: list, label: str) -> None:
        res = exec_orchestrator(args)
        combined = res.stdout + res.stderr
        self.assertNotIn(
            'unbound variable', combined,
            f'{label}: the orchestrator aborted on an unset variable under '
            f'nounset. Default it at its source with `[ -v VAR ] || VAR=...`.\n'
            f'--- combined output ---\n{combined}')

    def test_checks_run_nounset_clean(self) -> None:
        for check in CHECKS:
            with self.subTest(check=check):
                self._assert_nounset_clean(['--cli', '--function', check], check)

    def test_help_runs_nounset_clean(self) -> None:
        ## `--help` is handled inside parse_cmd -- BEFORE preparation -- and
        ## help_cli prints PROJECT_NAME/PROJECT_HOMEPAGE while the --help arm then
        ## calls cleanup, which reads TEMP_DIR/TITLE_X/TITLE_CLI. None of those are
        ## set yet at that point, so without resolving the project name before
        ## parse_cmd and baselining the cleanup vars, --help aborts under nounset.
        ## One invocation guards both the early help path and the early cleanup.
        self._assert_nounset_clean(['--help'], '--help')


if __name__ == '__main__':
    unittest.main()
