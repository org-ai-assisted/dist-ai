#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Regression: a value-option supplied as the FINAL CLI argument must NOT hang
systemcheck.

THE BUG: parse_cmd.bsh's value-options (--skip, --ignore-failed-unit,
--journal-ignore-fixed, --journal-ignore-match, --mode) ran an unconditional
`shift 2`. As the last argument the shift underflows: bash shifts nothing and
returns 1. parse_cmd_options is reachable inside an errexit-OFF dynamic extent
(a function called on a condition LHS runs its whole body with errexit
disabled), so the failed shift does NOT abort -- the `while :` loop re-reads the
same $1 forever (hang / DoS). Fixed by guarding every value-option with
require_value, which fails loud on a missing value.

Drives the REAL parse_cmd.bsh (no synthetic copy). The call runs with errexit
OFF, reproducing the exact context in which the old code looped; on the old code
this test TIMES OUT (the canary), on the fixed code every value-option returns
with a 'requires a value' error.
"""

import os
import unittest

from systemcheck_testlib import (
    SystemcheckTestBase,
    run_sourced,
    systemcheck_dir,
)

## The value-options that do `shift 2`; -f/--function already handles an empty
## value (shift 1), so it is not in this set.
VALUE_OPTIONS = (
    '--skip',
    '--ignore-failed-unit',
    '--journal-ignore-fixed',
    '--journal-ignore-match',
    '--mode',
)

## Stubs for the globals parse_cmd_options consumes on the error path, plus the
## errexit-OFF context in which an unguarded 'shift 2' underflow loops instead
## of aborting. A real cleanup exits; the stub prints a marker and returns so we
## observe that parse_cmd_options RETURNED (did not hang).
_SETUP = (
    'SCRIPTNAME="systemcheck"\n'
    'EXIT_CODE=""\n'
    'cleanup() { printf "CLEANUP:%s\\n" "${1:-}"; return 0; }\n'
    'set +o errexit'
)


def _parse_cmd_source() -> list[str]:
    return [os.path.join(systemcheck_dir(), 'parse_cmd.bsh')]


class ParseCmdValueOptionHang(SystemcheckTestBase):
    def test_value_option_as_last_arg_fails_loud_not_hang(self) -> None:
        ## Each value-option alone (no following value): an unguarded 'shift 2'
        ## underflow loops here. run_sourced's bounded capture raises
        ## TimeoutExpired (a failed test) on a regression; the guarded code
        ## returns the 'requires a value' error promptly.
        for opt in VALUE_OPTIONS:
            with self.subTest(option=opt):
                out = run_sourced(
                    _parse_cmd_source(),
                    f'parse_cmd_options {opt} 2>&1; '
                    'printf "RET:EXIT_CODE=%s\\n" "${EXIT_CODE}"',
                    setup=_SETUP,
                )
                self.assertIn(
                    f"option '{opt}' requires a value", out,
                    f"{opt} as last arg must fail loud: {out!r}")
                self.assertIn(
                    'CLEANUP:1', out,
                    f"{opt} must run cleanup with exit code 1: {out!r}")
                self.assertIn(
                    'RET:EXIT_CODE=1', out,
                    f"{opt} must set EXIT_CODE=1 and RETURN (no hang): {out!r}")

    def test_value_option_with_value_still_parses(self) -> None:
        ## No false positive: a value-option FOLLOWED by its value parses cleanly
        ## (no guard error, EXIT_CODE untouched, cleanup not invoked).
        out = run_sourced(
            _parse_cmd_source(),
            'parse_cmd_options --mode leak_tests --verbose 2>&1; '
            'printf "RET:EXIT_CODE=%s\\n" "${EXIT_CODE}"',
            setup=_SETUP,
        )
        self.assertNotIn('requires a value', out, out)
        self.assertNotIn('CLEANUP:', out, out)
        self.assertIn('RET:EXIT_CODE=', out, out)
        self.assertNotIn('RET:EXIT_CODE=1', out, out)

    def test_value_option_mid_args_consumes_next_token(self) -> None:
        ## A value-option that is NOT last has a following token to consume, so the
        ## guard passes (arity >= 2) -- the loop advances, no hang, no error.
        out = run_sourced(
            _parse_cmd_source(),
            'parse_cmd_options --skip some_check --verbose 2>&1; '
            'printf "RET:EXIT_CODE=%s\\n" "${EXIT_CODE}"',
            setup=_SETUP,
        )
        self.assertNotIn('requires a value', out, out)
        self.assertIn('RET:EXIT_CODE=', out, out)
        self.assertNotIn('RET:EXIT_CODE=1', out, out)

    def test_ignore_patterns_are_collected_as_a_list(self) -> None:
        ## An empty pattern would hide every journal line.
        for kind in ('fixed', 'match'):
            with self.subTest(kind=kind):
                opt = f'--journal-ignore-{kind}'
                out = run_sourced(
                    _parse_cmd_source(),
                    f"parse_cmd_options {opt} 'a b' {opt} '' {opt} $'\\nd\\n\\ne\\n' {opt} -c; "
                    f'printf "[%s]" "${{systemcheck_journal_ignore_{kind}_cli[@]}}"',
                    setup=_SETUP)
                self.assertEqual('[a b][d][e][-c]', out)

    def test_audio_is_tested_only_on_request(self) -> None:
        for args, expected in (('--verbose', 'unset'), ('--test-audio', 'true')):
            with self.subTest(args=args):
                out = run_sourced(
                    _parse_cmd_source(),
                    f'parse_cmd_options {args}; printf "%s" "${{test_audio:-unset}}"',
                    setup=_SETUP)
                self.assertEqual(expected, out)


if __name__ == '__main__':
    unittest.main()
