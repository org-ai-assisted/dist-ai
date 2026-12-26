#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
check_spectre_meltdown must not call a timeout or an error "Vulnerable", and the
journal ignore rules in 30_default.conf must match the lines they are meant for.
"""

import os
import subprocess
import unittest

from systemcheck_testlib import systemcheck_dir

STUBS = """
emit_message() { printf '%s\\n' "$1: $2"; }
run_if_verbose() { "$@"; }
if_you_know_what_you_are_doing_funct() { true; }
timeout() { return "${CHECKER_RC}"; }
verbose=0 spectre_meltdown_check=true status_ok=ok PROJECT_HOMEPAGE=x EXIT_CODE=0
"""

IGNORED = (
    "Sep 29 00:08:07 localhost kernel: app[1]: segfault at 0 ip 0 sp 0 error 4 "
    "likely on CPU 2 (core 2, socket 0)",
    "Nov 18 12:23:56 host qrexec-client-vm[1818]: Error reading from stdin: "
    "Kind(UnexpectedEof)",
    "Oct 30 06:33:12 host qubes-whonix-postinit[1420]: Failed to read "
    "/qubes-netvm-gateway6",
    "Oct 30 06:33:12 host qubes-whonix-postinit[1386]: WARNING: 'qubesdb-read "
    "/qubes-netvm-gateway6' failed!",
    "Oct 30 06:33:14 host tor-config-sane[1689]: Failed to read "
    "/qubes-netvm-gateway6",
    "Oct 30 06:33:14 host tor-config-sane[1686]: WARNING: 'qubesdb-read "
    "/qubes-netvm-gateway6' failed!",
)

FILTER = """
journal_ignore_fixed_list=() journal_ignore_patterns_list=()
source "$1"
fixed=() patterns=()
for item in "${journal_ignore_fixed_list[@]}"; do fixed+=( -e "${item}" ); done
for item in "${journal_ignore_patterns_list[@]}"; do patterns+=( -e "${item}" ); done
{ grep --invert-match --fixed-strings --ignore-case "${fixed[@]}" || true; } \\
  | { grep --invert-match --extended-regexp --ignore-case "${patterns[@]}" || true; }
"""


class SpectreMeltdown(unittest.TestCase):
    """Exit codes: 0 fine, 2 vulnerable, 3 unknown, 255 error, 124/137 timeout."""

    def result(self, code: int) -> str:
        """Run the check with a checker that exits with code."""
        subject = os.path.join(systemcheck_dir(), 'check_spectre_meltdown.bsh')
        return subprocess.run(
            ['bash', '-c', STUBS + 'source "$1"; check_spectre_meltdown; '
             'printf "%s\\n" "EXIT_CODE=${EXIT_CODE}"', 'bash', subject],
            env={**os.environ, 'CHECKER_RC': str(code)}, check=True,
            capture_output=True, text=True, timeout=30).stdout

    def test_results(self) -> None:
        """Only exit code 2 means vulnerable."""
        self.assertIn('not vulnerable', self.result(0))
        self.assertIn('Result: Vulnerable', self.result(2))
        for code in (3, 124, 137, 255):
            with self.subTest(code=code):
                output = self.result(code)
                self.assertIn('could not be determined', output)
                self.assertNotIn('Vulnerable', output)
                self.assertIn('EXIT_CODE=1', output)


class IgnoreRules(unittest.TestCase):
    """The sample lines are those quoted next to the rules."""

    def test_sample_lines_are_ignored(self) -> None:
        """An unrelated line stays, the samples go."""
        config = os.path.join(
            os.path.dirname(os.path.dirname(os.path.dirname(systemcheck_dir()))),
            'etc/systemcheck.d/30_default.conf')
        kept = 'Jan 01 00:00:00 host x[1]: some failure'
        output = subprocess.run(
            ['bash', '-c', FILTER, 'bash', config],
            input='\n'.join(IGNORED + (kept,)) + '\n', check=True,
            capture_output=True, text=True, timeout=30).stdout
        self.assertEqual(output.splitlines(), [kept])


if __name__ == '__main__':
    unittest.main()
