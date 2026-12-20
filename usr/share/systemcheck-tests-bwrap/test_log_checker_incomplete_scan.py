#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Regression: check_service_logs must SURFACE an incomplete journal scan, never
report a clean OK when the security-relevant log read was cut short.

The surfaced signal that matters is check_service_logs' RETURN CODE: check_services.bsh
captures it (`|| journal_read_rc=$?`) and, when non-zero, sets EXIT_CODE and WARNs at
EVERY verbosity. The matched-service stdout is shown only at verbose>=1 (the caller
early-returns before it at the default verbosity), so an incomplete scan that signalled
ONLY through stdout would be silently dropped and still report a clean exit 0. These
tests therefore assert the non-zero RETURN, not merely the stdout warning text.

Two ways a service-log scan can be incomplete; check_service_logs must return non-zero
for each:

  * CAP: the service read hits the systemcheck_journal_max_lines head cap, so log
    lines past the cap go unscanned. read_journal_bounded sets journal_read_truncated=1
    (read before the later kernel read resets the shared flag).

  * TIMEOUT / read failure: a read that hits the wall-clock backstop (124/137) -- for
    this_boot, ANY non-zero read; for last_boot, a timeout distinct from the tolerated
    absent-logs case.

An untruncated, complete scan must return 0 (positive counterpart, so the tests above
cannot pass vacuously).

bwrap-only: the harness sources the REAL source-able log-checker and isolates the
absolute paths it reads under a tmpfs.
"""

import os
import shlex
import shutil
import tempfile
import unittest

from systemcheck_testlib import LogCheckerHardeningBase


class TestServiceScanTruncationSurfaced(LogCheckerHardeningBase):
    """A service read cut off at the head cap must surface a truncation WARNING,
    not read as a clean scan (the shared truncation flag is reset by the later
    kernel read, so the service read's value must be captured first)."""

    def _run_capped(self, cap, service_lines, kernel_lines):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        ## leaprun stub: emit N numbered lines for the service read and M for the
        ## kernel read, so the service read truncates at the cap while the kernel
        ## read does not -- the ordering under which check_service_logs must still
        ## surface the service truncation (the kernel read resets the shared flag).
        ## A function stub is fine (no real timeout is exercised here).
        stub = (
            'leaprun() { case "$1" in'
            f' read-journalctl-logs-this-boot) seq 1 {int(service_lines)} ;;'
            f' read-journalctl-kernel-logs-this-boot) seq 1 {int(kernel_lines)} ;;'
            ' *) : ;; esac ; }\n'
        )
        body = (
            stub
            + f'TMPDIR={shlex.quote(tmp)}\n'
            + f'systemcheck_journal_max_lines={int(cap)}\n'
            + 'journal_ignore_fixed_list=( )\n'
            + 'journal_ignore_patterns_list=( )\n'
            ## Capture the return code: it is the always-acted-on incompleteness signal.
            + 'service_scan_rc=0\n'
            + 'check_service_logs this_boot || service_scan_rc="${?}"\n'
            + 'printf "SERVICE_SCAN_RC=%s\\n" "${service_scan_rc}"\n'
        )
        return self._run(body, ['/usr/share/qubes'])

    def test_service_cap_truncation_returns_nonzero(self) -> None:
        ## cap 3, service read emits 20 lines (truncates), kernel read 1 line
        ## (does not). The service truncation must be surfaced as a non-zero return
        ## (NOT only on the verbose-gated stdout) and carry the detail warning.
        proc = self._run_capped(cap=3, service_lines=20, kernel_lines=1)
        self.assertNotIn('SERVICE_SCAN_RC=0', proc.stdout,
                         f'a cap cut-off on the service scan must return NON-ZERO so '
                         f'the caller sets EXIT_CODE, not read as a clean OK:\n'
                         f'{proc.stdout}\n{proc.stderr}')
        self.assertIn('service journal scan truncated', proc.stdout,
                      f'the truncation detail warning must also be emitted:\n'
                      f'{proc.stdout}')

    def test_untruncated_service_scan_returns_zero(self) -> None:
        ## Positive counterpart: a service read UNDER the cap must return 0 and emit
        ## no truncation warning (otherwise the test above would pass vacuously).
        proc = self._run_capped(cap=100, service_lines=5, kernel_lines=1)
        self.assertIn('SERVICE_SCAN_RC=0', proc.stdout,
                      f'a complete scan must return 0:\n{proc.stdout}\n{proc.stderr}')
        self.assertNotIn('service journal scan truncated', proc.stdout,
                         f'an un-truncated scan must not warn:\n{proc.stdout}')


class TestLastBootTimeoutSurfaced(LogCheckerHardeningBase):
    """A previous-boot read that hits the wall-clock backstop (124/137) must
    surface a timeout WARNING, not be swallowed by the absent-logs `|| true`."""

    def _run_last_boot_timeout(self):
        stubdir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, stubdir, ignore_errors=True)
        ## EXTERNAL leaprun stub (not a bash function) so the REAL
        ## `timeout ... leaprun` wrapper in read_journal_bounded can cut it: the
        ## last-boot service read sleeps past the timeout; everything else is
        ## empty. The backstop returns 124, which the fix must surface.
        stub = os.path.join(stubdir, 'leaprun')
        with open(stub, 'w', encoding='utf-8') as handle:
            handle.write(
                '#!/bin/bash\n'
                'case "${1:-}" in\n'
                '  read-journalctl-logs-last-boot) sleep 5 ;;\n'
                '  *) : ;;\n'
                'esac\n')
        os.chmod(stub, 0o700)
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        body = (
            f'export PATH={shlex.quote(stubdir)}:"${{PATH}}"\n'
            + f'TMPDIR={shlex.quote(tmp)}\n'
            ## No line cap; a 1s read timeout so the 5s sleep trips the backstop.
            + 'systemcheck_journal_max_lines=0\n'
            + 'systemcheck_journal_read_timeout=1\n'
            + 'journal_ignore_fixed_list=( )\n'
            + 'journal_ignore_patterns_list=( )\n'
            + 'service_scan_rc=0\n'
            + 'check_service_logs last_boot || service_scan_rc="${?}"\n'
            + 'printf "SERVICE_SCAN_RC=%s\\n" "${service_scan_rc}"\n'
        )
        return self._run(body, ['/usr/share/qubes'])

    def test_last_boot_service_timeout_returns_nonzero(self) -> None:
        proc = self._run_last_boot_timeout()
        self.assertNotIn('SERVICE_SCAN_RC=0', proc.stdout,
                         f'a last-boot read that hit the timeout backstop must return '
                         f'NON-ZERO (a wedged read, distinct from tolerated absent logs), '
                         f'not be swallowed into a clean scan:\n{proc.stdout}\n{proc.stderr}')
        self.assertIn('service journal read did not complete', proc.stdout,
                      f'the timeout detail warning must also be emitted:\n{proc.stdout}')


if __name__ == '__main__':
    unittest.main()
