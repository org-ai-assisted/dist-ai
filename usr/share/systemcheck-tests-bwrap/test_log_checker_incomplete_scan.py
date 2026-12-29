#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Regression: check_service_logs must SURFACE an incomplete journal scan, never
report a clean OK when the security-relevant log read was cut short.

The surfaced signal that matters is the service_scan_incomplete GLOBAL: check_service_logs
sets it, main reads it to set its exit code, and check_services.bsh (`|| journal_read_rc=$?`)
turns a non-zero exit into EXIT_CODE + a WARNing at EVERY verbosity. (A global, not the
function's return value: capturing the return via `check_service_logs || rc=$?` would run
the whole body with errexit OFF and silently swallow an unguarded internal failure into a
clean scan.) The matched-service stdout is shown only at verbose>=1, so an incomplete scan
that signalled ONLY through stdout would be dropped and still report a clean exit 0. These
tests therefore assert the global, not merely the stdout warning text.

Two ways a service-log scan can be incomplete; service_scan_incomplete must be true for each:

  * CAP: the service read hits the systemcheck_journal_max_lines head cap, so log
    lines past the cap go unscanned. journal_read_truncated then succeeds.

  * TIMEOUT: a last-boot read that hits the wall-clock backstop (124/137), distinct from
    the tolerated absent-logs case. (A this_boot read failure instead aborts under the
    function's own errexit and surfaces as a non-zero exit -- not covered here.)

An untruncated, complete scan must leave service_scan_incomplete=false (positive counterpart,
so the tests above cannot pass vacuously).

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
    not read as a clean scan."""

    def _run_capped(self, cap, service_lines):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        ## A function stub is fine (no real timeout is exercised here).
        stub = (
            'leaprun() { case "$1" in'
            f' read-journalctl-logs-this-boot) seq --format="error %g" 1 {int(service_lines)} ;;'
            ' *) : ;; esac ; }\n'
        )
        body = (
            stub
            + f'TMPDIR={shlex.quote(tmp)}\n'
            + f'systemcheck_journal_max_lines={int(cap)}\n'
            + 'journal_ignore_fixed_list=( )\n'
            + 'journal_ignore_patterns_list=( )\n'
            ## Read the service_scan_incomplete GLOBAL: the always-acted-on signal main
            ## turns into its exit code. `|| true` so the printf runs regardless (the test
            ## asserts on the global, not the call's exit).
            + 'check_service_logs this_boot || true\n'
            + 'printf "SCAN_INCOMPLETE=%s\\n" "${service_scan_incomplete}"\n'
        )
        return self._run(body, ['/usr/share/qubes'])

    def test_service_cap_truncation_flags_incomplete(self) -> None:
        ## cap 3, service read emits 20 lines (truncates). The service truncation must set service_scan_incomplete=true
        ## (NOT only the verbose-gated stdout) and carry the detail warning.
        proc = self._run_capped(cap=3, service_lines=20)
        self.assertIn('SCAN_INCOMPLETE=true', proc.stdout.splitlines(),
                      f'a cap cut-off on the service scan must set'
                      f'service_scan_incomplete=true so main sets a non-zero exit, not read '
                      f'as a clean OK:\n{proc.stdout}\n{proc.stderr}')
        self.assertIn('service journal scan truncated', proc.stdout,
                      f'the truncation detail warning must also be emitted:\n'
                      f'{proc.stdout}')
        ## Rendered as HTML: without a break the warning is glued onto the last log line.
        self.assertIn('error 3<br>\nsystemcheck: WARNING', proc.stdout)

    def test_untruncated_service_scan_is_complete(self) -> None:
        ## Positive counterpart: a service read UNDER the cap must leave
        ## service_scan_incomplete=false and emit no truncation warning (otherwise the
        ## test above would pass vacuously).
        proc = self._run_capped(cap=100, service_lines=5)
        self.assertIn('SCAN_INCOMPLETE=false', proc.stdout.splitlines(),
                      f'a complete scan must leave service_scan_incomplete=false:\n'
                      f'{proc.stdout}\n{proc.stderr}')
        self.assertNotIn('service journal scan truncated', proc.stdout,
                         f'an un-truncated scan must not warn:\n{proc.stdout}')

    def test_lines_differing_in_trailing_whitespace_are_merged(self) -> None:
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        body = (
            'leaprun() { case "$1" in'
            ' read-journalctl-logs-this-boot)'
            ' printf "%s\\n" "error foo" "error foo  " "error bar" ;;'
            ' *) : ;; esac ; }\n'
            f'TMPDIR={shlex.quote(tmp)}\n'
            'journal_ignore_fixed_list=( )\n'
            'journal_ignore_patterns_list=( )\n'
            'check_service_logs this_boot\n'
        )
        proc = self._run(body, ['/usr/share/qubes'])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.count('error foo'), 1, proc.stdout)
        self.assertEqual(proc.stdout.count('error bar'), 1, proc.stdout)

    def test_this_boot_read_failure_flags_incomplete(self) -> None:
        ## A this_boot service read that FAILS (reader exits non-zero -- not a cap cut-off,
        ## not a 124/137 timeout) must set service_scan_incomplete=true: the running system's
        ## journal has NO absent-logs tolerance. The read is CAPTURED (|| service_rc), so this
        ## holds regardless of errexit -- i.e. in a sourced direct call too. FAILS on a
        ## bare-command read that relied on errexit to abort (errexit-off, it neither aborts
        ## nor flags -> a false clean).
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        ## Function stub: read_journal_bounded skips the `timeout` wrapper for a shell-function
        ## leaprun, so the non-zero return propagates. this_boot read fails; the
        ## rest succeeds (empty), isolating the service-read failure.
        stub = (
            'leaprun() { case "$1" in'
            ' read-journalctl-logs-this-boot) printf "a service line\\n"; return 1 ;;'
            ' *) : ;; esac ; }\n'
        )
        body = (
            stub
            + f'TMPDIR={shlex.quote(tmp)}\n'
            + 'systemcheck_journal_max_lines=10000\n'
            + 'journal_ignore_fixed_list=( )\n'
            + 'journal_ignore_patterns_list=( )\n'
            + 'check_service_logs this_boot || true\n'
            + 'printf "SCAN_INCOMPLETE=%s\\n" "${service_scan_incomplete}"\n'
        )
        proc = self._run(body, ['/usr/share/qubes'])
        self.assertIn('SCAN_INCOMPLETE=true', proc.stdout.splitlines(),
                      f'a failed this_boot service read must set service_scan_incomplete=true, '
                      f'not read as a clean scan:\n{proc.stdout}\n{proc.stderr}')
        self.assertIn('the service journal read did not complete', proc.stdout,
                      f'the read-failure detail warning must be emitted:\n{proc.stdout}')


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
            + 'check_service_logs last_boot || true\n'
            + 'printf "SCAN_INCOMPLETE=%s\\n" "${service_scan_incomplete}"\n'
        )
        return self._run(body, ['/usr/share/qubes'])

    def test_last_boot_service_timeout_flags_incomplete(self) -> None:
        proc = self._run_last_boot_timeout()
        self.assertIn('SCAN_INCOMPLETE=true', proc.stdout.splitlines(),
                      f'a last-boot read that hit the timeout backstop must set '
                      f'service_scan_incomplete=true (a wedged read, distinct from tolerated '
                      f'absent logs), not be swallowed into a clean scan:\n{proc.stdout}\n'
                      f'{proc.stderr}')
        self.assertIn('service journal read did not complete', proc.stdout,
                      f'the timeout detail warning must also be emitted:\n{proc.stdout}')


class TestEmitFailurePreservesClassification(LogCheckerHardeningBase):
    """read_journal_bounded's capped stdout emit can itself fail (ENOSPC on the
    caller's redirect target, which shares TMPDIR with the probe buffer). That emit
    failure must NOT overwrite a backstop timeout (124/137) with head's bare exit 1:
    last_boot tolerates a bare 1 as absent logs, so masking a 124 there is a false
    clean scan. The timeout classification must run BEFORE the emit's status decides
    the return."""

    def _rjb_rc(self, proc) -> int:
        """The single RJB_RC value the scenario body printed, having PROVEN the body
        ran to completion. The harness runs errexit-on and _run_capture does NOT raise
        on a non-zero body (only on timeout), so an abort before the final `printf
        RJB_RC=...` leaves empty stdout -- a bare assertIn/assertNotIn would then pass
        VACUOUSLY. Require returncode 0 and exactly one numeric RJB_RC line, so an
        aborted (or never-run) body fails loudly instead of satisfying the assertion."""
        self.assertEqual(
            proc.returncode, 0,
            f'scenario body must run to completion (reach the RJB_RC printf):\n'
            f'{proc.stdout}\n{proc.stderr}')
        values = [line.split('=', 1)[1] for line in proc.stdout.splitlines()
                  if line.startswith('RJB_RC=')]
        self.assertEqual(len(values), 1,
                         f'exactly one RJB_RC line expected:\n{proc.stdout}')
        self.assertRegex(values[0], r'^[0-9]+$',
                         f'RJB_RC must be numeric, got {values[0]!r}:\n{proc.stdout}')
        return int(values[0])

    def test_timeout_survives_emit_enospc(self) -> None:
        stubdir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, stubdir, ignore_errors=True)
        ## EXTERNAL stub so the real `timeout ... leaprun` wrapper runs. The reader
        ## prints a line (so the probe buffer is non-empty, i.e. the emit has bytes to
        ## write) then exits 124 -- a wedged read killed after partial output.
        stub = os.path.join(stubdir, 'leaprun')
        with open(stub, 'w', encoding='utf-8') as handle:
            handle.write('#!/bin/bash\nprintf "seg fault BUG:\\n"\nexit 124\n')
        os.chmod(stub, 0o700)
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        body = (
            f'export PATH={shlex.quote(stubdir)}:"${{PATH}}"\n'
            + f'TMPDIR={shlex.quote(tmp)}\n'
            ## Non-zero cap -> the buffered emit path (max=0 is a different, unguarded
            ## passthrough). The read timeout is left at its default: irrelevant here,
            ## since the stub exits 124 at once (no sleep for the backstop to cut).
            + 'systemcheck_journal_max_lines=100\n'
            ## Redirect ONLY the read_journal_bounded call's stdout to /dev/full so the
            ## capped `head` emit fails ENOSPC; the RJB_RC printf below is unaffected.
            ## Capture via `|| rc=$?` (the harness runs errexit-on; a bare `; rc=$?` would
            ## abort on the non-zero return before the printf) -- matches how the real
            ## callers capture this read.
            + 'rc=0\n'
            + 'read_journal_bounded read-journalctl-logs-last-boot > /dev/full || rc="${?}"\n'
            + 'printf "RJB_RC=%s\\n" "${rc}"\n'
        )
        proc = self._run(body, ['/usr/share/qubes'])
        self.assertEqual(
            self._rjb_rc(proc), 124,
            f'a reader timeout (124) must survive a coincident stdout-emit '
            f'ENOSPC, not be masked to head exit 1 (which last_boot tolerates '
            f'as absent logs -> false clean scan):\n{proc.stdout}\n{proc.stderr}')

    def test_truncation_with_emit_enospc_surfaces(self) -> None:
        stubdir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, stubdir, ignore_errors=True)
        ## Reader exits 0 but emits MORE than the cap (a genuine truncation). The capped
        ## emit then hits ENOSPC. The truncation branch must NOT return a bare 0 (which
        ## discards the emit failure): on a this_boot kernel read that would leave
        ## kernel_rc=0 and service_scan_incomplete unset, so a dropped PRE-cap critical
        ## line is reported only as "raise the cap". Must return the emit failure instead
        ## (last_boot still carries truncation via its flag, so no regression there).
        stub = os.path.join(stubdir, 'leaprun')
        with open(stub, 'w', encoding='utf-8') as handle:
            handle.write(
                '#!/bin/bash\nprintf "k1\\nk2\\nBUG: paging\\npast-cap\\n"\nexit 0\n')
        os.chmod(stub, 0o700)
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        body = (
            f'export PATH={shlex.quote(stubdir)}:"${{PATH}}"\n'
            + f'TMPDIR={shlex.quote(tmp)}\n'
            ## cap 3 < 4 emitted lines -> truncation; emit to /dev/full -> ENOSPC.
            + 'systemcheck_journal_max_lines=3\n'
            + 'rc=0\n'
            + 'read_journal_bounded read-journalctl-logs-last-boot > /dev/full || rc="${?}"\n'
            + 'printf "RJB_RC=%s\\n" "${rc}"\n'
        )
        proc = self._run(body, ['/usr/share/qubes'])
        self.assertNotEqual(
            self._rjb_rc(proc), 0,
            f'a cap truncation whose capped emit also failed (ENOSPC) must '
            f'return non-zero, not a bare 0 that masks the dropped pre-cap '
            f'lines into a "raise the cap" report:\n{proc.stdout}\n{proc.stderr}')


if __name__ == '__main__':
    unittest.main()
