#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Regression tests for log-checker's journal-read bound (read_journal_bounded).

The systemd journal read is O(journal size); on a long-lived machine the full
read makes the leak-test appear to hang (systemcheck #53). The fix HEAD-bounds
the read -- journalctl --boot is chronological, so 'head -n N' keeps the
security-crucial boot section and SIGPIPEs the reader so it STOPS early (the
read is O(N), not O(journal size)) -- with a generous wall-clock timeout
backstop for a wedged reader.

Only leaprun is stubbed, as an EXTERNAL script on PATH (not a bash function) so
the real 'timeout ... leaprun' wrapper can exec it; read_journal_bounded itself
is the REAL log-checker function (sourced via the source-able guard). These FAIL
on the pre-fix log-checker, which has no read_journal_bounded and reads the whole
journal unbounded.
"""

import os
import shlex
import shutil
import tempfile
import unittest

from systemcheck_testlib import LogCheckerHardeningBase

## External leaprun stub: optional pre-sleep (to exercise the timeout backstop),
## then emit STUB_LINES numbered lines (1..N) for the journal-read action. seq is
## used so the FIRST line is '1' and the LAST is the count -- a head bound keeps
## '1' and drops the tail, a tail bound would do the opposite.
STUB = """#!/bin/bash
[ -z "${STUB_SLEEP:-}" ] || sleep "${STUB_SLEEP}"
case "${1:-}" in
  read-journalctl-logs-this-boot) seq 1 "${STUB_LINES:-1000}" ;;
  *) : ;;
esac
"""


class LogCheckerJournalBoundBase(LogCheckerHardeningBase):
    def _run_bounded(self, max_lines, timeout, stub_lines=1000, stub_sleep=''):
        stubdir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, stubdir, ignore_errors=True)
        stub = os.path.join(stubdir, 'leaprun')
        with open(stub, 'w', encoding='utf-8') as handle:
            handle.write(STUB)
        ## 0o700, not 0o755: the stub runs as the same UID, so group/other bits are
        ## needless and trip Bandit B103 (world-accessible mode).
        os.chmod(stub, 0o700)
        env = f'STUB_LINES={shlex.quote(str(stub_lines))}'
        if stub_sleep != '':
            env += f' STUB_SLEEP={shlex.quote(str(stub_sleep))}'
        ## read_journal_bounded resolves leaprun via PATH (the external stub shadows
        ## the real client) and reads its bound from the config vars source_config
        ## would set. RC captures a backstop-timeout return; the summary lines let
        ## the assertions check the head bound deterministically.
        body = (
            f'export PATH={shlex.quote(stubdir)}:"${{PATH}}"\n'
            f'export {env}\n'
            f'systemcheck_journal_max_lines={shlex.quote(str(max_lines))}\n'
            f'systemcheck_journal_read_timeout={shlex.quote(str(timeout))}\n'
            'rc=0\n'
            'out="$(read_journal_bounded read-journalctl-logs-this-boot)" || rc="$?"\n'
            'printf "RC=%s\\n" "${rc}"\n'
            "printf 'LINES=%s\\n' \"$(printf '%s' \"${out}\" | grep -c . || true)\"\n"
            "printf 'FIRST=%s\\n' \"$(printf '%s\\n' \"${out}\" | head -n1)\"\n"
            "printf 'HASLAST=%s\\n' \"$(printf '%s' \"${out}\" | grep -c '^1000$' || true)\"\n"
        )
        proc = self._run(body, [])
        fields = {}
        for line in (proc.stdout + proc.stderr).splitlines():
            if '=' in line and line.split('=', 1)[0] in (
                    'RC', 'LINES', 'FIRST', 'HASLAST'):
                key, val = line.split('=', 1)
                fields[key] = val
        return proc, fields


class TestJournalReadBound(LogCheckerJournalBoundBase):
    def test_head_cap_keeps_first_n_drops_tail(self) -> None:
        ## 1000-line journal, cap 100 -> exactly the FIRST 100 lines (boot section);
        ## the tail (line 1000) is dropped. Fails on the pre-fix log-checker (no
        ## read_journal_bounded -> the sourced body errors).
        proc, f = self._run_bounded(max_lines=100, timeout=0, stub_lines=1000)
        self.assertEqual(f.get('RC'), '0', f'bounded read should succeed:\n{proc.stdout}')
        self.assertEqual(f.get('LINES'), '100',
                         f'head cap must keep exactly 100 lines:\n{proc.stdout}')
        self.assertEqual(f.get('FIRST'), '1',
                         f'head bound must keep the FIRST line (boot):\n{proc.stdout}')
        self.assertEqual(f.get('HASLAST'), '0',
                         f'head bound must DROP the tail (line 1000):\n{proc.stdout}')

    def test_zero_is_unlimited(self) -> None:
        ## max_lines=0 is the explicit escape hatch: no cap, the whole read passes.
        proc, f = self._run_bounded(max_lines=0, timeout=0, stub_lines=1000)
        self.assertEqual(f.get('RC'), '0', f'unlimited read should succeed:\n{proc.stdout}')
        self.assertEqual(f.get('LINES'), '1000',
                         f'0 must read every line:\n{proc.stdout}')
        self.assertEqual(f.get('HASLAST'), '1',
                         f'0 must keep the tail (line 1000):\n{proc.stdout}')

    def test_leading_zero_cap_fails_closed(self) -> None:
        ## A leading-zero cap is not a valid whole number (is_whole_number rejects
        ## it) and would octal-misparse ('$(( 010 + 1 ))' -> 9 vs 'head -n 010' ->
        ## 10; '08'/'09' abort arithmetic). Reject it with a non-zero exit (the
        ## caller WARNs), never a silent wrong cap. Fails on '$(( 10#${max} ))'.
        proc, f = self._run_bounded(max_lines='010', timeout=0, stub_lines=100)
        self.assertNotEqual(f.get('RC'), '0',
                            f'a leading-zero cap must fail closed:\n{proc.stdout}')
        self.assertEqual(f.get('LINES'), '0',
                         f'fail-closed read yields no journal lines:\n{proc.stdout}')

    def test_nondecimal_cap_fails_closed(self) -> None:
        ## A non-decimal cap must NOT reach '$(( ))' unchecked: '1-1' evaluates to
        ## 0, which would silently DISABLE the cap (unbounded read, no truncation
        ## flag). read_journal_bounded must reject it with a non-zero exit (the
        ## caller then WARNs), as the old 'head -n "1-1"' did. Fails on a raw
        ## 'local max=$(( 10#${...} ))' (which also disables the cap on '1-1').
        proc, f = self._run_bounded(max_lines='1-1', timeout=0, stub_lines=100)
        self.assertNotEqual(f.get('RC'), '0',
                            f'a non-decimal cap must fail closed, not disable the cap:\n{proc.stdout}')
        self.assertEqual(f.get('LINES'), '0',
                         f'fail-closed read yields no journal lines:\n{proc.stdout}')

    def test_overflow_cap_fails_closed(self) -> None:
        ## An all-digit value beyond int64 wraps in '$(( ))' -- 2^64 -> 0 (the
        ## dangerous unbounded false-OK), 2^63 -> a negative 'head -n'.
        ## is_whole_number_int64 rejects it; fail closed. Fails on '$(( 10#${max} ))'.
        proc, f = self._run_bounded(max_lines='18446744073709551616', timeout=0,
                                    stub_lines=100)
        self.assertNotEqual(f.get('RC'), '0',
                            f'an over-int64 cap must fail closed, not disable the cap:\n{proc.stdout}')
        self.assertEqual(f.get('LINES'), '0',
                         f'fail-closed read yields no journal lines:\n{proc.stdout}')

    def test_timeout_backstop_cuts_a_wedged_read(self) -> None:
        ## No line cap (max_lines=0) + a reader that sleeps 5s + a 1s timeout: the
        ## backstop must cut it and return non-zero (so the caller WARNS, never a
        ## false OK), not block for the full sleep.
        proc, f = self._run_bounded(max_lines=0, timeout=1, stub_lines=10,
                                    stub_sleep=5)
        self.assertIn(f.get('RC'), ('124', '137'),
                      f'timeout backstop must return 124/137:\n{proc.stdout}')
        self.assertEqual(f.get('LINES'), '0',
                         f'a wedged read yields no journal lines:\n{proc.stdout}')


class TestMainGateRejectsUnsoundCap(LogCheckerHardeningBase):
    """main() gates an unsound journal cap (from source_config) BEFORE dispatch.

    The module modes run read_journal_bounded under '|| true', so WITHOUT the gate
    its fail-closed return is SWALLOWED into an empty (clean) result -- 'main
    get_failed_load_modules_list' exits 0 with no output, a failed-module scan that
    silently finds nothing. These FAIL on a log-checker whose main() lacks the gate
    (RC=0, empty), and confirm a VALID cap still passes the gate into dispatch."""

    def _run_main_mode(self, mode, cap):
        conf = 'systemcheck_journal_max_lines=' + str(cap)
        ## Isolate the config dirs (a dev host ships /etc/systemcheck.d/30_default.conf
        ## which would override the cap under test) AND /var/cache, so prep_temp_dir's
        ## 0700-dir creation succeeds on the no-gate path -- otherwise ITS failure, not
        ## the '|| true' swallow, would be what returns non-zero and the canary would
        ## not bite. leaprun is deliberately NOT stubbed: the gate returns before any
        ## read on an unsound cap, and on a valid cap the absent reader is swallowed by
        ## the same '|| true' (RC=0), so neither assertion depends on a live reader.
        body = (
            "printf '%s\\n' " + shlex.quote(conf)
            + " > /etc/systemcheck.d/99-cap.conf\n"
            "rc=0\n"
            'out="$(main ' + shlex.quote(mode) + ')" || rc="$?"\n'
            "printf 'RC=%s\\n' \"${rc}\"\n"
            "printf 'LINES=%s\\n' \"$(printf '%s' \"${out}\" | grep -c . || true)\"\n"
        )
        proc = self._run(body, ['/etc/systemcheck.d',
                                '/usr/local/etc/systemcheck.d', '/var/cache'])
        fields = {}
        for line in (proc.stdout + proc.stderr).splitlines():
            if '=' in line and line.split('=', 1)[0] in ('RC', 'LINES'):
                key, val = line.split('=', 1)
                fields[key] = val
        return proc, fields

    def test_leading_zero_cap_rejected_before_dispatch(self) -> None:
        proc, f = self._run_main_mode('get_failed_load_modules_list', '010')
        self.assertNotEqual(
            f.get('RC'), '0',
            f'an unsound cap must fail main before dispatch, not be swallowed into '
            f'an empty module scan:\n{proc.stdout}')
        self.assertEqual(f.get('LINES'), '0',
                         f'a gate-rejected run emits no module lines:\n{proc.stdout}')

    def test_nondecimal_cap_rejected_before_dispatch(self) -> None:
        proc, f = self._run_main_mode('get_failed_load_modules_list', '1-1')
        self.assertNotEqual(
            f.get('RC'), '0',
            f"a '1-1' cap (that $(( )) would silently treat as 0 = unbounded) must "
            f'fail main before dispatch:\n{proc.stdout}')

    def test_valid_cap_passes_gate_into_dispatch(self) -> None:
        ## A sound cap must NOT be rejected by the gate: main proceeds to dispatch,
        ## where the unstubbed reader is swallowed by the mode's own '|| true' (RC=0).
        proc, f = self._run_main_mode('get_failed_load_modules_list', '10000')
        self.assertEqual(
            f.get('RC'), '0',
            f'a valid cap must pass the gate, not be rejected:\n{proc.stdout}')


if __name__ == '__main__':
    unittest.main()
