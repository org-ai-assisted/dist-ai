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
import subprocess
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
    """main() gates an unsound journal cap BEFORE dispatch, so the '|| true' module
    modes cannot swallow read_journal_bounded's fail-closed return into an empty
    (clean) scan -- 'main get_failed_load_modules_list' would otherwise exit 0 with
    no output, a failed-module scan that silently finds nothing.

    EXECUTES log-checker (not source): main runs with production errexit semantics (a
    sourced 'main' on the LHS of '||' runs its whole body with errexit OFF) and yields
    a REAL captured exit code. The cap is an exported env var, NOT a drop-in, so the
    case is independent of /etc/systemcheck.d existing and of the ambient umask (a
    world-writable drop-in would be refused by source_config); the config dirs are
    still tmpfs-isolated so a host's own 30_default.conf cannot override the var, and
    an empty / absent dir leaves the exported var in force. An unsound cap returns at
    the gate BEFORE prep_temp_dir and dispatch, so nothing is read and no scratch
    touches the host -- hence no /var/cache isolation and no leaprun are needed, and
    the valid-cap path (which would) is deliberately not exercised here: the shared
    validator's accept side is already covered by the read_journal_bounded head-cap
    tests, which pass a sound cap through journal_max_lines_valid."""

    def _exec_main(self, mode, cap):
        env = dict(os.environ)
        env['systemcheck_journal_max_lines'] = str(cap)
        env['LC_ALL'] = 'C'
        cmd = self._wrap(['bash', self._log_checker(), mode],
                         ['/etc/systemcheck.d', '/usr/local/etc/systemcheck.d'])
        return subprocess.run(
            cmd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, timeout=30, text=True, check=False)

    def _assert_gate_rejected(self, cap, why) -> None:
        ## The gate fails main with a SILENT 'return 1' before any dispatch. Pin BOTH
        ## exit 1 AND empty output so a merely-non-zero exit cannot satisfy this
        ## vacuously: dispatch-ran is exit 0 (the '|| true' swallow), an unrecognized
        ## mode prints an error (non-empty, via 'exec 2>&1'), a syntax error is exit 2,
        ## a signal is negative -- none of which is the gate.
        proc = self._exec_main('get_failed_load_modules_list', cap)
        self.assertEqual(proc.returncode, 1,
                         f'{why}: expected the gate to fail main with exit 1, got '
                         f'rc={proc.returncode}:\n{proc.stdout}')
        self.assertEqual(proc.stdout.strip(), '',
                         f'{why}: the gate rejection must emit nothing (a non-empty '
                         f'body means dispatch ran or an unrelated error):\n{proc.stdout}')

    def test_leading_zero_cap_rejected_before_dispatch(self) -> None:
        self._assert_gate_rejected(
            '010', 'a leading-zero cap (octal-misparse) must be rejected')

    def test_nondecimal_cap_rejected_before_dispatch(self) -> None:
        self._assert_gate_rejected(
            '1-1', "a '1-1' cap ($(( )) would treat it as 0 = unbounded) must be rejected")


if __name__ == '__main__':
    unittest.main()
