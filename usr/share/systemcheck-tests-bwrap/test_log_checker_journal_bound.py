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
    """An unsound journal cap must never yield a silent CLEAN module scan: 'main
    get_failed_load_modules_list' with a bad cap must FAIL (rc 1) with NO output, not
    exit 0 finding nothing. TWO defenses enforce this -- main()'s pre-dispatch cap gate
    AND read_journal_bounded's own self-guard -- either of which rejects the cap before
    it reaches 'head -n'. The property (and this test) breaks only if BOTH regress; a
    single gate's removal leaves it intact, which is correct.

    EXECUTES log-checker (not source): main runs with production errexit semantics (a
    sourced 'main' on the LHS of '||' runs its whole body with errexit OFF) and yields
    a REAL captured exit code. The cap is an exported env var, NOT a drop-in, so the
    case is independent of /etc/systemcheck.d existing and of the ambient umask (a
    world-writable drop-in would be refused by source_config); the config dirs are
    still tmpfs-isolated so a host's own 30_default.conf cannot override the var, and
    an empty / absent dir leaves the exported var in force. To keep the regression
    observable HOST-INDEPENDENTLY, the run is HERMETIC: /var/cache (prep_temp_dir's
    TMPDIR parent) is tmpfs-isolated and leaprun is stubbed. If the cap-rejection
    regresses, the run reaches real dispatch -- 'head -n <unsound>' errors or scans
    unbounded, yielding non-empty output / rc 0 that FAILS _assert_gate_rejected --
    instead of a host-dependent vacuous pass (a root-owned host /var/cache could make
    prep_temp_dir fail rc 1 + empty, the exact rejection signature).
    The valid-cap accept side is covered by the read_journal_bounded head-cap tests,
    which pass a sound cap through journal_max_lines_valid."""

    def _exec_main(self, mode, cap):
        stubdir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, stubdir, ignore_errors=True)
        stub = os.path.join(stubdir, 'leaprun')
        with open(stub, 'w', encoding='utf-8') as handle:
            handle.write(STUB)
        ## 0o700, not 0o755: same UID, and world bits trip Bandit B103.
        os.chmod(stub, 0o700)
        env = dict(os.environ)
        env['systemcheck_journal_max_lines'] = str(cap)
        env['LC_ALL'] = 'C'
        env['PATH'] = stubdir + os.pathsep + env['PATH']
        ## Isolate /var/cache (prep_temp_dir's hardcoded TMPDIR parent) and stub leaprun
        ## so a cap-rejection regression runs hermetically into dispatch (where it fails
        ## _assert_gate_rejected) rather than giving a host-/var/cache-dependent vacuous
        ## pass or reaching a live privleapd.
        cmd = self._wrap(
            ['bash', self._log_checker(), mode],
            ['/var/cache', '/etc/systemcheck.d', '/usr/local/etc/systemcheck.d'])
        return subprocess.run(
            cmd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, timeout=30, text=True, check=False)

    def _assert_gate_rejected(self, cap, why) -> None:
        ## With the cap rejected, main fails with a SILENT 'return 1' before dispatch.
        ## Pin BOTH exit 1 AND empty output so a merely-non-zero exit cannot satisfy this
        ## vacuously: a dispatch that RAN emits head's cap error or an unbounded scan
        ## (non-empty, via 'exec 2>&1'), an unrecognized mode prints an error, a syntax
        ## error is exit 2, a signal is negative -- none is the clean cap rejection.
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


class TestMainModuleQueryFailsOnTruncation(LogCheckerHardeningBase):
    """A VALID cap that TRUNCATES must FAIL the module-query dispatch modes, not
    return a PARTIAL list/count. The gate above only rejects an UNSOUND cap; a sound
    cap proceeds to dispatch, where read_journal_bounded ran in a `( ... || true )`
    subshell -- the subshell TRAPPED journal_read_truncated and the `|| true` MASKED a
    hard read failure. So a cap that cut off a non-tirdad 'Failed to insert module'
    record beyond it yielded a SUCCESSFUL list of only tirdad; preparation.bsh then
    applied the tirdad-only CI tolerance and wrongly IGNORED a real
    systemd-modules-load.service failure (a false OK). The fix reads in the main shell
    and returns non-zero on any incomplete read, so the caller rejects the tolerance.

    EXECUTES log-checker (production errexit) with an EXTERNAL leaprun stub on PATH
    (so the real `timeout ... leaprun` path runs) and /var/cache isolated for
    prep_temp_dir. FAILS on the pre-fix log-checker (truncation masked -> exit 0 with
    a partial tirdad-only list / short count)."""

    ## A tirdad insertion failure and a key-rejection record WITHIN a cap of 2, then a
    ## SECOND, non-tirdad insertion failure LAST -- so a head cap of 2 keeps only the
    ## first two and DROPS 'evilmod', the exact masking scenario. A complete (uncapped)
    ## read keeps all three, proving the capped failure is the truncation, not an
    ## unrelated error, and that a genuine non-tirdad failure is still surfaced.
    STUB = (
        '#!/bin/bash\n'
        'case "${1:-}" in\n'
        '  read-journalctl-logs-this-boot)\n'
        "    printf '%s\\n' \"kernel: Failed to insert module 'tirdad': Key was rejected by service\"\n"
        "    printf '%s\\n' 'kernel: Loading of module with unavailable key is rejected'\n"
        "    printf '%s\\n' \"kernel: Failed to insert module 'evilmod': Key was rejected by service\"\n"
        '    ;;\n'
        '  *) : ;;\n'
        'esac\n'
    )

    def _exec_module_query(self, mode, cap):
        stubdir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, stubdir, ignore_errors=True)
        stub = os.path.join(stubdir, 'leaprun')
        with open(stub, 'w', encoding='utf-8') as handle:
            handle.write(self.STUB)
        ## 0o700, not 0o755 -- same UID, and world bits trip Bandit B103.
        os.chmod(stub, 0o700)
        env = dict(os.environ)
        env['systemcheck_journal_max_lines'] = str(cap)
        env['systemcheck_journal_read_timeout'] = '30'
        env['LC_ALL'] = 'C'
        env['PATH'] = stubdir + os.pathsep + env['PATH']
        ## Isolate /var/cache (prep_temp_dir's hardcoded TMPDIR parent) AND the config
        ## dirs (a host drop-in must not override the exported cap).
        cmd = self._wrap(
            ['bash', self._log_checker(), mode],
            ['/var/cache', '/etc/systemcheck.d', '/usr/local/etc/systemcheck.d'])
        return subprocess.run(
            cmd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, timeout=30, text=True, check=False)

    def _assert_truncation_failsafe(self, mode, why) -> None:
        ## cap 2 truncates the third record. The fail-safe signature is BOTH non-zero
        ## AND empty output: the parse is skipped, so nothing is emitted. Pinning the
        ## empty body (as the unsound-cap gate test does) stops an UNRELATED non-zero
        ## -- a bwrap/tmpfs setup error, a missing stub, a syntax error (exit 2), an
        ## unrecognized mode (which prints to the merged stderr) -- from satisfying
        ## the test vacuously. OLD: dispatch ran, exited 0 with a partial body.
        proc = self._exec_module_query(mode, 2)
        self.assertNotEqual(
            proc.returncode, 0, f'{why}: a truncated read must FAIL:\n{proc.stdout}')
        self.assertEqual(
            proc.stdout.strip(), '',
            f'{why}: the fail-safe emits nothing (a body means dispatch ran and '
            f'returned a partial result):\n{proc.stdout}')

    def test_truncated_module_list_fails_not_partial(self) -> None:
        ## OLD: exit 0, a tirdad-only list (the false OK). Fixed: non-zero + empty, so
        ## preparation.bsh's `|| return 1` rejects the tolerance and the service
        ## failure is NOT ignored.
        self._assert_truncation_failsafe(
            'get_failed_load_modules_list', 'module-list truncation')

    def test_truncated_rejected_count_fails_not_partial(self) -> None:
        ## Same incomplete-read fail-safe for the rejected-count mode (coderabbit
        ## "Also applies to: 475"). OLD: grep found the in-cap rejection line, exit 0.
        self._assert_truncation_failsafe(
            'get_kernel_module_key_rejected_count', 'rejected-count truncation')

    def test_capped_complete_module_list_surfaces_all(self) -> None:
        ## Control exercising the SAME capped/buffered read path as the truncation
        ## tests, but with a cap (10) the 3-line journal does NOT reach: no truncation,
        ## so a complete read succeeds AND lists BOTH modules. This proves the capped
        ## path itself is healthy -- so a failure SPECIFIC to that path cannot make the
        ## truncation tests above pass for the wrong reason -- and that a real
        ## non-tirdad failure is surfaced when the read is complete. (cap 0 = the
        ## UNBOUNDED branch, a different path, so it would not guard this.)
        proc = self._exec_module_query('get_failed_load_modules_list', 10)
        self.assertEqual(
            proc.returncode, 0,
            f'a capped but complete module-list read must succeed:\n{proc.stdout}')
        self.assertIn('tirdad', proc.stdout)
        self.assertIn('evilmod', proc.stdout)


if __name__ == '__main__':
    unittest.main()
