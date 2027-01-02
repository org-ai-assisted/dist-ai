#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Regression tests for log-checker config hardening:

  * check_service_logs with an EMPTY journal_ignore_fixed_list: a 'grep
    --fixed-strings' built with no '-e' pattern treats the file path as the
    pattern (no file operand) and blocks on stdin -> must skip the grep and
    filter nothing.
  * check_service_logs with an EMPTY journal_ignore_patterns_list: an empty
    extended-regexp matches every line, so 'grep --invert-match' drops ALL
    lines and the check reports clean having inspected nothing -> must skip the
    grep and filter nothing.
  * source_config keeps 'shopt -s nullglob' so an empty /etc/systemcheck.d is a
    clean no-op (an unmatched literal glob would otherwise crash under errexit).

log-checker is source-able (was_executed guard), so the tests SOURCE the real
script -- defining its functions (and the real strings.bsh helpers) without
running it or inheriting strict-mode -- then call the function under test. Only
leaprun (the privleap client, which talks to privleapd) is stubbed; the REAL
sanitize-string / stcatn / br_add run, so the sanitize -> ANSI-strip -> <br>
pipeline is exercised rather than reimplemented. Absolute-path state (the Qubes
marker-vm, the /etc config
dirs) is neutralized with a bubblewrap tmpfs only where it EXISTS on the host,
so on a non-Qubes CI container these run plain -- and still gate there, since a
real failure is exit 1 even when the sub-suite's skip is authorized. They live
in this sub-suite because on a Qubes host or one with systemcheck installed
they do need bubblewrap. The prep_temp_dir TOCTOU cases:
test_log_checker_temp_dir_isolated.py.
"""

import os
import shlex
import unittest

from systemcheck_testlib import LogCheckerHardeningBase

## A journal line matching log-checker's positive journal_search_pattern_list
## ("error"), so it survives the first match grep and reaches the ignore filters.
MATCH_LINE = 'testhost app[1]: this is an error sample'

## A matched line carrying a raw ANSI escape and HTML-ish markup: the REAL
## sanitize-string must neutralize both before the text can reach the GUI. The
## old identity stub ('sanitize-string() { cat; }') passed them through verbatim.
CONTROL_LINE = 'testhost app[1]: error \x1b[31mBOOM\x1b[0m <script>'

## Active markup that Python's html.parser does NOT treat as a tag but
## QTextDocument.setHtml renders live: '<' followed by whitespace, and an
## entity-encoded '<'. A '<script>'-only assertion misses these; the real
## sanitize-string must still strip every '<', '>' and '&'.
ACTIVE_MARKUP_LINE = (
    "testhost app[1]: error BOOM < a href='https://example.com/'>CLICK</a>"
    ' &lt;script&gt;')

## Two journal records, the FIRST ending in an UNCLOSED '<script' tag. A
## whole-blob sanitize-string pass deletes from that '<' to EOF, eating the
## second record -- silently hiding a later matched error from this security
## report. Per-line (--no-block) must keep the second record.
TWO_RECORD_UNCLOSED_MARKUP = (
    'testhost app[1]: error \x1b[31mBOOM\x1b[0m <script\n'
    'testhost app[2]: error SECOND_RECORD_VISIBLE')


class TestLogCheckerRealSanitization(LogCheckerHardeningBase):
    """The pipeline runs the REAL sanitize-string -> stcatn -> br_add, so an
    attacker-controlled journal line is neutralized for GUI display. Canary: the
    byte/markup assertions fail on the old identity stubs, which did not sanitize."""

    def test_control_bytes_and_markup_neutralized(self) -> None:
        proc = self._run_check_service_logs(CONTROL_LINE, [], [])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        ## The matched text still surfaces (the line is not dropped) ...
        self.assertIn('BOOM', proc.stdout, proc.stdout)
        ## ... but the raw ESC byte and the <script> markup are gone.
        self.assertNotIn('\x1b', proc.stdout,
                         'raw ESC must be neutralized by the real sanitize-string')
        self.assertNotIn('<script>', proc.stdout,
                         '<script> markup must be neutralized by sanitize-string')

    def test_active_markup_variants_neutralized(self) -> None:
        ## Beyond literal '<script>': whitespace-after-'<' and entity-encoded '<'
        ## are the Qt-active forms html.parser misses. The real sanitize-string
        ## must leave no '<', '>' or '&' for QTextDocument to render live.
        proc = self._run_check_service_logs(ACTIVE_MARKUP_LINE, [], [])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn('BOOM', proc.stdout, proc.stdout)
        for char in ('<', '>', '&'):
            self.assertNotIn(
                char, proc.stdout,
                f'{char!r} must not survive to the GUI: {proc.stdout!r}')

    def test_unclosed_markup_does_not_hide_later_record(self) -> None:
        ## Regression: an unclosed '<script' in the first record must not delete
        ## the second (later matched error lines must stay visible in the
        ## security report). Canary: fails on a whole-blob sanitize pass, which
        ## eats from the '<' to EOF.
        proc = self._run_check_service_logs(TWO_RECORD_UNCLOSED_MARKUP, [], [])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn('BOOM', proc.stdout, proc.stdout)
        self.assertIn('SECOND_RECORD_VISIBLE', proc.stdout,
                      f'a later journal record must not be hidden by an earlier '
                      f'unclosed tag: {proc.stdout!r}')


class TestLogCheckerEmptyIgnoreLists(LogCheckerHardeningBase):
    """An empty ignore list means 'ignore nothing' -> matched journal lines must
    SURVIVE, not be silently dropped (the pre-fix degenerate grep dropped them)."""

    def test_both_empty_lists_keep_matches(self) -> None:
        proc = self._run_check_service_logs(MATCH_LINE, [], [])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn('error sample', proc.stdout,
                      'empty ignore lists must filter NOTHING, not drop everything')

    def test_empty_patterns_keep_matches(self) -> None:
        ## Isolates the patterns-list bug: a non-matching fixed entry keeps the
        ## fixed grep well-formed, so only the empty-patterns path is exercised.
        proc = self._run_check_service_logs(MATCH_LINE, ['no-such-fixed'], [])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn('error sample', proc.stdout,
                      'empty journal_ignore_patterns_list must not drop all lines')

    def test_empty_fixed_keep_matches(self) -> None:
        ## Isolates the fixed-list bug: a non-matching pattern keeps the invert
        ## grep well-formed, so only the empty-fixed path is exercised. A pre-fix
        ## hang here would trip the subprocess timeout and fail the test.
        proc = self._run_check_service_logs(MATCH_LINE, [], ['no-such-pattern'])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn('error sample', proc.stdout,
                      'empty journal_ignore_fixed_list must not hang or drop all lines')

    def test_nonempty_patterns_still_filter(self) -> None:
        ## The empty-case guard must NOT neuter real filtering.
        proc = self._run_check_service_logs(MATCH_LINE, [], ['error sample'])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNotIn('error sample', proc.stdout,
                         'a matching ignore pattern must still drop the line')

    def test_nonempty_fixed_still_filter(self) -> None:
        proc = self._run_check_service_logs(MATCH_LINE, ['error sample'], [])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNotIn('error sample', proc.stdout,
                         'a matching fixed ignore string must still drop the line')


class TestLogCheckerSourceConfigNullglob(LogCheckerHardeningBase):
    """source_config must keep nullglob so an empty config dir is a clean no-op."""

    def test_nullglob_set_in_source_config(self) -> None:
        with open(self._log_checker(), encoding='utf-8') as handle:
            text = handle.read()
        self.assertIn('shopt -s nullglob', text,
                      'source_config must set nullglob (empty *.conf glob -> no-op, '
                      'not a literal unmatched path sourced under errexit)')

    def test_empty_config_dirs_are_a_noop(self) -> None:
        body = 'source_config\necho SOURCE_CONFIG_OK\n'
        ## Empty the config dirs so the globs match nothing.
        proc = self._run(body, ['/etc/systemcheck.d',
                                '/usr/local/etc/systemcheck.d'])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn('SOURCE_CONFIG_OK', proc.stdout,
                      'an empty config dir must be a clean no-op')


class TestLogCheckerVirtualizer(LogCheckerHardeningBase):
    """main tells the shipped configuration which virtualizer is in use."""

    SRSO = ('Jan 02 00:42:56 localhost kernel: Speculative Return Stack Overflow: '
            'WARNING: See https://kernel.org/doc/html/latest/admin-guide/hw-vuln/'
            'srso.html for mitigation options.')

    def _report(self, virt: str, detect_rc: int = 0) -> str:
        conf = os.path.normpath(os.path.join(
            os.path.dirname(self._log_checker()), '..', '..', '..', 'etc',
            'systemcheck.d', '30_default.conf'))
        line = ('Jan 02 00:42:56 localhost kernel: WARNING: CPU: 1 PID: 433 at '
                'kernel/rcu/tree_plugin.h:826 rcu_sched_clock_irq+0x7cb/0xb60')
        body = (
            f'source_config() {{ source {shlex.quote(conf)}; }}\n'
            'leaprun() { case "$1" in\n'
            f'  systemd-detect-virt) {virt and "echo " + virt or "echo DETECT_ERROR >&2"}; '
            f'return {detect_rc} ;;\n'
            f'  read-journalctl-logs-this-boot) echo {shlex.quote(line)}; '
            f'echo {shlex.quote(self.SRSO)} ;;\n'
            'esac; }\n'
            ## As when log-checker is executed.
            'exec 2>&1\n'
            'set -o errexit -o nounset\n'
            'main check_service_logs this_boot\n')
        proc = self._run(body, ['/var/cache'])
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        return proc.stdout

    def test_vboxguest_warning_ignored_in_virtualbox_only(self) -> None:
        self.assertNotIn('rcu_sched_clock_irq', self._report('oracle'))
        self.assertIn('rcu_sched_clock_irq', self._report('kvm'))
        ## systemd-detect-virt fails on bare metal.
        self.assertIn('rcu_sched_clock_irq', self._report('none', detect_rc=1))

    def test_cpu_warning_shown_on_bare_metal_only(self) -> None:
        self.assertIn('Speculative Return', self._report('none', detect_rc=1))
        self.assertNotIn('Speculative Return', self._report('kvm'))

    def test_failed_detection_hides_nothing(self) -> None:
        report = self._report('', detect_rc=255)
        self.assertIn('rcu_sched_clock_irq', report)
        self.assertIn('Speculative Return', report)
        self.assertNotIn('DETECT_ERROR', report)


if __name__ == '__main__':
    unittest.main()
