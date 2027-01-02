#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Regression tests for the boot-test check_journal / check_services /
check_system_ready fixes (image boot-test lane went red when check_journal was
un-skipped):

  * check_services --ignore-failed-unit: a failed unit named on the CLI ignore
    list is dropped from the failed-units set, so an otherwise-clean system
    passes (used for systemd-modules-load under Secure Boot, where the unsigned
    out-of-tree tirdad module cannot load).
  * check_system_ready --ignore-failed-unit: a 'degraded' is-system-running
    result caused SOLELY by ignored units is treated as ready, while a genuine
    non-ignored failure still fails.
  * log-checker word-boundary 'BUG': the search pattern must not match the
    substring in "FOR DEBUGGING ONLY" (debug-shell.service) yet still catch a
    real kernel "BUG:".
  * 30_default.conf journal-ignore covers the benign spice-vdagentd
    "Error getting active session" line seen on headless / sysmaint boots.
  * dm-smbios-reader-image-test --journal-ignore-fixed covers the mount-shared failure that
    every qcow2 leg hits, because no shared folder is attached to qemu.
"""

import itertools
import os
import re
import shlex
import subprocess
import tempfile
import unittest

from systemcheck_testlib import (
    SystemcheckTestBase,
    ScenarioTestBase,
    fragment_sources,
    read,
    run_check_scenario,
    run_sourced,
    strings_bsh,
)

SERVICES = 'check_services.bsh'
SYSREADY = 'check_system_ready.bsh'


class TestCheckServicesIgnoreFailedUnit(ScenarioTestBase):
    """check_services_do honours systemcheck_ignore_failed_units_cli."""

    ## machine_command_machine / _pretty / _desc are the commands check_services_do
    ## runs to list failed units; stub them to emit a canned failed-units list.
    ## Each unit line is emitted as its own printf arg so real newlines separate
    ## them (a single repr'd string would embed a literal '\n' and collapse to
    ## one line).
    def _run(self, units: list, ignore: str):
        args = ' '.join(repr(u) for u in units)
        stubs = (
            f"failed_units_stub() {{ printf '%s\\n' {args}; }}\n"
        )
        env = (
            'check_type=system\n'
            'machine_command_machine=failed_units_stub\n'
            'machine_command_pretty=failed_units_stub\n'
            'machine_command_desc=desc\n'
            f"systemcheck_ignore_failed_units_cli={ignore!r}\n"
            'verbose=1\n'
        )
        return run_check_scenario(self.check(SERVICES), 'check_services_do',
                                  env_setup=env, stubs=stubs)

    def test_sole_ignored_unit_passes(self) -> None:
        r = self._run(
            ['systemd-modules-load.service loaded failed failed Load Kernel Modules'],
            'systemd-modules-load.service')
        self.assertEqual(r.exit_code, '0')
        self.assertIn('>OK.<', r.joined())

    def test_other_failed_unit_still_fails(self) -> None:
        r = self._run(
            ['apparmor.service loaded failed failed AppArmor',
             'systemd-modules-load.service loaded failed failed Load Kernel Modules'],
            'systemd-modules-load.service')
        ## A non-ignored failed unit remains -> the "one or more units failed"
        ## warning fires.
        self.assertIn('units failed to load', r.joined())

    def test_name_in_description_or_longer_name_still_fails(self) -> None:
        for unit in ('b.service loaded failed failed Helper for a.service',
                     'extra-a.service loaded failed failed Extra'):
            with self.subTest(unit=unit):
                r = self._run([unit, 'a.service loaded failed failed A'],
                              'a.service')
                self.assertIn('units failed to load', r.joined())
                self.assertEqual(r.exit_code, '1')

    def test_no_ignore_list_reports_failure(self) -> None:
        r = self._run(
            ['systemd-modules-load.service loaded failed failed Load Kernel Modules'],
            '')
        self.assertIn('units failed to load', r.joined())


class TestCheckSystemReadyIgnoreFailedUnit(ScenarioTestBase):
    """check_system_ready_system treats degraded-by-ignored-only as ready."""

    def _run(self, units: list, ignore: str):
        ## leaprun system-ready-check -> the is-system-running result; systemctl
        ## --failed ... -> the failed-units list consulted by the ignore helper.
        ## Emit each failed unit as its own printf arg (real newlines).
        args = ' '.join(repr(u) for u in units)
        stubs = (
            'leaprun() { echo degraded; }\n'
            'leaprun_cmd_describe() { echo desc; }\n'
            f"systemctl() {{ printf '%s\\n' {args}; }}\n"
        )
        env = (
            f"systemcheck_ignore_failed_units_cli={ignore!r}\n"
            'verbose=1\n'
        )
        return run_check_scenario(self.check(SYSREADY),
                                  'check_system_ready_system',
                                  env_setup=env, stubs=stubs)

    def test_degraded_only_ignored_units_is_ready(self) -> None:
        r = self._run(
            ['systemd-modules-load.service loaded failed failed Load Kernel Modules'],
            'systemd-modules-load.service')
        self.assertEqual(r.exit_code, '0')
        self.assertNotIn('Result: Failed', r.joined())

    def test_degraded_other_unit_fails(self) -> None:
        r = self._run(
            ['apparmor.service loaded failed failed AppArmor',
             'systemd-modules-load.service loaded failed failed Load Kernel Modules'],
            'systemd-modules-load.service')
        self.assertEqual(r.exit_code, '1')
        self.assertIn('Result: Failed', r.joined())

    def test_degraded_no_ignore_list_fails(self) -> None:
        r = self._run(
            ['systemd-modules-load.service loaded failed failed Load Kernel Modules'],
            '')
        self.assertEqual(r.exit_code, '1')
        self.assertIn('Result: Failed', r.joined())


class TestCheckSystemReadyMarkup(ScenarioTestBase):
    """The check's raw output must not add markup to the HTML message."""

    def test_result_adds_no_markup(self) -> None:
        stubs = (
            "leaprun() { printf '%s\\n' 'bus <img src=/etc/hostname>error'; }\n"
            'leaprun_cmd_describe() { echo desc; }\n'
            'sleep() { return 0; }\n'
        )
        r = run_check_scenario(
            self.check(SYSREADY), 'check_system_ready_system',
            env_setup="systemcheck_ignore_failed_units_cli=''\nverbose=1\n",
            stubs=stubs)
        self.assertEqual(r.exit_code, '1')
        self.assertIn("'<code>bus error</code>'", r.stdout)
        self.assertNotIn('<img', r.stdout)


class TestLogCheckerBugWordBoundary(SystemcheckTestBase):
    """log-checker's journal search pattern anchors 'BUG' on word boundaries."""

    def _pattern(self) -> str:
        text = read(os.path.join(self.dir, 'log-checker'))
        m = re.search(r'journal_search_pattern_list="([^"]*)"', text)
        self.assertIsNotNone(m, 'journal_search_pattern_list not found')
        assert m is not None
        return m.group(1)

    def test_debugging_not_flagged(self) -> None:
        pat = self._pattern()
        line = ('systemd[1]: Starting debug-shell.service - '
                'Early root shell on /dev/tty9 FOR DEBUGGING ONLY')
        self.assertIsNone(re.search(pat, line),
                          'DEBUGGING must not match the BUG pattern')

    def test_real_bug_flagged(self) -> None:
        pat = self._pattern()
        line = 'kernel: BUG: unable to handle kernel NULL pointer dereference'
        self.assertIsNotNone(re.search(pat, line),
                             'a real kernel BUG: must still be flagged')


class TestSpiceVdagentdJournalIgnore(SystemcheckTestBase):
    """30_default.conf ignores the benign spice-vdagentd session message."""

    def test_ignore_pattern_matches_real_line(self) -> None:
        ## self.dir is $REPO/usr/libexec/systemcheck; the config is at
        ## $REPO/etc/systemcheck.d/30_default.conf.
        conf_path = os.path.normpath(os.path.join(
            self.dir, '..', '..', '..', 'etc', 'systemcheck.d',
            '30_default.conf'))
        conf = read(conf_path)
        m = re.search(
            r'journal_ignore_patterns_list\+=\(\s*"(spice-vdagentd[^"]*)"\s*\)',
            conf)
        self.assertIsNotNone(
            m, 'spice-vdagentd journal_ignore pattern not found')
        assert m is not None
        pat = m.group(1)
        line = ('localhost spice-vdagentd[1447]: '
                'Error getting active session: No data available')
        self.assertIsNotNone(re.search(pat, line, re.IGNORECASE),
                             'ignore pattern must match the real journal line')


class TestJournalIgnoreCliEndAnchored(SystemcheckTestBase):
    """apply_journal_ignore_cli filters the REAL journal content, not the
    HTML-ified ('<br>'-suffixed) text. br_add inserts '<br>' only BETWEEN
    lines, so the bare last line would match an end-anchored pattern the earlier
    tagged lines cannot -- silently dropping ONLY the last match. The fix strips
    the render tags before grep and re-adds them after. Drives the REAL function
    with the REAL br_add."""

    def _filter(self, lines: list, pattern: str, kind: str = 'match') -> str:
        sources = fragment_sources(os.path.join(self.dir, SERVICES)) \
            + [strings_bsh()]
        raw = ''.join(f'{line}\n' for line in lines)
        setup = (
            f'systemcheck_journal_ignore_{kind}_cli=( {shlex.quote(pattern)} )\n'
            f"input=\"$(printf '%s' {shlex.quote(raw)} | br_add)\"\n"
        )
        return run_sourced(sources, 'apply_journal_ignore_cli "${input}"', setup)

    def test_end_anchored_ignore_matches_first_not_only_last(self) -> None:
        ## Two lines; an end-anchored ignore on the FIRST. The filter must drop
        ## the first (its real EOL) and KEEP the second -- proving it matches
        ## line CONTENT, not the HTML form where only the last line is bare.
        ## RED on the pre-fix code: grep saw 'error: alpha<br>', the anchor
        ## never matched, and NOTHING was dropped.
        out = self._filter(['error: alpha', 'error: beta'], 'error: alpha$')
        self.assertNotIn('error: alpha', out,
                         'end-anchored ignore must drop the matching first line')
        self.assertIn('error: beta', out,
                      'the non-matching line must be kept')

    def test_case_must_match(self) -> None:
        for kind in ('fixed', 'match'):
            with self.subTest(kind=kind):
                out = self._filter(['Error: alpha', 'error: alpha'],
                                   'error: alpha', kind)
                self.assertEqual('Error: alpha', out.replace('<br>', ''))

    def test_pattern_starting_with_dash(self) -> None:
        for kind in ('fixed', 'match'):
            with self.subTest(kind=kind):
                out = self._filter(['error -x', 'error -y'], '-x', kind)
                self.assertEqual('error -y', out.replace('<br>', ''))


class TestLogCheckerCriticalKernelStream(SystemcheckTestBase):
    """check_critical_logs force-shows kernel catastrophes read from the KERNEL-TRANSPORT
    journal stream that it reads via journalctl --dmesg (the
    read-journalctl-kernel-logs-* leap actions). Because that stream is _TRANSPORT=kernel, a
    userspace process cannot forge a kernel line into it: the origin guarantee is STRUCTURAL
    (capture-time), so this function only matches the catastrophe tokens (Bad RAM / CPU-stall
    / nouveau, and a kernel ' BUG:'/oops). Tor's userspace 'Bug:' lines -- non-fatal asserts,
    fatal aborts, and log_backtrace() frames -- never reach this stream, so they are never
    force-shown here; that exclusion is enforced by the --dmesg capture, NOT by this grep
    (so it is not re-tested here). check_critical_logs greps the RAW kernel stream before
    sanitizing, so a '<' in an unrelated line cannot swallow a later catastrophe line; this
    suite canaries that. Drives the REAL function against a crafted kernel stream."""

    KERNEL_BUG = 'host kernel: BUG: unable to handle kernel NULL pointer dereference'
    BAD_RAM = 'host kernel: EDAC MC0: Bad RAM detected'
    CPU_STALL = 'host kernel: rcu: INFO: rcu_sched self-detected stall on CPU'
    ## A benign kernel line (journalctl --dmesg --output short): no catastrophe token.
    BENIGN = 'host kernel: usb 1-1: new high-speed USB device number 2 using xhci_hcd'
    ## A benign kernel line ending in an unclosed '<word' (e.g. a device string the kernel
    ## echoes). sanitize-string treats it as an open HTML tag and, parsing the whole blob,
    ## deletes everything to the next '>' (or EOF) -- so sanitize-before-grep would swallow a
    ## following catastrophe line. Verified to trigger the eating against sanitize-string.
    TAG_NOISE = 'host kernel: usb 1-1: Manufacturer: Acme <widget corp'

    def _run_check_critical(self, kernel_lines: list) -> str:
        """Run the REAL check_critical_logs against a crafted RAW KERNEL-transport stream,
        served by a leaprun stub. Mirrors log-checker's own shell options (errexit +
        nounset, NO pipefail -- the grep pipeline legitimately exits non-zero on
        no-match). stcatn, br_add, sanitize-string and safe-rm run for real."""
        log_checker = os.path.join(self.dir, 'log-checker')
        with tempfile.TemporaryDirectory() as td:
            raw = os.path.join(td, 'kernel_stream')
            with open(raw, 'w', encoding='utf-8') as handle:
                handle.write('\n'.join(kernel_lines) + '\n')
            ## log-checker is source-able: sourcing defines its functions (and the
            ## real strings.bsh helpers) without auto-running or enabling strict mode.
            script = (
                f'source {shlex.quote(log_checker)}\n'
                'set -o errexit\n'
                'set -o nounset\n'
                f'TMPDIR={shlex.quote(td)}\n'
                'leaprun() { [ "$1" = read-journalctl-kernel-logs-this-boot ] || return 1; '
                f'cat -- {shlex.quote(raw)}; }}\n'
                'check_critical_logs this_boot\n'
            )
            proc = subprocess.run(['bash', '-c', script], capture_output=True,
                                  text=True, timeout=30)
            self.assertEqual(proc.returncode, 0,
                             f'check_critical_logs crashed: {proc.stderr}')
            return proc.stdout

    def test_kernel_bug_critical(self) -> None:
        out = self._run_check_critical([self.KERNEL_BUG])
        self.assertIn('NULL pointer dereference', out,
                      'a real kernel BUG: must be critical')

    def test_control_byte_line_still_matched(self) -> None:
        ## The kernel reader uses journalctl --all, so a catastrophe printk carrying a
        ## control byte (e.g. a soft-lockup line echoing a prctl-set comm) arrives RAW, not
        ## blanked to '[blob data]'. check_critical_logs must still match it on the token.
        out = self._run_check_critical(
            ['host kernel: BUG: soft lockup - CPU#0 stuck for 22s! [\x01bad:42]'])
        self.assertIn('soft lockup', out,
                      'a catastrophe line with a control byte must still be critical')

    def test_nul_byte_does_not_hide_catastrophe(self) -> None:
        ## A NUL anywhere in the raw (--all) stream makes GNU grep treat it as binary and
        ## print 'binary file matches' instead of the line; '--text' must force line-wise
        ## matching so a real catastrophe is still emitted (the NUL itself is neutralized).
        out = self._run_check_critical([
            'host kernel: usb 1-1: Product: evil\x00descriptor',
            'host kernel: BUG: unable to handle kernel NULL pointer dereference',
        ])
        ## Without --text, grep emits no matching line to stdout (its 'Binary file matches'
        ## diagnostic goes to stderr), so the catastrophe would be absent here.
        self.assertIn('NULL pointer dereference', out,
                      'a NUL elsewhere in the stream must not hide a real catastrophe')

    def test_terminal_escape_neutralized(self) -> None:
        ## '--all' delivers raw bytes, so attacker-echoed kernel text can carry an ANSI/OSC
        ## escape. The line is still shown (catastrophe), but the ESC byte must be
        ## neutralized to '_' so it cannot inject a terminal escape sequence downstream.
        out = self._run_check_critical(
            ['host kernel: BUG: evil \x1b[2Jclear \x1b]0;hijack\x07 lockup'])
        self.assertIn('lockup', out, 'the catastrophe line must still be shown')
        self.assertNotIn('\x1b', out, 'ESC bytes must be neutralized, not passed through')
        self.assertNotIn('\x07', out, 'BEL bytes must be neutralized')

    def test_bug_on_macro_critical(self) -> None:
        ## The BUG()/BUG_ON() macro logs 'kernel BUG at <file>:<line>!' -- ' BUG ' with no
        ## colon. The word-boundary token must catch it (a plain ' BUG:' substring would
        ## miss this genuine kernel catastrophe).
        out = self._run_check_critical(
            ['host kernel: kernel BUG at mm/slub.c:4567!'])
        self.assertIn('kernel BUG at', out,
                      'a BUG_ON() (kernel BUG at ...) must be critical')

    def test_apparmor_bug_path_not_critical(self) -> None:
        ## A kernel-echoed, attacker-controlled path with a BARE 'BUG' token (an AppArmor
        ## denial for '/tmp/BUG') must NOT be force-shown: the token requires 'BUG:' or
        ## 'BUG at ', so a bare 'BUG' in a path does not trip a false critical. (A crafted
        ## path that embeds the literal ' BUG:' DOES still match -- an accepted residual
        ## false-positive; it can never HIDE a real catastrophe, which is the safe direction.)
        out = self._run_check_critical(
            ['host kernel: audit: apparmor="DENIED" operation="open" '
             'name="/tmp/BUG" pid=123 comm="probe"'])
        self.assertEqual(out.strip(), '',
                         'a bare BUG token in a kernel-echoed path must NOT be critical')

    def test_many_matches_all_shown(self) -> None:
        ## Many distinct catastrophe lines must ALL be shown -- there is no cap, precisely so
        ## an attacker who floods earlier-sorting forged lines cannot push a real catastrophe
        ## past a cut. HTML neutralization is a single-pass translation (not a per-line fork),
        ## so a large match set neither stalls nor truncates. (A pathological multi-MiB flood
        ## can still hit the GUI message dispatcher's own volume limit downstream -- a
        ## separate, pre-existing component, not this function's concern.)
        lines = ['host kernel: BUG: synthetic oops number %d' % i for i in range(250)]
        out = self._run_check_critical(lines)
        self.assertEqual(out.count('synthetic oops number'), 250,
                         'every matched catastrophe line must be shown, none dropped')
        ## Distinct-line guard: the total count alone passes even if one line were omitted
        ## and another duplicated (both among the unprobed indices). Assert EACH of the 250
        ## lines appears EXACTLY once. br_add JOINS lines with '<br>' (no trailing delimiter
        ## on the lexically-last line), so split on '<br>' and match each segment at its END:
        ## endswith disambiguates 'number 9' from 'number 99', so exactly-one means
        ## present-and-not-duplicated while zero or >=2 is caught.
        shown = [seg.strip() for seg in out.replace('<br>', '\n').split('\n') if seg.strip()]
        for i in range(250):
            needle = 'synthetic oops number %d' % i
            self.assertEqual(sum(1 for seg in shown if seg.endswith(needle)), 1,
                             'line %d must appear exactly once (not omitted or duplicated)' % i)

    def test_bad_ram_critical(self) -> None:
        out = self._run_check_critical([self.BAD_RAM])
        self.assertIn('Bad RAM detected', out)

    def test_cpu_stall_critical(self) -> None:
        out = self._run_check_critical([self.CPU_STALL])
        self.assertIn('self-detected stall on CPU', out)

    def test_benign_kernel_line_not_critical(self) -> None:
        ## A kernel line with no catastrophe token is not force-shown, so the critical tier
        ## stays quiet on a healthy boot.
        out = self._run_check_critical([self.BENIGN])
        self.assertEqual(out.strip(), '',
                         'a benign kernel line must NOT be critical')

    def test_mixed_only_catastrophes_shown(self) -> None:
        ## In a kernel stream mixing benign and catastrophe lines, only the catastrophes
        ## are force-shown.
        out = self._run_check_critical([self.BENIGN, self.KERNEL_BUG, self.BAD_RAM])
        self.assertIn('NULL pointer dereference', out)
        self.assertIn('Bad RAM detected', out)
        self.assertNotIn('new high-speed USB device', out,
                         'a benign kernel line must not ride along')

    def test_tag_noise_line_does_not_hide_bug(self) -> None:
        ## A benign kernel line with an unclosed '<' precedes a real kernel BUG. Because
        ## check_critical_logs greps the RAW stream BEFORE sanitizing, sanitize-string's
        ## whole-blob HTML parse cannot swallow the BUG line. (RED if sanitize ran first.)
        out = self._run_check_critical([self.TAG_NOISE, self.KERNEL_BUG])
        self.assertIn('NULL pointer dereference', out,
                      'a catastrophe line must survive a preceding unclosed-tag line')

    def test_catastrophe_with_tag_does_not_hide_next(self) -> None:
        ## Two catastrophe lines where the FIRST carries an unclosed '<' (a kernel-echoed
        ## process comm can inject one). HTML neutralization translates '<>&' to '_' in one
        ## pass, so the '<' cannot eat the SECOND catastrophe. (RED if the matches were run
        ## through sanitize-string as one HTML blob.)
        out = self._run_check_critical([
            'host kernel: BUG: soft lockup note <unclosed',
            'host kernel: EDAC MC0: Bad RAM detected',
        ])
        self.assertIn('Bad RAM detected', out,
                      'a later catastrophe must survive an earlier matched line with "<"')
        self.assertIn('BUG:', out, 'the first catastrophe is still shown')

    def test_debug_token_not_matched(self) -> None:
        ## The leading space in ' BUG:' avoids matching 'debug:'; a kernel line mentioning
        ## 'debug:' without a real ' BUG:' is not force-shown.
        out = self._run_check_critical(
            ['host kernel: audit: type=1400 debug: profile loaded'])
        self.assertEqual(out.strip(), '',
                         "'debug:' must not trip the ' BUG:' token")

    def test_kernel_bug_with_trailing_noise_stays_critical(self) -> None:
        ## A kernel BUG line stays critical regardless of trailing text in its message
        ## (e.g. a process comm echoed by the kernel): a real catastrophe is never hidden.
        line = ('host kernel: BUG: soft lockup - CPU#0 stuck for 22s! '
                '[comm_with_bug_text]')
        out = self._run_check_critical([line])
        self.assertIn('soft lockup', out,
                      'a kernel BUG: must stay critical despite trailing text')

    def test_hard_critical_with_trailing_phrase_stays_critical(self) -> None:
        ## A hard kernel token (Bad RAM / CPU-stall / nouveau) stays critical regardless of
        ## any trailing noise phrase on the same line.
        line = ('host kernel: EDAC MC0: Bad RAM detected -- '
                'some trailing noise')
        out = self._run_check_critical([line])
        self.assertIn('Bad RAM detected', out,
                      'a hard-critical token must survive a trailing phrase')


class TestMountSharedJournalIgnore(SystemcheckTestBase):
    """dm-smbios-reader-image-test ignores the mount-shared failure qemu guarantees.

    No shared folder is attached to the boot-test qemu invocation, so
    vm-config-dist's mount-shared cannot mount /mnt/shared. The script tolerates
    that ('|| true'); only mount's stderr reaches the journal, where
    check_journal reports it and fails every qcow2 leg.
    """

    def _ignore_string(self) -> str:
        ## dm-smbios-reader-image-test ships in this same repo, so resolve it relative to this
        ## test file rather than self.dir (which points into the systemcheck
        ## checkout).
        path = os.path.normpath(os.path.join(
            os.path.dirname(os.path.abspath(__file__)),
            '..', 'dm-smbios-reader-boot-tests', 'dm-smbios-reader-image-test'))
        text = read(path)
        m = re.search(
            r'--journal-ignore-fixed \\"(mount: [^"\\]*)\\"', text)
        self.assertIsNotNone(
            m, 'mount-shared --journal-ignore-fixed string not found')
        assert m is not None
        return m.group(1)

    def test_matches_the_real_journal_line(self) -> None:
        ## --journal-ignore-fixed is a FIXED STRING, so containment is the test.
        line = ('localhost mount-shared[1022]: mount: /mnt/shared: wrong fs '
                'type, bad option, bad superblock on shared, missing codepage '
                'or helper program, or other error.')
        self.assertIn(self._ignore_string(), line,
                      'ignore string must match the real journal line')

    def test_other_failing_mount_still_reported(self) -> None:
        ## Naming the mount point keeps an unrelated mount failure visible.
        line = ('localhost mount[900]: mount: /mnt/other: wrong fs type, bad '
                'option, bad superblock on other, missing codepage or helper '
                'program, or other error.')
        self.assertNotIn(self._ignore_string(), line,
                         'a different failing mount must still be reported')


class TestAnondateGetJournalIgnore(SystemcheckTestBase):
    """dm-smbios-reader-image-test ignores anondate-get's no-Tor cert-lifetime warnings.

    With no Tor reachable on the CI boot, anondate-get cannot read a Tor
    certificate lifetime and logs two fixed WARNING lines that check_journal
    greps as warnings and fails every leg -- the same no-tor condition the
    check_tor_* skips cover. Ignored on the consumer side, not silenced in the
    shipped anondate (which would hide a real Tor-cert problem on a Tor system).
    """

    def _ignore_strings(self) -> list:
        path = os.path.normpath(os.path.join(
            os.path.dirname(os.path.abspath(__file__)),
            '..', 'dm-smbios-reader-boot-tests', 'dm-smbios-reader-image-test'))
        text = read(path)
        found = re.findall(
            r'--journal-ignore-fixed \\"(anondate-get: WARNING: [^"\\]*)\\"',
            text)
        self.assertEqual(
            len(found), 2,
            'expected two anondate-get --journal-ignore-fixed strings')
        return found

    def test_matches_the_real_journal_lines(self) -> None:
        ## --journal-ignore-fixed is a FIXED STRING, so containment is the test;
        ## the anondate-get substring matches regardless of the source prefix
        ## (both the anondate and sdwdate-file-watcher journal copies carry it).
        real = [
            ('localhost anondate[2091]: ______ /usr/sbin/anondate-get: '
             'WARNING: Could not determine Tor certificate lifetime.'),
            ('localhost sdwdate-start-anondate-set-file-watcher[1845]: ______ '
             '/usr/sbin/anondate-get: WARNING: Tor certificate lifetime '
             'invalid according to Tor log. This information might be '
             'outdated.'),
        ]
        for ignore in self._ignore_strings():
            self.assertTrue(
                any(ignore in line for line in real),
                'ignore string %r must match a real journal line' % ignore)

    def test_unrelated_anondate_error_still_reported(self) -> None:
        ## The substrings name the specific no-Tor warnings, so a different
        ## anondate failure is still surfaced by check_journal.
        line = ('localhost anondate[2091]: /usr/sbin/anondate-get: ERROR: '
                'unexpected internal failure.')
        for ignore in self._ignore_strings():
            self.assertNotIn(
                ignore, line,
                'an unrelated anondate error must still be reported')


class TestCheckJournalReadFailure(ScenarioTestBase):
    """check_journal must surface a journal-READ failure, never read it as clean.

    The four 'leaprun log-checker-*' reads were each '|| true', so a failed read
    (privleap denial, broken journalctl, a corrupt journal) produced an EMPTY
    result that the critical/verbose printers then reported as a clean journal -- a
    false green. This-boot reads (the running boot always exists) now fail LOUD;
    last-boot reads stay lenient because 'journalctl --boot=-1' legitimately fails
    with "No journal boot entry found" when there is no previous boot.
    """

    def _run(self, leaprun_body: str):
        stubs = "leaprun() {\n%s\n}\n" % leaprun_body
        env = 'verbose=1\nsystemcheck_virtualizer_detected=none\n'
        result = run_check_scenario(self.check(SERVICES), 'check_journal',
                                    env_setup=env, stubs=stubs)
        ## A silent bash crash in check_journal emits nothing, so the clean-case
        ## tests below ('no warning', exit 0) would pass vacuously -- guard first
        ## (COVERAGE.md: assertCleanRun before asserting a clean result).
        self.assertCleanRun(result)
        return result

    def test_this_boot_read_failure_warns_and_sets_exit(self) -> None:
        ## Every read fails -> the this-boot failure must warn and set EXIT_CODE=1
        ## (the authoritative not-a-clean-result signals), never a silent exit 0.
        r = self._run('return 1')
        self.assertEqual(r.exit_code, '1',
                         'a journal-read failure must set EXIT_CODE=1')
        self.assertTrue(r.has_severity('warning'),
                        'a journal-read failure must emit a warning')
        self.assertIn('Could not completely read the systemd journal', r.joined())

    def test_read_failure_still_shows_captured_critical(self) -> None:
        ## A this-boot SERVICE read error must NOT suppress a critical line that was
        ## captured anyway (kernel line tee'd before the stream errored, or a
        ## successfully-read boot). The read-failure warning is ADDITIVE, not an
        ## early return. Fails on the old 'return 0' that dropped the finding.
        body = ('case "$1" in '
                '*service_logs_this_boot*) return 1 ;; '
                '*check_critical_logs*) printf "host kernel: Bad RAM detected\\n" ;; '
                '*) printf "" ;; esac')
        r = self._run(body)
        self.assertEqual(r.exit_code, '1')
        self.assertTrue(r.has_severity('warning'))
        self.assertIn('Could not completely read the systemd journal', r.joined())
        self.assertIn('Bad RAM detected', r.joined(),
                      'a captured critical must still be reported despite a '
                      'this-boot read failure')

    def test_clean_reads_report_no_warning(self) -> None:
        ## All reads succeed with empty output = a genuinely clean journal.
        r = self._run('printf ""')
        self.assertEqual(r.exit_code, '0')
        self.assertNotIn('Could not completely read the systemd journal', r.joined())


class TestCheckManDetachesPtyFds(SystemcheckTestBase):
    """check_man runs `man` with stdin+stderr detached to /dev/null so man cannot inherit
    the confined run's --pty (/dev/pts). On a serial-console boot-test all three std fds
    are a real TTY; an inherited pts trips the distro man profile (no attach_disconnected)
    with a 'disconnected path' AppArmor DENIED that systemcheck's own check_journal then
    harvests as a WARNING -> rc=1. Drives the REAL check_man with a `man` stub recording
    the fds it is handed; the driving call's own fd0/fd2 point at a NON-/dev/null marker,
    so the pre-fix (no-redirect) code records the marker instead of /dev/null."""

    def _man_fds(self) -> tuple:
        check_man = os.path.join(self.dir, 'check_man.bsh')
        with tempfile.TemporaryDirectory() as td:
            rec0 = os.path.join(td, 'fd0')
            rec2 = os.path.join(td, 'fd2')
            marker_in = os.path.join(td, 'marker_in')
            marker_err = os.path.join(td, 'marker_err')
            for path in (marker_in, marker_err):
                open(path, 'w', encoding='utf-8').close()
            ## check_man runs `setsid --wait man ...`, which EXECs the real man --
            ## a shell FUNCTION stub cannot survive the exec. Install `man` as a real
            ## PATH EXECUTABLE that records the fds it is handed, and prepend its dir
            ## to PATH so setsid resolves it.
            stub_dir = os.path.join(td, 'bin')
            os.mkdir(stub_dir)
            man = os.path.join(stub_dir, 'man')
            with open(man, 'w', encoding='utf-8') as handle:
                handle.write(
                    '#!/bin/bash\n'
                    f'readlink /proc/self/fd/0 > {shlex.quote(rec0)}\n'
                    f'readlink /proc/self/fd/2 > {shlex.quote(rec2)}\n'
                    'exit 0\n')
            ## 0o700 (owner-exec only) keeps the Bandit B103 gate quiet.
            os.chmod(man, 0o700)
            script = '\n'.join([
                'set -o errexit',
                'set -o nounset',
                f'source {shlex.quote(check_man)}',
                'emit_message() { :; }',
                'run_if_verbose() { :; }',
                'status_ok=OK',
                f'PATH={shlex.quote(stub_dir)}:"${{PATH}}"',
                f'check_man 0< {shlex.quote(marker_in)} 2> {shlex.quote(marker_err)}',
            ])
            proc = subprocess.run(['bash', '-c', script], capture_output=True,
                                  text=True, timeout=30)
            self.assertEqual(proc.returncode, 0,
                             f'check_man crashed: {proc.stderr}')
            with open(rec0, encoding='utf-8') as handle:
                fd0 = handle.read().strip()
            with open(rec2, encoding='utf-8') as handle:
                fd2 = handle.read().strip()
        return fd0, fd2

    def test_man_fds_detached_to_devnull(self) -> None:
        fd0, fd2 = self._man_fds()
        self.assertEqual(
            fd0, '/dev/null',
            'man stdin must be detached to /dev/null, not the inherited (pty) fd')
        self.assertEqual(
            fd2, '/dev/null',
            'man stderr must be detached to /dev/null, not the inherited (pty) fd')


class TestNoPrivleapHandshakeTolerance(SystemcheckTestBase):
    """privleapd's client-handshake ERROR must stay visible to check_journal.

    Every shipped client completes the handshake, so the line always means a
    client died or misbehaved. Neither systemcheck nor the boot harness may
    ignore it.
    """

    def test_handshake_error_not_ignored(self) -> None:
        here = os.path.dirname(os.path.abspath(__file__))
        paths = [os.path.normpath(os.path.join(
            here, '..', 'dm-smbios-reader-boot-tests',
            'dm-smbios-reader-image-test'))]
        for name in ('preparation.bsh', 'check_services.bsh', 'parse_cmd.bsh',
                     'log-checker'):
            paths.append(os.path.join(self.dir, name))
        paths.append(os.path.normpath(os.path.join(
            self.dir, '..', '..', '..', 'etc', 'systemcheck.d',
            '30_default.conf')))
        for path in paths:
            text = read(path)
            for needle in ('get_client_initial_msg', 'Could not get message from client'):
                self.assertNotIn(needle, text, path)


class TestTorCircuitSummaryJournalIgnore(SystemcheckTestBase):
    """30_default.conf ignores Tor's circuit build summary, and only that line."""

    def _ignored(self, line: str) -> bool:
        conf = read(os.path.normpath(os.path.join(
            self.dir, '..', '..', '..', 'etc', 'systemcheck.d',
            '30_default.conf')))
        m = re.search(
            r'(?m)^journal_ignore_patterns_list\+=\(\s*"(Tor[^"]*)"\s*\)', conf)
        self.assertIsNotNone(m, 'Tor journal_ignore pattern not found')
        assert m is not None
        return re.search(m.group(1), line, re.IGNORECASE) is not None

    def test_summary_is_ignored(self) -> None:
        self.assertTrue(self._ignored(
            'Dec 25 04:18:11 localhost Tor[1424]: Circuit build expiry summary: '
            'prefix_hops_0=0 completed=23 abandoned=0 connection_failed=0'))

    def test_other_tor_failure_is_reported(self) -> None:
        self.assertFalse(self._ignored(
            'Dec 25 04:18:11 localhost Tor[1424]: Failed to bind one of the '
            'listener ports.'))


class TestShippedJournalIgnoreList(SystemcheckTestBase):
    """The shipped ignore lists, as bash parses them, drop benign lines only."""

    def _conf(self, *parts: str) -> str:
        return os.path.normpath(os.path.join(self.dir, '..', '..', '..', *parts))

    def _search_expression(self) -> str:
        search = re.search(r'(?m)^\s*journal_search_pattern_list="(.*)"$',
                           read(os.path.join(self.dir, 'log-checker')))
        assert search is not None, 'journal search expression not found'
        return search.group(1)

    def _reported(self, line: str, virt: str = 'none') -> bool:
        ## log-checker never reports any other line, so a test with one proves nothing.
        self.assertRegex(line, re.compile(self._search_expression(), re.IGNORECASE))
        ## Same grep calls as log-checker.
        script = (
            ## log-checker sets it before it reads the configuration.
            f'systemcheck_virtualizer_detected={virt}\n'
            f'source {shlex.quote(self._conf("etc", "systemcheck.d", "30_default.conf"))}\n'
            'fixed=(); for i in "${journal_ignore_fixed_list[@]}"; do fixed+=( -e "$i" ); done\n'
            'pats=(); for i in "${journal_ignore_patterns_list[@]}"; do pats+=( -e "$i" ); done\n'
            f'printf "%s\\n" {shlex.quote(line)} '
            '| grep --invert-match --fixed-strings --ignore-case "${fixed[@]}" '
            '| grep --invert-match --extended-regexp --ignore-case "${pats[@]}"\n'
        )
        proc = subprocess.run(['bash', '-c', script], capture_output=True,
                              text=True, timeout=30)
        self.assertEqual(proc.stderr, '')
        return bool(proc.stdout.strip())

    def test_running_an_action_is_never_reported(self) -> None:
        ## privleapd logs every action name it runs, so a name that matches the
        ## journal search would make systemcheck fail its own journal check.
        names = re.findall(r'(?m)^\[action:([^]]+)\]$', read(self._conf(
            'usr', 'lib', 'privleap', 'conf.d', 'systemcheck.conf')))
        search = self._search_expression()
        matching = [n for n in names if re.search(search, n, re.IGNORECASE)]
        self.assertTrue(matching, 'no action name matches; test is vacuous')
        ## Every INFO message in privleapd that names the action.
        messages = (
            "auth_signal_request: INFO: Action run request: Account 'user' is "
            "authorized to run action '{}'",
            "handle_signal_message: INFO: Triggered action '{}' for account 'user'",
            "monitor_action_ipc: INFO: Action '{}' requested by account 'user' "
            "completed",
            "check_client_ipc_msg: INFO: Action '{}' prematurely terminated by "
            "account 'user'",
        )
        for name in matching:
            for message in messages:
                line = ('Dec 25 04:41:20 localhost privleapd[1005]: '
                        + message.format(name))
                self.assertFalse(self._reported(line), line)

    def test_broken_module_list_action_is_reported(self) -> None:
        self.assertTrue(self._reported(
            'Dec 25 04:20:00 localhost privleapd[1089]: handle_signal_message: '
            "ERROR: Action 'log-checker-get-failed-load-modules-list' authorized "
            "for account 'user', but trigger failed!"))

    def test_unreachable_time_source_is_ignored(self) -> None:
        ## sdwdate logs ascii(stderr), so the text is quoted.
        for stderr in ('connect error: "Pool(host=\'x.onion\'): Failed to connect"',
                       "connect error: Pool(host='x.onion'): Failed to connect"):
            self.assertFalse(self._reported(
                'Dec 25 04:52:25 localhost sdwdate[1408]: * stderr: '
                + ascii(stderr)), stderr)

    def test_absent_vbox_shared_folder_is_ignored(self) -> None:
        line = ("Jan 01 19:36:44 host kernel: vboxsf: SHFL_FN_MAP_FOLDER failed "
                "for '{}': {}")
        self.assertFalse(self._reported(line.format('shared', 'share not found')))
        ## Another folder, or another reason, is a real failure.
        self.assertTrue(self._reported(line.format('other', 'share not found')))
        self.assertTrue(self._reported(line.format('shared', 'VERR_ACCESS_DENIED')))

    def test_earlier_failed_run_is_ignored(self) -> None:
        ## Otherwise one failed check makes all later runs in the same boot fail.
        prefix = 'Jan 02 06:07:25 host systemd[2869]: '
        unit = 'systemcheck-run-3857.service: '
        for message in ("Failed with result 'exit-code'.",
                        'Main process exited, code=exited, status=1/FAILURE',
                        'Main process exited, code=exited, status=75/TEMPFAIL'):
            self.assertFalse(self._reported(prefix + unit + message), message)
            self.assertTrue(self._reported(prefix + 'other.service: ' + message),
                            message)
        for message in ("Failed with result 'core-dump'.",
                        'Main process exited, code=killed, status=9/KILL',
                        "Failed with result 'oom-kill'."):
            self.assertTrue(self._reported(prefix + unit + message), message)

    def test_log_folder_busy_at_shutdown_is_ignored(self) -> None:
        prefix = 'Jan 02 06:21:41 host systemd[1]: Failed unmounting '
        for mount in ('var-log.mount.', 'var.mount.',
                      'var-log.mount - /var/log.', 'var.mount - /var.'):
            self.assertFalse(self._reported(prefix + mount), mount)
        for mount in ('home.mount.', 'var-cache.mount.',
                      'var-log-journal.mount - /var/log/journal.'):
            self.assertTrue(self._reported(prefix + mount), mount)

    def test_vboxguest_rcu_warning_is_ignored(self) -> None:
        ## https://github.com/VirtualBox/virtualbox/issues/940
        prefix = 'Jan 02 00:42:56 localhost kernel: '
        for line in (
                'WARNING: CPU: 1 PID: 433 at kernel/rcu/tree_plugin.h:826 '
                'rcu_sched_clock_irq+0x7cb/0xb60',
                'WARNING: CPU: 1 PID: 3131 at kernel/rcu/tree_exp.h:772 '
                'rcu_exp_handler+0x34/0xd0',
                ## Linux 6.19 and later
                'WARNING: kernel/rcu/tree_plugin.h:823 at '
                'rcu_sched_clock_irq+0x8a3/0xc70, CPU#3: (udev-worker)/396',
                'WARNING: kernel/rcu/tree_exp.h:798 at '
                'rcu_exp_handler+0x4c/0x130, CPU#3: (udev-worker)/396',
                ## Call trace
                ' ? do_user_addr_fault+0x367/0x650',
                ' ? handle_mm_fault+0x1c0/0x2c0',
                ' exc_page_fault+0x7e/0x180',
                ' asm_exc_page_fault+0x26/0x30',
                'RIP: 0010:do_user_addr_fault+0xce/0x650'):
            self.assertFalse(self._reported(prefix + line, virt='oracle'), line)
            ## Without VirtualBox, it has another cause.
            for virt in ('none', 'kvm', 'xen'):
                self.assertTrue(self._reported(prefix + line, virt=virt), line)
        ## Any other kernel warning or fault is still reported.
        for line in (
                'WARNING: CPU: 1 PID: 433 at arch/x86/mm/fault.c:1200 '
                'do_user_addr_fault+0x367/0x650',
                'Oops: general protection fault, probably for non-canonical '
                'address 0xdead000000000122: 0000 [#1] PREEMPT SMP NOPTI',
                'RIP: 0010:vmf_insert_fault+0x10/0x20',
                'WARNING: CPU: 1 PID: 433 at kernel/rcu/tree.c:2777 '
                'rcu_core+0x10/0x20',
                'WARNING: CPU: 1 PID: 433 at mm/slub.c:100 kfree+0x10/0x20',
                'BUG: unable to handle page fault for address: fffffffffffffff8',
                'rcu: INFO: rcu_preempt self-detected stall on CPU'):
            self.assertTrue(self._reported(prefix + line, virt='oracle'), line)


class TestKernelModuleRejectedCount(SystemcheckTestBase):
    """get_kernel_module_key_rejected_count counts both kernel wordings.

    An unsigned module and one signed with an unknown key are logged differently.
    Counting only the latter disables the --ci tirdad tolerance on images whose
    tirdad is unsigned, so every Secure Boot leg fails.
    """

    def _count(self, lines: list) -> tuple:
        """Return (exit code, stdout) of the query mode."""
        log_checker = os.path.join(self.dir, 'log-checker')
        with tempfile.TemporaryDirectory() as td:
            script = (
                f'source {shlex.quote(log_checker)}\n'
                'set -o errexit\n'
                'set -o nounset\n'
                'set -o pipefail\n'
                'source_config() { true ; }\n'
                'prep_temp_dir() { true ; }\n'
                f'leaprun() {{ printf "%s\\n" {shlex.join(lines)} ; }}\n'
                'systemcheck_journal_max_lines=10000\n'
                'systemcheck_journal_read_timeout=0\n'
                f'TMPDIR={shlex.quote(td)}\n'
                'main get_kernel_module_key_rejected_count\n'
            )
            proc = subprocess.run(['bash', '-c', script], capture_output=True,
                                  text=True, timeout=30)
            self.assertEqual(proc.stderr, '')
            return proc.returncode, proc.stdout.strip()

    def test_counts_unsigned_and_unknown_key(self) -> None:
        prefix = 'Dec 25 04:22:59 localhost kernel: Loading of '
        self.assertEqual(self._count([
            prefix + 'unsigned module is rejected',
            prefix + 'module with unavailable key is rejected',
            prefix + 'unsigned module is rejected',
            "Dec 25 04:22:59 localhost systemd-modules-load[288]: Failed to "
            "insert module 'tirdad': Key was rejected by service",
        ]), (0, '3'))

    def test_no_rejection_counts_zero(self) -> None:
        ## Exit 1 is the contract: the caller then refuses the tolerance.
        self.assertEqual(
            self._count(['Dec 25 04:22:59 localhost kernel: ok']), (1, '0'))


class TestReadJournalBoundedPropagatesError(SystemcheckTestBase):
    """read_journal_bounded must PROPAGATE a genuine reader failure (a non-zero,
    non-SIGPIPE exit from the privleap read action), never swallow it as success.

    The this-boot callers are unguarded, so a swallowed error leaves log-checker
    exiting 0 and check_journal reads a FAILED journal read as a clean journal (a
    false green). The expected head-close SIGPIPE at the line cap stays quiet, so a
    large journal does not warn on every run.
    """

    def _read_rc(self, leaprun_body: str, max_lines: str = '10000') -> str:
        ## Source the source-able log-checker (defines its functions, no auto-run),
        ## match the executed options, stub ONLY leaprun (the external privleap
        ## client). The `if` guards errexit so the rc is reported, not aborted on.
        ## Reports BOTH the rc and journal_read_truncated (the precise cut-off-at-cap
        ## signal the callers surface).
        log_checker = os.path.join(self.dir, 'log-checker')
        with tempfile.TemporaryDirectory() as td:
            script = (
                f'source {shlex.quote(log_checker)}\n'
                'set -o errexit\n'
                'set -o nounset\n'
                'set -o pipefail\n'
                f'leaprun() {{ {leaprun_body} ; }}\n'
                f'systemcheck_journal_max_lines={max_lines}\n'
                'systemcheck_journal_read_timeout=0\n'
                f'TMPDIR={shlex.quote(td)}\n'
                'if read_journal_bounded read-journalctl-logs-this-boot >/dev/null ; then\n'
                '  rc=0\n'
                'else\n'
                '  rc=$?\n'
                'fi\n'
                'if journal_read_truncated; then trunc=1; else trunc=0; fi\n'
                'printf "RC=%s TRUNC=%s\\n" "$rc" "$trunc"\n'
            )
            proc = subprocess.run(['bash', '-c', script], capture_output=True,
                                  text=True, timeout=30)
            self.assertEqual(proc.returncode, 0, f'harness crashed: {proc.stderr}')
            return proc.stdout.strip()

    def _read_output(self, leaprun_body: str, max_lines: str = '10000') -> str:
        ## Capture read_journal_bounded's STDOUT (the scanned/emitted stream) rather
        ## than its rc, to assert WHAT reaches the caller's stdout.
        log_checker = os.path.join(self.dir, 'log-checker')
        with tempfile.TemporaryDirectory() as td:
            script = (
                f'source {shlex.quote(log_checker)}\n'
                'set -o errexit\n'
                'set -o nounset\n'
                'set -o pipefail\n'
                f'leaprun() {{ {leaprun_body} ; }}\n'
                f'systemcheck_journal_max_lines={max_lines}\n'
                'systemcheck_journal_read_timeout=0\n'
                f'TMPDIR={shlex.quote(td)}\n'
                '{ read_journal_bounded read-journalctl-logs-this-boot || true ; }\n'
            )
            proc = subprocess.run(['bash', '-c', script], capture_output=True,
                                  text=True, timeout=30)
            return proc.stdout

    def test_genuine_reader_error_propagates(self) -> None:
        ## A denied / broken privleap read exits non-zero -> must propagate, and is
        ## NOT truncation. Fails on the old `*) return 0` that swallowed every
        ## non-timeout rc.
        self.assertEqual(self._read_rc('return 7'), 'RC=7 TRUNC=0')

    def test_clean_read_returns_zero(self) -> None:
        self.assertEqual(self._read_rc("printf 'journal line\\n'"), 'RC=0 TRUNC=0')

    def test_cap_hit_coreutil_sigpipe_stays_quiet(self) -> None:
        ## A reader killed by SIGPIPE at the cap (coreutils, exit 141) is the normal
        ## large-journal path, NOT an error: return 0 AND flag truncation.
        self.assertEqual(self._read_rc("yes 'journal line'", max_lines='5'),
                         'RC=0 TRUNC=1')

    def test_cap_hit_python_like_exit1_stays_quiet(self) -> None:
        ## The REAL reader is the Python privleap client with SIGPIPE=SIG_IGN, so a
        ## closed pipe at the cap exits 1 (BrokenPipeError), NOT 141 -- the same code
        ## a genuine failure uses. A busy host hits this every run, so it MUST stay
        ## quiet (recognised by the output filling the cap), else check_services.bsh
        ## false-warns "Could not read the journal". Fails on an exit-code-only fix.
        body = "trap '' PIPE ; while printf 'journal line\\n'; do : ; done ; exit 1"
        self.assertEqual(self._read_rc(body, max_lines='5'), 'RC=0 TRUNC=1')

    def test_short_read_failure_propagates(self) -> None:
        ## A reader that fails BEFORE filling the cap (output below the cap, non-zero
        ## exit) is a genuine failure -> propagate, and NOT truncation.
        self.assertEqual(self._read_rc("printf 'a\\nb\\n' ; exit 3", max_lines='10000'),
                         'RC=3 TRUNC=0')

    def test_exact_cap_complete_not_truncated(self) -> None:
        ## A reader that emits EXACTLY max lines then reaches EOF is a COMPLETE read,
        ## NOT truncated -- reading one past the cap (got == max, not > max) decides
        ## this, where a bare line-count-at-cap would false-flag.
        self.assertEqual(self._read_rc("seq 1 5", max_lines='5'), 'RC=0 TRUNC=0')

    def test_more_bytes_than_the_line_cap_not_truncated(self) -> None:
        ## The cap counts LINES. A complete read of 4 lines is longer than 5 BYTES.
        body = "printf 'journal line\\n%.0s' 1 2 3 4"
        self.assertEqual(self._read_rc(body, max_lines='5'), 'RC=0 TRUNC=0')
        self.assertEqual(self._read_output(body, max_lines='5').count('journal line'), 4)

    def test_truncation_visible_through_a_pipeline(self) -> None:
        ## The callers pipe the read, so it runs in a subshell and cannot set variables
        ## of its caller.
        log_checker = os.path.join(self.dir, 'log-checker')
        with tempfile.TemporaryDirectory() as td:
            script = (
                f'source {shlex.quote(log_checker)}\n'
                'set -o errexit\n'
                'set -o nounset\n'
                'set -o pipefail\n'
                'leaprun() { seq 1 9 ; }\n'
                'systemcheck_journal_max_lines=5\n'
                f'TMPDIR={shlex.quote(td)}\n'
                'read_journal_bounded read-journalctl-logs-this-boot | cat >/dev/null\n'
                'journal_read_truncated\n'
            )
            proc = subprocess.run(['bash', '-c', script], capture_output=True,
                                  text=True, timeout=30)
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_cap_hit_single_flush_exit0_truncated(self) -> None:
        ## A reader whose entire (> cap) output lands in ONE pipe write exits 0
        ## BEFORE head closes the pipe, so PIPESTATUS[0]==0 -- yet the stream WAS
        ## cut off at the cap. Truncation must be decided by count (got > max), not
        ## exit code, or this silent false-clean regresses. Fails exit-code-only.
        self.assertEqual(self._read_rc("seq 1 100", max_lines='5'), 'RC=0 TRUNC=1')

    def test_cap_hit_no_trailing_newline_truncated(self) -> None:
        ## A reader whose final (beyond-cap) line has NO trailing newline still means
        ## the stream was CUT OFF: truncation is decided by BYTE length, not newline
        ## count, so a 'BUG:' line past the cap with no '\n' is still flagged. RED on a
        ## 'wc -l' count (newlines == max, not > max -> missed), which silently drops it.
        body = "printf 'l1\\nl2\\nl3\\nBUG past cap no newline'"
        self.assertEqual(self._read_rc(body, max_lines='3'), 'RC=0 TRUNC=1')

    def test_cap_hit_stderr_discarded_not_scanned(self) -> None:
        ## A cap-hit cuts off the Python privleap reader at the pipe -> it raises
        ## BrokenPipeError on STDERR. On a CAP-HIT that stderr is expected noise and
        ## must be DISCARDED, never routed into the scanned stream (where
        ## 'BrokenPipeError' matches the error search pattern -> a false-positive
        ## warning on every busy-host run). The capped stdout IS emitted. RED on a
        ## design that emits the reader's stderr unconditionally.
        body = ("trap '' PIPE ; while printf 'journal line\\n'; do : ; done ; "
                "printf 'BrokenPipeError: broken pipe\\n' >&2 ; exit 1")
        out = self._read_output(body, max_lines='5')
        self.assertIn('journal line', out)
        self.assertNotIn('BrokenPipeError', out,
                         'cap-hit BrokenPipeError noise must be discarded, not scanned')

    def test_noncap_reader_stderr_emitted_and_scanned(self) -> None:
        ## A read that reaches EOF WITHIN the cap is NOT a cap-hit, so its stderr is a
        ## GENUINE journalctl diagnostic (here: a skipped/symlink-looped journal file
        ## that journalctl ignores and still exits 0 -- the exit code gives NO signal).
        ## It must be EMITTED through the scan path so the error is reported. RED on a
        ## design that discards the reader's stderr (the diagnostic vanishes silently).
        body = ("printf 'clean journal line\\n' ; "
                "printf 'An error was encountered while opening journal file, "
                "ignoring file: Too many levels of symbolic links\\n' >&2")
        out = self._read_output(body)
        self.assertIn('clean journal line', out)
        self.assertIn('ignoring file', out,
                      'a genuine non-cap-hit journalctl stderr diagnostic must be '
                      'emitted into the scanned stream, not discarded')

    def test_noncap_stderr_newline_boundary_no_splice(self) -> None:
        ## When the emitted stdout's final line has NO trailing newline, the emitted
        ## stderr diagnostic must start on its OWN line, not splice onto it -- a spliced
        ## line could dodge/trigger an ignore-list entry and suppress a genuine error.
        ## RED on a design that concatenates stderr directly after a newline-less buffer.
        body = ("printf 'journal tail no newline' ; "
                "printf 'ignoring file: Too many levels of symbolic links\\n' >&2")
        out = self._read_output(body)
        self.assertIn('ignoring file', out)
        self.assertNotIn('journal tail no newlineignoring', out,
                         'stderr diagnostic must not splice onto a newline-less stdout '
                         'tail line')

    def test_noncap_stderr_boundary_binary_safe_nul(self) -> None:
        ## The newline boundary must be binary-safe: a final stdout line ending in a
        ## NUL byte (kernel journals carry NUL) with NO trailing newline must still not
        ## splice onto the stderr diagnostic. A "$(tail -c1)" check cannot see a NUL
        ## (command substitution drops it), so it false-detects a boundary and splices.
        ## RED on the tail-c1 conditional; GREEN on an unconditional separator.
        body = ("printf 'journal tail\\000' ; "
                "printf 'ignoring file: Too many levels of symbolic links\\n' >&2")
        out = self._read_output(body)
        self.assertIn('ignoring file', out)
        for line in out.splitlines():
            self.assertFalse('journal tail' in line and 'ignoring file' in line,
                             'NUL-terminated stdout tail spliced onto stderr diagnostic')

    def test_stderr_not_counted_short_error_propagates(self) -> None:
        ## A short read that FAILED must propagate even when its stderr is voluminous:
        ## stderr is kept in a SEPARATE buffer so it cannot inflate the truncation
        ## byte-count and let the failure be mistaken for a clean cap-hit. stdout is 2
        ## lines (< cap 3) so it is a short read -> rc 2 propagates, NOT truncated. RED
        ## on a design that merges stderr into the counted stream (count hits the cap ->
        ## returns 0 as truncated, masking the failed read).
        body = "printf 'a\\nb\\n' ; printf 'e1\\ne2\\ne3\\n' >&2 ; exit 2"
        self.assertEqual(self._read_rc(body, max_lines='3'), 'RC=2 TRUNC=0')

    def test_invalid_cap_still_resets_truncated_flag(self) -> None:
        ## The cap-validation early 'return 1' must reset journal_read_truncated
        ## FIRST, or the caller reports the truncation of an earlier read. Fails on an
        ## early return placed before the reset.
        log_checker = os.path.join(self.dir, 'log-checker')
        with tempfile.TemporaryDirectory() as td:
            script = (
                f'source {shlex.quote(log_checker)}\n'
                'set -o errexit\n'
                'set -o nounset\n'
                'set -o pipefail\n'
                "leaprun() { printf 'x\\ny\\n' ; }\n"
                'systemcheck_journal_read_timeout=0\n'
                f'TMPDIR={shlex.quote(td)}\n'
                'systemcheck_journal_max_lines=1\n'
                '{ read_journal_bounded read-journalctl-logs-this-boot || true ; }\n'
                'journal_read_truncated || exit 9\n'
                'systemcheck_journal_max_lines=010\n'
                '{ read_journal_bounded read-journalctl-logs-this-boot || true ; }\n'
                'if journal_read_truncated; then trunc=1; else trunc=0; fi\n'
                'printf "TRUNC=%s\\n" "${trunc}"\n'
            )
            proc = subprocess.run(['bash', '-c', script], capture_output=True,
                                  text=True, timeout=30)
        self.assertEqual(proc.returncode, 0,
                         f'harness failed: {proc.stderr}')
        self.assertEqual(proc.stdout.splitlines()[-1], 'TRUNC=0',
                         'invalid cap must leave journal_read_truncated reset to 0')


class TestApplyJournalMaxLinesGuard(ScenarioTestBase):
    """apply_journal_max_lines (the DISPLAY bound) validates its cap with the same
    is_whole_number_int64 guard as the read bound: an invalid cap (leading-zero,
    non-whole, over-int64) is treated as NO cap, never octal-misparsed or errored
    through the '${journal_lines[@]:0:${max}}' array slice."""

    def _apply(self, cap: str) -> str:
        ## 11-line input, no <br> tags; br_add (msgcollector render tag) stubbed to
        ## passthrough. Config var only (cli left empty).
        setup = (
            'br_add() { cat; }\n'
            'systemcheck_journal_max_lines_cli=""\n'
            f'systemcheck_journal_max_lines={shlex.quote(cap)}\n'
            "input=\"$(printf 'a\\nb\\nc\\nd\\ne\\nf\\ng\\nh\\ni\\nj\\nk\\n')\"\n"
        )
        return run_sourced([strings_bsh(), self.check(SERVICES)],
                           'apply_journal_max_lines "${input}"', setup=setup)

    def test_leading_zero_cap_is_no_cap(self) -> None:
        ## '010' octal-slices to 8 (drops 2 real lines) in the array slice. Treat an
        ## invalid cap as no cap: all 11 lines, no truncation note.
        out = self._apply('010')
        self.assertEqual(len(out.splitlines()), 11, out)
        self.assertNotIn('journal truncated', out)

    def test_octal_abort_cap_is_no_cap(self) -> None:
        ## '08' aborts the array slice ("value too great for base"); under the tool's
        ## set +e that silently drops ALL matched lines. No cap instead.
        out = self._apply('08')
        self.assertEqual(len(out.splitlines()), 11, out)
        self.assertNotIn('journal truncated', out)

    def test_valid_cap_still_truncates(self) -> None:
        ## A valid cap still bounds the display and notes the truncation.
        out = self._apply('5')
        self.assertIn('journal truncated', out)
        self.assertEqual(len(out.splitlines()), 6, out)


class TestCheckCriticalLogsIncompleteSurfaced(SystemcheckTestBase):
    """check_critical_logs reads the kernel log of the requested boot itself. A read cut
    off at the cap, or one that failed, must be SURFACED rather than imply a clean scan --
    a silent false OK on a hardware fault (Bad RAM / BUG / CPU stall)."""

    def _run(self, leaprun_body: str, boot: str = 'this_boot', max_lines: int = 10000,
             leftover: str = '', want_rc: int = 0) -> tuple:
        """Return (output, critical_scan_incomplete). leftover: kernel log that another
        run left in the shared directory. want_rc: expected status of the function."""
        log_checker = os.path.join(self.dir, 'log-checker')
        with tempfile.TemporaryDirectory() as td:
            if leftover:
                with open(os.path.join(td, 'journalctl_kernel.txt'), 'w',
                          encoding='utf-8') as handle:
                    handle.write(leftover + '\n')
            script = (
                f'source {shlex.quote(log_checker)}\n'
                'set -o errexit\n'
                'set -o nounset\n'
                'set -o pipefail\n'
                f'TMPDIR={shlex.quote(td)}\n'
                f'systemcheck_journal_max_lines={max_lines}\n'
                f'leaprun() {{ {leaprun_body} ; }}\n'
                'rc=0\n'
                f'check_critical_logs {boot} || rc="$?"\n'
                'printf "INCOMPLETE=%s\\n" "${critical_scan_incomplete}"\n'
                'exit "${rc}"\n'
            )
            proc = subprocess.run(['bash', '-c', script], capture_output=True,
                                  text=True, timeout=30)
            self.assertEqual(proc.returncode, want_rc,
                             f'check_critical_logs status: {proc.stderr}')
            output, _, incomplete = proc.stdout.rpartition('INCOMPLETE=')
            return output.strip(), incomplete.strip()

    def test_truncation_surfaced(self) -> None:
        for boot in ('this_boot', 'last_boot'):
            with self.subTest(boot=boot):
                out, incomplete = self._run('seq 1 6', boot=boot, max_lines=5)
                self.assertIn('truncated', out)
                self.assertNotIn('did not complete', out)
                self.assertEqual(incomplete, 'true')

    def test_no_notice_at_exactly_the_cap(self) -> None:
        self.assertEqual(self._run('seq 1 5', max_lines=5), ('', 'false'))

    def test_truncation_notice_coexists_with_real_critical(self) -> None:
        out, _ = self._run('echo "host kernel: Bad RAM detected"; seq 1 9', max_lines=5)
        self.assertIn('Bad RAM detected', out)
        self.assertIn('truncated', out)
        ## Rendered as HTML: without a break the notice is glued onto the last log line.
        self.assertIn('<br>\nsystemcheck: WARNING', out)

    def test_this_boot_read_failure_is_incomplete(self) -> None:
        out, incomplete = self._run('return 1')
        self.assertIn('did not complete', out)
        self.assertEqual(incomplete, 'true')

    def test_absent_last_boot_is_tolerated(self) -> None:
        self.assertEqual(self._run('return 1', boot='last_boot'), ('', 'false'))

    def test_last_boot_timeout_is_surfaced(self) -> None:
        for code in (124, 137):
            with self.subTest(code=code):
                out, incomplete = self._run(f'return {code}', boot='last_boot')
                self.assertIn('did not complete', out)
                self.assertEqual(incomplete, 'true')

    def test_unknown_boot_is_incomplete(self) -> None:
        out, incomplete = self._run('true', boot='other_boot', want_rc=1)
        self.assertIn('Unrecognized boot identifier', out)
        self.assertEqual(incomplete, 'true')

    def test_main_exit_status(self) -> None:
        ## check_journal acts on the exit status: 0 only for a complete scan.
        log_checker = os.path.join(self.dir, 'log-checker')
        for mode, boot in itertools.product(
                ('check_service_logs', 'check_critical_logs'),
                ('this_boot', 'last_boot')):
            for body, want in (('true', 0), ('seq 1 6', 1), ('return 124', 1)):
                with self.subTest(mode=mode, body=body, boot=boot), \
                        tempfile.TemporaryDirectory() as td:
                    script = (
                        f'source {shlex.quote(log_checker)}\n'
                        'set -o errexit\n'
                        'set -o nounset\n'
                        'set -o pipefail\n'
                        'source_config() { true ; }\n'
                        'prep_temp_dir() { true ; }\n'
                        f'TMPDIR={shlex.quote(td)}\n'
                        'systemcheck_journal_max_lines=5\n'
                        f'leaprun() {{ {body} ; }}\n'
                        f'main {mode} {boot}\n'
                    )
                    proc = subprocess.run(['bash', '-c', script], capture_output=True,
                                          text=True, timeout=30)
                    self.assertEqual(proc.returncode, want, proc.stdout + proc.stderr)

    def test_each_boot_reads_its_own_kernel_log(self) -> None:
        ## A concurrent run for the other boot must not decide the result.
        body = ('case "$1" in '
                'read-journalctl-kernel-logs-this-boot) echo "host kernel: BUG: this" ;; '
                'read-journalctl-kernel-logs-last-boot) echo "host kernel: BUG: last" ;; '
                '*) return 1 ;; esac')
        for boot, own, other in (('this_boot', 'BUG: this', 'BUG: last'),
                                 ('last_boot', 'BUG: last', 'BUG: this')):
            with self.subTest(boot=boot):
                out, _ = self._run(body, boot=boot, leftover='host kernel: BUG: foreign')
                self.assertIn(own, out)
                self.assertNotIn(other, out)
                self.assertNotIn('foreign', out)


class TestCheckJournalActions(ScenarioTestBase):
    """check_journal pairs each critical scan with its boot, through configured actions."""

    def test_critical_scan_of_each_boot(self) -> None:
        result = run_check_scenario(
            self.check(SERVICES), 'check_journal',
            env_setup='verbose=0\nsystemcheck_virtualizer_detected=none\n',
            stubs='leaprun() { case "$1" in *critical*) echo "kernel: BUG: via $1" ;; esac ; }\n')
        self.assertCleanRun(result)
        conf = os.path.join(self.dir, '..', '..', 'lib', 'privleap', 'conf.d',
                            'systemcheck.conf')
        with open(conf, encoding='utf-8') as handle:
            configured = handle.read()
        for boot, label in (('this_boot', 'current'), ('last_boot', 'previous')):
            action = f'log-checker-check_critical_logs_{boot}'
            found = [msg for msg in result.messages() if f'via {action}' in msg]
            self.assertTrue(found, result.joined())
            for msg in found:
                self.assertIn(f'(<u>{label}</u> boot)', msg)
            self.assertIn(f'[action:{action}]\n'
                          'Command=/usr/libexec/systemcheck/log-checker '
                          f'check_critical_logs {boot}\n', configured)


if __name__ == '__main__':
    unittest.main()
