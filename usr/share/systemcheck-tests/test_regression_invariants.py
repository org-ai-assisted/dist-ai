#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Static regression invariants over the systemcheck sources. Each locks in a
hardening / cleanup fix so it cannot silently regress.
"""

import os
import re
import shlex
import shutil
import subprocess
import tempfile
import unittest

from systemcheck_testlib import (
    SystemcheckTestBase,
    launcher_path,
    read,
    run_sourced,
)

## Shell-quote a Python string for safe interpolation into a bash harness.
_q = shlex.quote


def _message_lines(text: str):
    """Yield (lineno, line) for lines that are user-facing (not `true` debug
    statements and not full-line comments)."""
    for num, line in enumerate(text.split('\n'), 1):
        stripped = line.lstrip()
        if stripped.startswith('true ') or stripped.startswith('#'):
            continue
        yield num, line


class TestRegressionInvariants(SystemcheckTestBase):

    def test_launcher_xtrace_uses_global_not_command_sub(self) -> None:
        ## shellopts_with_xtrace returns its value in the global
        ## shellopts_with_xtrace_out and prints NOTHING to stdout, so forwarding
        ## xtrace to the confined re-exec via `env
        ## SHELLOPTS="$(shellopts_with_xtrace)"` captures the empty string and the
        ## child never re-enables xtrace. The launcher must CALL the function, then
        ## forward the global.
        src = read(launcher_path())
        ## Scan EXECUTABLE lines only: a comment-only mention of the global, or the
        ## call dropped while a stray reference lingers, must NOT satisfy the check.
        noncomment = '\n'.join(
            line for line in src.split('\n') if not line.lstrip().startswith('#'))
        self.assertNotIn(
            '$(shellopts_with_xtrace)', src,
            'xtrace forwarding must not command-substitute shellopts_with_xtrace '
            '(it prints nothing); call it, then read ${shellopts_with_xtrace_out}.')
        self.assertRegex(
            noncomment, r'(?m)^[ \t]*shellopts_with_xtrace[ \t]*$',
            'the launcher must CALL shellopts_with_xtrace (not merely reference the '
            'global): the call sets shellopts_with_xtrace_out.')
        self.assertIn(
            'SHELLOPTS="${shellopts_with_xtrace_out}"', noncomment,
            'the confined re-exec must forward SHELLOPTS from the '
            'shellopts_with_xtrace_out global on an executable line, not a comment.')
        ## Executable proof of WHY: the helper assigns the global and prints NOTHING,
        ## so a command substitution captures the empty string while the global
        ## carries xtrace. Locks the helper contract the launcher relies on.
        hs_root = os.environ.get('HELPER_SCRIPTS_PATH', '').strip() or '/'
        xtrace_bsh = os.path.join(
            hs_root, 'usr', 'libexec', 'helper-scripts', 'xtrace.bsh')
        out = run_sourced(
            [xtrace_bsh],
            'cmdsub="$(shellopts_with_xtrace)"\n'
            'shellopts_with_xtrace\n'
            'printf "CMDSUB=[%s]\\nGLOBAL=[%s]\\n" '
            '"${cmdsub}" "${shellopts_with_xtrace_out}"')
        self.assertIn(
            'CMDSUB=[]', out.split('\n'),
            f'shellopts_with_xtrace must print nothing (a command substitution '
            f'captures the empty string): {out!r}')
        global_line = next(
            (l for l in out.split('\n') if l.startswith('GLOBAL=[')), '')
        self.assertIn(
            'xtrace', global_line,
            f'shellopts_with_xtrace must set the global with xtrace present: {out!r}')

    def test_no_ascii_arrow_breadcrumbs(self) -> None:
        """' -> ' renders as '-_' in the CLI (strip-markup neuters '>')."""
        for path in self.files:
            for num, line in _message_lines(read(path)):
                self.assertNotIn(
                    ' ->', line,
                    f"{os.path.basename(path)}:{num} still uses a ' ->' arrow",
                )

    def test_no_break_after_paragraph_close(self) -> None:
        """A '<br>' on the line right after a '</p>' is a line break outside
        the just-closed paragraph; it renders as an extra blank line -- the
        double-newline reported in check_qubes_vm_type and found in
        check_pvclock. Keep content inside one <p>, or open a new <p> for the
        next paragraph."""
        ## '/?>' also catches the self-closing spellings, not just the bare tag.
        br_open = re.compile(r'^\s*<br\s*/?>')
        p_close = re.compile(r'</p>\s*$')
        for path in self.files:
            lines = read(path).split('\n')
            for idx in range(1, len(lines)):
                if p_close.search(lines[idx - 1]) and br_open.match(lines[idx]):
                    self.fail(
                        f"{os.path.basename(path)}:{idx + 1} '<br>' directly "
                        "after '</p>' renders as a double blank line"
                    )

    def test_no_whonix_gateway_typo(self) -> None:
        for path in self.files:
            self.assertNotIn('Whonix-Gatway', read(path),
                             f"'Whonix-Gatway' typo in {path}")

    def test_output_opts_always_quoted(self) -> None:
        """Unquoted ${output_opts[@]} is SC2068 and re-splits."""
        pat = re.compile(r'(?<!")\$\{output_opts\[@\]\}')
        for path in self.files:
            for num, line in enumerate(read(path).split('\n'), 1):
                self.assertIsNone(
                    pat.search(line),
                    f"{os.path.basename(path)}:{num} unquoted output_opts",
                )

    def test_no_literal_ok_status_token(self) -> None:
        """OK result tokens must use $status_ok, not a literal ok./OK./Ok."""
        bad = re.compile(r'(Result: (Success|OK|Ok|ok)\.|, (ok|OK|Ok)\.)')
        for path in self.files:
            for num, line in _message_lines(read(path)):
                if 'status_ok' in line:
                    continue
                self.assertIsNone(
                    bad.search(line),
                    f"{os.path.basename(path)}:{num} literal OK token: {line.strip()!r}",
                )

    def test_status_ok_defined(self) -> None:
        self.assertRegex(read(self.preparation),
                         r"status_ok='<font color=\"green\">OK\.</font>'")

    def test_shared_helpers_defined(self) -> None:
        """The shared preparation.bsh helpers the check fragments rely on must
        all be defined at column 0."""
        text = read(self.preparation)
        ## running_as_sysmaint / in_working_sysmaint_session were intentionally
        ## dropped: 'sysmaint' is the only account supported for GUI login in a
        ## sysmaint session, so the gating keys on booted_in_sysmaint_session
        ## alone (preparation.bsh's own note).
        for func in (
            'run_if_verbose',
            'html_link',
            'emit_status_line',
            'emit_message',
            'leaprun_cmd_describe',
            'remediation_instructions',
        ):
            self.assertRegex(text, rf"(?m)^{func}\(\) \{{", f"{func} missing")

    def test_log_checker_neutralizes_journal_html_before_br_add(self) -> None:
        """Behavioral: run the REAL log-checker check_service_logs over crafted
        journal content carrying HTML-active bytes ('<script>', '<a href>') and
        assert the rendered output is HTML-neutralized (no active '<tag>'
        survives) yet newlines still became '<br>'. A source-order lint (the
        old test) passes even when a reorder leaves the sanitize-string output
        unused, so drive the real code and observe what it emits.

        Collaborators stubbed (non-subject): leaprun (privileged journal read).
        The sanitizer (sanitize-string) and the '<br>' inserter (br_add) are
        the REAL helper-scripts tools; safe-rm (a declared systemcheck Depends,
        in the CI baseline) runs for real -- so the path is exercised end to end.
        """
        log_checker = os.path.join(self.dir, 'log-checker')
        ## The subject sanitizes with the bare `sanitize-string` tool (the runner
        ## puts helper-scripts' usr/bin on PATH). Required: an unsanitized run
        ## would pass vacuously.
        self.assertIsNotNone(shutil.which('sanitize-string'),
                             'sanitize-string not on PATH (wire helper-scripts)')

        ## Crafted journal content: each line matches the search pattern
        ## (error/warn...) so it survives the filters, carries HTML-active bytes,
        ## and embeds a plaintext marker that sanitization keeps -- proving the
        ## real code processed the fixture (anti-vacuous).
        marker_one = 'SANITIZECANARYONE'
        marker_two = 'SANITIZECANARYTWO'
        journal = (
            f'error <script>alert({marker_one})</script>\n'
            f'warning <a href="http://example.com">{marker_two}</a>\n'
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            harness = '\n'.join([
                ## Source-able: defines the functions (and sources strings.bsh
                ## via HELPER_SCRIPTS_PATH) without auto-running.
                f"source {_q(log_checker)}",
                'set -o errexit',
                'set -o nounset',
                'set -o errtrace',
                f"export TMPDIR={_q(tmpdir)}",
                f"export TMP={_q(tmpdir)}",
                ## Privileged journal reader: emit the crafted content for the
                ## boot read; nothing for the apparmor-info read.
                'leaprun() {',
                '  case "$1" in',
                '    read-journalctl-logs-this-boot|read-journalctl-logs-last-boot)',
                f"      printf '%s' {_q(journal)} ;;",
                '    *) : ;;',
                '  esac',
                '}',
                ## These journal-ignore lists come from config the real script
                ## sources; supply non-matching entries so the fixture survives.
                'journal_ignore_fixed_list=( "ZZZ_NEVER_MATCH_FIXED_ZZZ" )',
                'journal_ignore_patterns_list=( "ZZZ_NEVER_MATCH_PATTERN_ZZZ" )',
                'check_service_logs this_boot',
            ])
            proc = subprocess.run(['bash', '-c', harness],
                                  capture_output=True, text=True, timeout=60)

        self.assertEqual(
            proc.returncode, 0,
            f"log-checker run failed (rc={proc.returncode}): {proc.stdout}")
        out = proc.stdout

        ## Anti-vacuous: the markers prove the real code actually processed the
        ## crafted journal (not an empty/short-circuited run passing on nothing).
        self.assertIn(marker_one, out,
                      f"fixture did not reach the output; got: {out!r}")
        self.assertIn(marker_two, out,
                      f"fixture did not reach the output; got: {out!r}")

        ## Newlines were converted to '<br>' tags.
        self.assertIn('<br>', out, f"no '<br>' in rendered output: {out!r}")

        ## HTML neutralized: no active tag from the journal content survives. The
        ## only legitimate '<' is the injected '<br>'; strip those, then any
        ## remaining '<' is raw journal markup that reached the GUI setHtml path.
        residue = out.replace('<br>', '')
        self.assertNotIn('<', residue,
                         f"raw journal markup survived sanitization: {out!r}")
        self.assertNotIn('<script', out,
                         f"'<script' survived sanitization: {out!r}")
        self.assertNotIn('<a ', out,
                         f"'<a ' anchor survived sanitization: {out!r}")

    def test_log_checker_tolerates_apparmor_info_failure(self) -> None:
        """Regression (errexit/pipefail): check_service_logs must NOT abort when
        the privileged `read-apparmor-info` read exits non-zero. apparmor-info
        legitimately returns non-zero -- it exits 1 when it finds AppArmor
        DENIED lines, and it did so in the release VBox guest -- so the apparmor
        pipeline MUST be guarded: `{ leaprun read-apparmor-info || true; } | tee`.
        An UNGUARDED `leaprun read-apparmor-info | tee` under errexit+pipefail
        aborts the whole journal read, which systemcheck then reports as the
        false 'The systemd journal could not be read completely (read exited
        with code 1)' warning (seen on the built-ISO automated-test lane). The guard was
        removed once and re-added, so lock it here.

        The abort is only observable as a SUBPROCESS: capturing the function's
        status in the sourcing shell would disable errexit for the whole call (a
        false green). The harness re-sets pipefail+inherit_errexit because a
        bare `source` skips the script's own `was_executed` strict-mode block.
        read-apparmor-info is stubbed to FAIL (the real failure mode) while every
        other read succeeds, so a non-zero return can only come from the
        unguarded apparmor pipeline.
        """
        log_checker = os.path.join(self.dir, 'log-checker')
        ## The real check_service_logs pipes the journal through these; the runner
        ## puts helper-scripts' usr/bin on PATH. Required: absent, the run would
        ## fail for an unrelated reason and the guard assertion would be vacuous.
        for tool in ('sanitize-string', 'stcatn'):
            self.assertIsNotNone(shutil.which(tool),
                                 f'{tool} not on PATH (wire helper-scripts)')

        marker = 'APPARMORGUARDCANARY'
        journal = f'warning something {marker}\n'
        with tempfile.TemporaryDirectory() as tmpdir:
            harness = '\n'.join([
                f"source {_q(log_checker)}",
                'set -o errexit',
                'set -o nounset',
                'set -o pipefail',
                'set -o errtrace',
                'shopt -s inherit_errexit',
                f"export TMPDIR={_q(tmpdir)}",
                f"export TMP={_q(tmpdir)}",
                ## Journal reads succeed (crafted content); the apparmor-info read
                ## FAILS, exactly like the real tool. Only an unguarded apparmor
                ## pipeline can then abort the run under errexit+pipefail.
                'leaprun() {',
                '  case "$1" in',
                '    read-journalctl-logs-this-boot|read-journalctl-logs-last-boot)',
                f"      printf '%s' {_q(journal)} ;;",
                '    read-apparmor-info) return 1 ;;',
                '    *) : ;;',
                '  esac',
                '}',
                'journal_ignore_fixed_list=( "ZZZ_NEVER_MATCH_FIXED_ZZZ" )',
                'journal_ignore_patterns_list=( "ZZZ_NEVER_MATCH_PATTERN_ZZZ" )',
                'check_service_logs this_boot',
            ])
            proc = subprocess.run(['bash', '-c', harness],
                                  capture_output=True, text=True, timeout=60)

        self.assertEqual(
            proc.returncode, 0,
            "check_service_logs aborted when read-apparmor-info failed -- the "
            "apparmor pipeline needs the `|| true` guard so a non-zero "
            f"apparmor-info does not fail the journal read; rc={proc.returncode}, "
            f"out={proc.stdout!r}")
        ## Anti-vacuous: the marker proves the run proceeded PAST the apparmor
        ## read and emitted the matched journal line (not aborted, not a vacuous
        ## pass on an empty fixture).
        self.assertIn(marker, proc.stdout,
                      f"fixture did not reach the output; got: {proc.stdout!r}")

    def test_no_legacy_stcatn_sanitization_comment(self) -> None:
        """The misleading 'sanitized by ... stcatn' claim must stay gone,
        regardless of how it is reflowed or re-indented (stcatn strips ANSI,
        not HTML, so it never sanitized markup)."""
        services = os.path.join(self.dir, 'check_services.bsh')
        if os.path.exists(services):
            self.assertIsNone(
                re.search(r'sanitized\s+by\s+(?:##\s*)?stcatn', read(services)),
                "check_services.bsh still claims content is 'sanitized by stcatn'",
            )

    def test_parse_cmd_no_duplicate_short_option(self) -> None:
        """No short option (-x) may head two different case patterns -- that was
        the -f/--function vs -f/--mode bug."""
        parse = os.path.join(self.dir, 'parse_cmd.bsh')
        if not os.path.exists(parse):
            self.skipTest('parse_cmd.bsh not present')
        shorts = []
        for line in read(parse).split('\n'):
            stripped = line.strip()
            if not stripped.endswith(')'):
                continue
            ## Collect every short option in a case head, including multi-alias
            ## heads like `-h | --help | -\?)` that the old single-alias regex
            ## missed.
            for token in stripped[:-1].split('|'):
                ## Normalize an escaped `-\?` case head to `-?` so the `?`
                ## short option is captured too, not just alphabetic ones.
                token = token.strip().replace(r'\?', '?')
                if re.fullmatch(r'-[A-Za-z?]', token):
                    shorts.append(token)
        dupes = {s for s in shorts if shorts.count(s) > 1}
        self.assertEqual(dupes, set(), f"duplicate short options: {dupes}")

    ## test_all_main_check_calls_use_run_function moved to the bwrap suite
    ## (systemcheck-tests-bwrap/test_systemcheck_orchestrator_isolated.py): with
    ## top-level fragment sourcing it needs a staged source + `declare -f`, which
    ## needs bubblewrap.


if __name__ == '__main__':
    unittest.main()
