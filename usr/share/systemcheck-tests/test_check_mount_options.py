#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Scenario tests for check_mount_options -- systemcheck's presenter over
security-misc's `remount-secure` mount-options hardening.

check_mount_options first surfaces the EFFECTIVE level via
`remount-secure --print-effective-level` (the level actually enforced at boot, so
a `noremountsecure` kernel-cmdline off-switch reads as level 0 even when a higher
level is configured on disk -- `--print-config-level` would hide that). Level 3 (most
restrictive) is a verbose-gated green line; a level below 3 is an orange INFO
notice, a hard failure (EXIT_CODE) ONLY under --ci (interactively a lowered level
is a deliberate admin choice); an unreadable level is an orange "Indeterminate"
notice.

It then runs the audit via the UNCONFINED privleap daemon -- `leaprun
remount-secure-check`, NOT a direct `remount-secure --check`. systemcheck
re-execs itself under a confinement unit whose NoExecPaths=/tmp /var/tmp /dev/shm
bind-mounts inject noexec into its OWN mount namespace, so an in-process audit
would read those three paths as noexec and MASK a real missing-noexec -- a
fabricated pass. The daemon audits the real system mount table. The verdict
translates to a systemcheck result: exit 0 -> green info (verbose-gated); a
deviation exit -> an orange "Not hardened" warning listing the DEVIATION lines; a
failed run (no deviation lines) -> an orange "Indeterminate" warning. All set
EXIT_CODE.

The level query `remount-secure --print-effective-level` is NOT masked (it reads
/proc/cmdline + the drop-ins, not the mount table), so it stays a direct call and
remount-secure is stubbed for it. The audit output comes from a `leaprun
remount-secure-check` stub. A DIRECT `remount-secure --check` is the masking
regression: the remount-secure stub errors on anything but the level query, so on
the pre-fix in-process code every audit assertion fails. remount-secure's own
level-resolution and audit logic are covered in the security-misc suite
(ci/tests/remount_secure/test_parse_level.sh, test_remount_secure_check_audit.py).
"""

import os
import shlex
import unittest

from systemcheck_testlib import (
    ScenarioTestBase,
    run_check_scenario,
    systemcheck_dir,
)

## Stub remount-secure for the LEVEL query ONLY: `--print-effective-level` returns
## ${STUB_LEVEL:-3} (STUB_LEVEL=fail models an older remount-secure without the
## query). The audit no longer runs remount-secure directly -- it goes through
## `leaprun remount-secure-check` so the UNCONFINED daemon sees the real mount
## table -- so ANY other remount-secure invocation (a direct `--check`, the old
## `--print-config-level`, a `--` terminator, an added level) is a STUB-ERROR. On the pre-fix
## in-process audit the direct `--check` lands here and every audit assertion fails.
_LEVEL_STUB = (
    "remount-secure() {\n"
    "   if [ \"${1:-}\" = \"--print-effective-level\" ] && [ \"$#\" -eq 1 ]; then\n"
    "      if [ \"${STUB_LEVEL:-3}\" = \"fail\" ]; then\n"
    "         printf '%s\\n' \"STUB: --print-effective-level unsupported\" >&2\n"
    "         return 2\n"
    "      fi\n"
    "      printf '%s\\n' \"${STUB_LEVEL:-3}\"\n"
    "      return 0\n"
    "   fi\n"
    "   printf '%s\\n' \"STUB-ERROR: remount-secure must only be queried for the level; the audit goes via leaprun. got: $*\" >&2\n"
    "   return 2\n"
    "}\n"
)


def _audit_leaprun(audit_out: str, audit_rc: int) -> str:
    """leaprun stub for the daemon audit action `remount-secure-check`: emit
    audit_out (captured via the check's `leaprun ... 2>&1`) and exit audit_rc,
    modeling the UNCONFINED real-mount-table audit. Any other leaprun action is a
    STUB-ERROR so an unexpected call cannot pass vacuously."""
    emit = (f"         printf '%s\\n' {shlex.quote(audit_out)}\n"
            if audit_out else "")
    return (
        "leaprun() {\n"
        "   case \"${1:-}\" in\n"
        "      remount-secure-check)\n"
        f"{emit}"
        f"         return {audit_rc}\n"
        "         ;;\n"
        "      *)\n"
        "         printf '%s\\n' \"STUB-ERROR: unexpected leaprun action: $*\" >&2\n"
        "         return 2\n"
        "         ;;\n"
        "   esac\n"
        "}\n"
    )


CLEAN_STUB = _LEVEL_STUB + _audit_leaprun(
    "OK: '/boot' has intended mount options", 0)

DEVIATION_STUB = _LEVEL_STUB + _audit_leaprun(
    "DEVIATION: '/boot' missing 'noexec' (have: 'rw,nosuid,nodev')", 1)

## Nonzero exit with NO DEVIATION line: the audit could not run (e.g. leaprun
## unreachable, or an older remount-secure rejecting --check).
INDETERMINATE_STUB = _LEVEL_STUB + _audit_leaprun("ERROR: audit unavailable", 1)

## A DEVIATION line carrying HTML metacharacters: must not break out of the
## warning paragraph and inject a fake green OK into the GUI message.
HTML_INJECTION_STUB = _LEVEL_STUB + _audit_leaprun(
    "DEVIATION: '/mnt/</p><font color=green>OK</font>' missing 'noexec'", 1)


class CheckMountOptionsScenarios(ScenarioTestBase):
    FILE = 'check_mount_options.bsh'

    ## The audit-focused scenarios pin STUB_LEVEL=3 so the level line stays
    ## verbose-gated (silent) and an inherited STUB_LEVEL cannot alter the records
    ## they assert on.
    def test_hardened_emits_info_when_verbose(self) -> None:
        r = run_check_scenario(self.check(self.FILE), 'check_mount_options',
                               env_setup='verbose=1\nSTUB_LEVEL=3', stubs=CLEAN_STUB)
        self.assertTrue(r.has_severity('info'))
        self.assertFalse(r.has_severity('warning'))
        self.assertEqual(r.exit_code, '0')

    def test_hardened_is_silent_when_not_verbose(self) -> None:
        ## The green result is verbose-gated: a hardened system stays quiet.
        r = run_check_scenario(self.check(self.FILE), 'check_mount_options',
                               env_setup='verbose=0\nSTUB_LEVEL=3', stubs=CLEAN_STUB)
        self.assertCleanRun(r)
        self.assertEqual(r.records, [])
        self.assertEqual(r.exit_code, '0')

    def test_deviation_warns_and_fails(self) -> None:
        ## A deviation must warn regardless of verbosity, set EXIT_CODE, and
        ## surface the deviating mountpoint.
        r = run_check_scenario(self.check(self.FILE), 'check_mount_options',
                               env_setup='verbose=0\nSTUB_LEVEL=3', stubs=DEVIATION_STUB)
        self.assertTrue(r.has_severity('warning'))
        self.assertEqual(r.exit_code, '1')
        self.assertIn('/boot', r.joined())
        self.assertIn('Not hardened', r.joined())

    def test_failed_audit_reports_indeterminate(self) -> None:
        ## A nonzero exit with no DEVIATION lines is a failed audit, reported
        ## honestly as Indeterminate rather than a false "Not hardened".
        r = run_check_scenario(self.check(self.FILE), 'check_mount_options',
                               env_setup='verbose=0\nSTUB_LEVEL=3', stubs=INDETERMINATE_STUB)
        self.assertTrue(r.has_severity('warning'))
        self.assertEqual(r.exit_code, '1')
        self.assertIn('Indeterminate', r.joined())
        self.assertNotIn('Not hardened', r.joined())

    def test_deviation_html_metachars_are_sanitized(self) -> None:
        ## A hardening FAILURE must never be renderable as a green OK: the
        ## injected markup must be stripped before it reaches the HTML message.
        r = run_check_scenario(self.check(self.FILE), 'check_mount_options',
                               env_setup='verbose=0\nSTUB_LEVEL=3', stubs=HTML_INJECTION_STUB)
        self.assertTrue(r.has_severity('warning'))
        emitted = r.joined()
        self.assertNotIn('<font color=green>OK</font>', emitted)
        self.assertNotIn('</p><font', emitted)
        ## The deviation must SURVIVE sanitization (markup stripped to plain
        ## text), not be dropped: a lost DEVIATION line would fall back to a
        ## bare "Indeterminate" and silently hide the hardening failure. The
        ## injected mountpoint strips to '/mnt/OK'.
        self.assertIn('Not hardened', emitted)
        self.assertIn("/mnt/OK", emitted)

    def test_audit_runs_via_leaprun_not_in_process(self) -> None:
        ## The audit must go through the UNCONFINED daemon (leaprun
        ## remount-secure-check), never a direct in-process `remount-secure
        ## --check` that would read systemcheck's own NoExecPaths-masked mount
        ## namespace and fabricate a pass. The remount-secure stub errors on any
        ## non-level invocation, so the pre-fix in-process audit yields a
        ## STUB-ERROR (no DEVIATION line) -> "Indeterminate", NOT the leaprun
        ## stub's "Not hardened"/#boot deviation this asserts. An inherited
        ## NEWROOT cannot reach the daemon-side audit (the daemon has its own
        ## clean env), so set one to confirm it neither redirects nor breaks it.
        r = run_check_scenario(
            self.check(self.FILE), 'check_mount_options',
            env_setup='verbose=0\nSTUB_LEVEL=3\nNEWROOT=/definitely-not-a-real-root',
            stubs=DEVIATION_STUB)
        self.assertTrue(r.has_severity('warning'))
        ## The failing audit must reach callers via EXIT_CODE too, not only in
        ## the message -- a warn-but-exit-0 regression would hide the failure.
        self.assertEqual(r.exit_code, '1')
        self.assertIn('/boot', r.joined())
        self.assertIn('Not hardened', r.joined())
        ## A direct in-process audit would surface the remount-secure STUB-ERROR
        ## instead; its absence confirms the audit came from leaprun.
        self.assertNotIn('STUB-ERROR', r.joined())

    def test_level_below_max_is_orange_info_not_ci(self) -> None:
        ## A configured level below the most restrictive (3) is a deliberate
        ## admin choice: interactively an orange INFO notice, never a hard fail
        ## (EXIT_CODE stays 0). The clean audit is verbose-gated, so the only
        ## visible record is the level line, and its status word must be ORANGE
        ## -- a green regression would present reduced hardening as fine.
        r = run_check_scenario(self.check(self.FILE), 'check_mount_options',
                               env_setup='verbose=0\nci=false\nSTUB_LEVEL=2', stubs=CLEAN_STUB)
        self.assertIn('Mount Options Hardening Level', r.joined())
        self.assertIn('<font color="orange">Level 2 (below 3)</font>', r.joined())
        self.assertTrue(r.has_severity('info'))
        self.assertFalse(r.has_severity('warning'))
        self.assertEqual(r.exit_code, '0')

    def test_level_below_max_fails_in_ci(self) -> None:
        ## Under --ci a lowered level is a hard failure (non-zero exit) so it
        ## cannot ship unnoticed. STUB_LEVEL=0 also models a 'noremountsecure'
        ## boot (effective level 0) -- hardening off while a higher level is
        ## configured on disk.
        r = run_check_scenario(self.check(self.FILE), 'check_mount_options',
                               env_setup='verbose=0\nci=true\nSTUB_LEVEL=0', stubs=CLEAN_STUB)
        self.assertIn('<font color="orange">Level 0 (below 3)</font>', r.joined())
        self.assertEqual(r.exit_code, '1')

    def test_level_max_is_silent_when_not_verbose(self) -> None:
        ## The most restrictive level (3) is the OK state: verbose-gated, so a
        ## fully-hardened system shows no level line.
        r = run_check_scenario(self.check(self.FILE), 'check_mount_options',
                               env_setup='verbose=0\nSTUB_LEVEL=3', stubs=CLEAN_STUB)
        self.assertNotIn('Hardening Level', r.joined())
        self.assertEqual(r.exit_code, '0')

    def test_level_max_is_surfaced_when_verbose(self) -> None:
        ## Positive counterpart: when verbose, level 3 IS surfaced as a GREEN
        ## line. Without this a subject that never emits the level-3 line would
        ## still pass the silent-when-not-verbose test.
        r = run_check_scenario(self.check(self.FILE), 'check_mount_options',
                               env_setup='verbose=1\nSTUB_LEVEL=3', stubs=CLEAN_STUB)
        self.assertIn('Mount Options Hardening Level', r.joined())
        self.assertIn('<font color="green">Level 3 (most restrictive)</font>', r.joined())
        self.assertTrue(r.has_severity('info'))
        self.assertFalse(r.has_severity('warning'))
        self.assertEqual(r.exit_code, '0')

    def test_level_indeterminate_is_orange_info_not_ci(self) -> None:
        ## --print-effective-level unreadable (e.g. an older remount-secure) -> an
        ## orange Indeterminate level notice; a hard fail only under --ci.
        r = run_check_scenario(self.check(self.FILE), 'check_mount_options',
                               env_setup='verbose=0\nci=false\nSTUB_LEVEL=fail', stubs=CLEAN_STUB)
        self.assertIn('Mount Options Hardening Level', r.joined())
        self.assertIn('<font color="orange">Indeterminate</font>', r.joined())
        self.assertTrue(r.has_severity('info'))
        self.assertEqual(r.exit_code, '0')

    def test_level_indeterminate_fails_in_ci(self) -> None:
        ## The same unreadable-level case is a hard failure under --ci.
        r = run_check_scenario(self.check(self.FILE), 'check_mount_options',
                               env_setup='verbose=0\nci=true\nSTUB_LEVEL=fail', stubs=CLEAN_STUB)
        self.assertIn('Mount Options Hardening Level', r.joined())
        self.assertEqual(r.exit_code, '1')


class RemountSecureCheckAction(unittest.TestCase):
    def test_audits_mount_table_of_pid_1(self) -> None:
        ## privleapd's PAM session for root runs 'pam_namespace.so unmnt_only',
        ## which unmounts /tmp and /dev/shm in the action's own mount namespace.
        ## Auditing that namespace reports both as unhardened on a hardened system.
        repo = os.path.dirname(os.path.dirname(os.path.dirname(systemcheck_dir())))
        conf = os.path.join(repo, 'usr/lib/privleap/conf.d/systemcheck.conf')
        with open(conf, encoding='utf-8') as handle:
            lines = handle.read().splitlines()
        command = lines[lines.index('[action:remount-secure-check]') + 1]
        self.assertEqual(
            command,
            "Command=env remount_secure_mounts_file='/proc/1/mounts' "
            "/usr/bin/remount-secure --check")


if __name__ == '__main__':
    unittest.main()
