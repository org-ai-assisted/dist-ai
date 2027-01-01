#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Scenario tests for check_mount_options -- systemcheck's presenter over
security-misc's `remount-secure` mount-options hardening.

check_mount_options first surfaces the EFFECTIVE level via `leaprun
remount-secure-level` (`remount-secure --print-effective-level`; the level actually enforced at boot, so
a `noremountsecure` kernel-cmdline off-switch reads as level 0 even when a higher
level is configured on disk -- `--print-config-level` would hide that). Level 3 (most
restrictive) is a green INFO line; a lower level is a red
warning and a failure (EXIT_CODE), except for level 2 on Whonix-Workstation: an orange
INFO notice, a failure ONLY under --ci; an unreadable level is a red
"Unknown" warning and a failure. The level is always shown, not only
if verbose. Whonix-Workstation also explains that Tor Browser cannot start at level 3.

It then runs the audit via the UNCONFINED privleap daemon -- `leaprun
remount-secure-check`, NOT a direct `remount-secure --check`. systemcheck
re-execs itself under a confinement unit whose NoExecPaths=/tmp /var/tmp /dev/shm
bind-mounts inject noexec into its OWN mount namespace, so an in-process audit
would read those three paths as noexec and MASK a real missing-noexec -- a
fabricated pass. The daemon audits the real system mount table. The verdict
translates to a systemcheck result: exit 0 -> green info (verbose-gated); a
deviation exit -> a red "Missing" warning listing the DEVIATION lines; a
failed run (no deviation lines) -> a red "Unknown" warning. All set
EXIT_CODE.

The level query goes through leaprun as well: the confinement's user namespace shows
root's files as owned by 'nobody', so an in-process remount-secure rejects its
configuration and always answers 3. ANY direct remount-secure call is therefore a
stub error, and both answers come from the leaprun stub. remount-secure's own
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

## Any in-process remount-secure call reads a falsified view (see above).
_NO_DIRECT_CALL_STUB = (
    "systemctl() {\n"
    "   [ \"$*\" = 'is-enabled remount-secure.service' ] || return 2\n"
    "   printf '%s\\n' \"${STUB_SERVICE:-enabled}\"\n"
    "   [ \"${STUB_SERVICE:-enabled}\" = 'enabled' ]\n"
    "}\n"
    "remount-secure() {\n"
    "   printf '%s\\n' \"STUB-ERROR: direct remount-secure call: $*\" >&2\n"
    "   return 2\n"
    "}\n"
)


def _audit_leaprun(audit_out: str, audit_rc: int) -> str:
    """leaprun stub. `remount-secure-level` prints ${STUB_LEVEL:-3}, or fails for
    STUB_LEVEL=fail. The audit action `remount-secure-check`: emit
    audit_out (captured via the check's `leaprun ... 2>&1`) and exit audit_rc,
    modeling the UNCONFINED real-mount-table audit. Any other leaprun action is a
    STUB-ERROR so an unexpected call cannot pass vacuously."""
    emit = (f"         printf '%s\\n' {shlex.quote(audit_out)}\n"
            if audit_out else "")
    return (
        "leaprun() {\n"
        "   case \"${1:-}\" in\n"
        "      remount-secure-level)\n"
        "         [ \"${STUB_LEVEL:-3}\" != 'fail' ] || return 2\n"
        "         printf '%s\\n' \"${STUB_LEVEL:-3}\"\n"
        "         ;;\n"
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


CLEAN_STUB = _NO_DIRECT_CALL_STUB + _audit_leaprun(
    "OK: '/boot' has intended mount options", 0)

DEVIATION_STUB = _NO_DIRECT_CALL_STUB + _audit_leaprun(
    "DEVIATION: '/boot' missing 'noexec' (have: 'rw,nosuid,nodev')", 1)

## Nonzero exit with NO DEVIATION line: the audit could not run (e.g. leaprun
## unreachable, or an older remount-secure rejecting --check).
INDETERMINATE_STUB = _NO_DIRECT_CALL_STUB + _audit_leaprun("ERROR: audit unavailable", 1)

## A DEVIATION line carrying HTML metacharacters: must not break out of the
## warning paragraph and inject a fake green OK into the GUI message.
HTML_INJECTION_STUB = _NO_DIRECT_CALL_STUB + _audit_leaprun(
    "DEVIATION: '/mnt/</p><font color=green>OK</font>' missing 'noexec'", 1)


class CheckMountOptionsScenarios(ScenarioTestBase):
    FILE = 'check_mount_options.bsh'

    ## The audit-focused scenarios pin STUB_LEVEL=3, so that the level line is green
    ## and an inherited STUB_LEVEL cannot alter the records they assert on.
    def test_hardened_emits_info_when_verbose(self) -> None:
        r = run_check_scenario(self.check(self.FILE), 'check_mount_options',
                               env_setup='verbose=1\nSTUB_LEVEL=3', stubs=CLEAN_STUB)
        self.assertTrue(r.has_severity('info'))
        self.assertIn('Mount Options Hardening Test Result</a>: <font color="green">OK.</font>',
                      r.joined())
        self.assertFalse(r.has_severity('warning'))
        self.assertEqual(r.exit_code, '0')

    def test_hardened_shows_only_the_level_when_not_verbose(self) -> None:
        ## The green audit result is verbose-gated, the level is not.
        r = run_check_scenario(self.check(self.FILE), 'check_mount_options',
                               env_setup='verbose=0\nSTUB_LEVEL=3', stubs=CLEAN_STUB)
        self.assertCleanRun(r)
        self.assertIn(': <font color="green">OK.</font> Security level 3 (most restrictive).', r.joined())
        self.assertNotIn('Test Result', r.joined())
        self.assertEqual(r.exit_code, '0')

    def test_deviation_warns_and_fails(self) -> None:
        ## A deviation must warn regardless of verbosity, set EXIT_CODE, and
        ## surface the deviating mountpoint.
        r = run_check_scenario(self.check(self.FILE), 'check_mount_options',
                               env_setup='verbose=0\nSTUB_LEVEL=3', stubs=DEVIATION_STUB)
        self.assertTrue(r.has_severity('warning'))
        self.assertEqual(r.exit_code, '1')
        self.assertIn('/boot', r.joined())
        self.assertIn('<font color="red">Missing</font>', r.joined())

    def _disabled_service(self, verbose: int):
        r = run_check_scenario(
            self.check(self.FILE), 'check_mount_options',
            env_setup=('verbose=%d\nSTUB_LEVEL=3\nSTUB_SERVICE=disabled\n'
                       'qubes_detected=false\n'
                       'booted_in_sysmaint_session=true' % verbose),
            stubs=DEVIATION_STUB)
        self.assertTrue(r.has_severity('warning'))
        self.assertEqual(r.exit_code, '1')
        self.assertIn('<font color="red">Disabled</font>', r.joined())
        self.assertIn('sudo systemctl enable --now remount-secure.service', r.joined())
        return r.joined()

    def test_disabled_service_names_the_fix_instead_of_the_list(self) -> None:
        for verbose in (0, 1):
            with self.subTest(verbose=verbose):
                shown = self._disabled_service(verbose)
                self.assertNotIn('DEVIATION', shown)
                self.assertIn('systemcheck --verbose --verbose', shown)

    def test_disabled_service_lists_all_when_very_verbose(self) -> None:
        self.assertIn("DEVIATION: '/boot'", self._disabled_service(2))

    def test_failed_audit_reports_indeterminate(self) -> None:
        ## A nonzero exit with no DEVIATION lines is a failed audit, reported
        ## honestly as Unknown rather than a false "Missing".
        r = run_check_scenario(self.check(self.FILE), 'check_mount_options',
                               env_setup='verbose=0\nSTUB_LEVEL=3', stubs=INDETERMINATE_STUB)
        self.assertTrue(r.has_severity('warning'))
        self.assertEqual(r.exit_code, '1')
        self.assertIn('<font color="red">Unknown</font>', r.joined())
        self.assertNotIn('<font color="red">Missing</font>', r.joined())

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
        ## bare "Unknown" and silently hide the hardening failure. The
        ## injected mountpoint strips to '/mnt/OK'.
        self.assertIn('<font color="red">Missing</font>', emitted)
        self.assertIn("/mnt/OK", emitted)

    def test_audit_runs_via_leaprun_not_in_process(self) -> None:
        ## The audit must go through the UNCONFINED daemon (leaprun
        ## remount-secure-check), never a direct in-process `remount-secure
        ## --check` that would read systemcheck's own NoExecPaths-masked mount
        ## namespace and fabricate a pass. The remount-secure stub errors on any
        ## non-level invocation, so the pre-fix in-process audit yields a
        ## STUB-ERROR (no DEVIATION line) -> "Unknown", NOT the leaprun
        ## stub's "Missing"/#boot deviation this asserts. An inherited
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
        self.assertIn('<font color="red">Missing</font>', r.joined())
        ## A direct in-process audit would surface the remount-secure STUB-ERROR
        ## instead; its absence confirms the audit came from leaprun.
        self.assertNotIn('STUB-ERROR', r.joined())

    def test_workstation_level_2_fails_in_ci(self) -> None:
        r = run_check_scenario(
            self.check(self.FILE), 'check_mount_options',
            env_setup='verbose=0\nci=true\nVM=Whonix-Workstation\nSTUB_LEVEL=2',
            stubs=CLEAN_STUB)
        self.assertIn('<font color="orange">No</font>', r.joined())
        self.assertEqual(r.exit_code, '1')

    def test_level_below_max_warns_and_fails(self) -> None:
        ## Level 0 also models a 'noremountsecure' boot: hardening off while a
        ## higher level is configured on disk.
        for machine, levels in (('machine', (0, 1, 2)), ('Whonix-Gateway', (0, 1, 2)),
                                ('Whonix-Workstation', (0, 1))):
            for level in levels:
                with self.subTest(machine=machine, level=level):
                    r = self._level(machine, level)
                    self.assertTrue(r.has_severity('warning'))
                    self.assertEqual(r.exit_code, '1')
                    self.assertIn(
                        '<font color="red">%s</font> (security level %d)'
                        % ('Partial' if level else 'Disabled', level), r.joined())

    def _level(self, machine: str, level: int):
        return run_check_scenario(
            self.check(self.FILE), 'check_mount_options',
            env_setup='verbose=0\nci=false\nVM=%s\nSTUB_LEVEL=%d' % (machine, level),
            stubs=CLEAN_STUB)

    def test_workstation_explains_the_tor_browser_conflict(self) -> None:
        for level, status, reason in (
                (3, ': <font color="green">OK.</font> Security level 3 (most restrictive).',
                 'Tor Browser does not start'),
                (2, ': <font color="orange">No</font> (security level 2)',
                 'prevents Tor Browser from starting')):
            with self.subTest(level=level):
                r = self._level('Whonix-Workstation', level)
                self.assertTrue(r.has_severity('info'))
                self.assertFalse(r.has_severity('warning'))
                self.assertEqual(r.exit_code, '0')
                shown = r.joined()
                self.assertIn(status, shown)
                self.assertIn(reason, shown)
                self.assertIn('https://www.kicksecure.com/wiki/Noexec', shown)
                self.assertIn('https://www.whonix.org/wiki/Tor_Browser#Noexec', shown)

    def test_tor_browser_is_named_only_on_workstation(self) -> None:
        for machine in ('machine', 'Whonix-Gateway'):
            for level in (2, 3):
                with self.subTest(machine=machine, level=level):
                    self.assertNotIn('Tor Browser',
                                     self._level(machine, level).joined())

    def test_level_max_is_always_shown_green(self) -> None:
        for verbose in (0, 1):
            with self.subTest(verbose=verbose):
                r = run_check_scenario(
                    self.check(self.FILE), 'check_mount_options',
                    env_setup='verbose=%d\nSTUB_LEVEL=3' % verbose, stubs=CLEAN_STUB)
                self.assertIn('Mount Options Security Level</a>', r.joined())
                self.assertIn(': <font color="green">OK.</font> Security level 3 (most restrictive).',
                              r.joined())
                self.assertTrue(r.has_severity('info'))
                self.assertFalse(r.has_severity('warning'))
                self.assertEqual(r.exit_code, '0')

    def test_level_indeterminate_warns_and_fails(self) -> None:
        ## Unknown protection (e.g. leaprun unreachable) must not pass as fine.
        r = run_check_scenario(self.check(self.FILE), 'check_mount_options',
                               env_setup='verbose=0\nci=false\nSTUB_LEVEL=fail', stubs=CLEAN_STUB)
        self.assertIn('Mount Options Security Level</a>', r.joined())
        self.assertIn('<font color="red">Unknown</font>', r.joined())
        self.assertIn('privleapd.service', r.joined())
        self.assertTrue(r.has_severity('warning'))
        self.assertEqual(r.exit_code, '1')


class RemountSecureActions(unittest.TestCase):
    @staticmethod
    def _command(action: str) -> str:
        repo = os.path.dirname(os.path.dirname(os.path.dirname(systemcheck_dir())))
        conf = os.path.join(repo, 'usr/lib/privleap/conf.d/systemcheck.conf')
        with open(conf, encoding='utf-8') as handle:
            lines = handle.read().splitlines()
        return lines[lines.index('[action:%s]' % action) + 1]

    def test_level_is_the_effective_one(self) -> None:
        self.assertEqual(self._command('remount-secure-level'),
                         'Command=/usr/bin/remount-secure --print-effective-level')

    def test_audit_action(self) -> None:
        ## '--check' reads the mount table of PID 1 by itself.
        self.assertEqual(self._command('remount-secure-check'),
                         'Command=/usr/bin/remount-secure --check')


if __name__ == '__main__':
    unittest.main()
