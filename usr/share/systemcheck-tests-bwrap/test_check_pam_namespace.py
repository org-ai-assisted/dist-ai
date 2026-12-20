#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Bubblewrap-isolated scenario tests for check_pam_namespace (check_pam_namespace.bsh).

The check confirms /tmp, /var/tmp and /dev/shm are polyinstantiated per-user by
security-misc's pam_namespace config, by inspecting the session mount view. It
reads mountinfo from ${pam_namespace_mountinfo_source:-/proc/self/mountinfo}; each
scenario ro-binds a fixture mountinfo and points the var at it, so the REAL
parsing runs without needing an actual polyinstantiated session. A polyinstantiated
bind shows the per-user instance subpath in mountinfo field 4 (root); a plain mount
shows '/' (or has no line at all).
"""

import unittest

from systemcheck_testlib import (
    ScenarioTestBase,
    run_check_scenario_isolated,
)

MOUNTINFO_PATH = '/run/systemcheck-pam-namespace-test-mountinfo'

## Correctly polyinstantiated: field 4 (root) is the per-user instance subpath.
GOOD_TMP = '26 25 0:22 /tmp-inst/user /tmp rw,nosuid,nodev,noexec - tmpfs tmpfs rw,mode=000'
GOOD_VAR_TMP = '28 20 8:1 /var/tmp/tmp-inst/user /var/tmp rw,relatime - ext4 /dev/sda1 rw'
GOOD_SHM = '27 25 0:22 /shm-inst/user /dev/shm rw,nosuid,nodev - tmpfs tmpfs rw,mode=000'
## /var/tmp still polyinstantiated, but field 4 (root) is relative to the
## CONTAINING filesystem's root, not '/'. On a separate /var partition the
## instance reads '/tmp/tmp-inst/user'; on a separate /var/tmp partition it
## reads '/tmp-inst/user'. Both are correct -- the check must accept them.
GOOD_VAR_TMP_SEPARATE_VAR = (
    '28 20 8:2 /tmp/tmp-inst/user /var/tmp rw,relatime - ext4 /dev/sda2 rw')
GOOD_VAR_TMP_SEPARATE_VAR_TMP = (
    '28 20 8:3 /tmp-inst/user /var/tmp rw,relatime - ext4 /dev/sda3 rw')
## Plain, non-polyinstantiated /tmp: field 4 (root) is '/'.
PLAIN_TMP = '26 25 0:23 / /tmp rw,nosuid,nodev - tmpfs tmpfs rw'


def _mountinfo(*lines: str) -> str:
    return ''.join(f'{line}\n' for line in lines)


class TestCheckPamNamespace(ScenarioTestBase):
    FILE = 'check_pam_namespace.bsh'

    def _run(self, content: str, verbose: int = 0):
        env = (f'pam_namespace_mountinfo_source={MOUNTINFO_PATH}\n'
               f'verbose={verbose}\n')
        ## place= materializes a NEW file via a tmpfs overlay of its parent;
        ## bind_files= cannot, because bwrap may not create a mount target under a
        ## read-only /run. The overlay is harmless: the scenario recorder is pure
        ## bash and needs nothing from the overlaid dir.
        return run_check_scenario_isolated(
            self.check(self.FILE), 'check_pam_namespace',
            env_setup=env,
            place=[(MOUNTINFO_PATH, content, False)],
            nounset=True)

    def test_all_polyinstantiated_ok(self) -> None:
        ## All three bound to a per-user instance -> OK, verbose info only.
        r = self._run(_mountinfo(GOOD_TMP, GOOD_VAR_TMP, GOOD_SHM), verbose=1)
        self.assertNotIn('unbound variable', r.stderr)
        self.assertCleanRun(r)
        self.assertFalse(r.has_severity('warning'))
        self.assertFalse(r.has_severity('error'))
        self.assertTrue(r.has_severity('info'))
        self.assertEqual(r.exit_code, '0')

    def test_var_tmp_separate_partition_ok(self) -> None:
        ## /var/tmp polyinstantiated but on a separate partition -> field 4 is
        ## filesystem-relative, so matching an absolute '/var/tmp/tmp-inst/'
        ## prefix would false-fail. Both relative forms must be accepted.
        for var_tmp in (GOOD_VAR_TMP_SEPARATE_VAR, GOOD_VAR_TMP_SEPARATE_VAR_TMP):
            r = self._run(_mountinfo(GOOD_TMP, var_tmp, GOOD_SHM), verbose=1)
            self.assertNotIn('unbound variable', r.stderr)
            self.assertCleanRun(r)
            self.assertFalse(r.has_severity('warning'), var_tmp)
            self.assertEqual(r.exit_code, '0', var_tmp)

    def test_unreadable_mountinfo_fails_closed(self) -> None:
        ## Source absent/unreadable -> fail closed (warning, exit 1), never a
        ## crash: an unguarded awk open failure would fire systemcheck's ERR trap
        ## (errtrace armed under set +e) and abort the run. (The isolated scenario
        ## runner installs no ERR trap, so this guards the fail-closed CONTRACT,
        ## not the abort itself.)
        env = ('pam_namespace_mountinfo_source=/nonexistent/systemcheck-pam-ns-absent\n'
               'verbose=1\n')
        r = run_check_scenario_isolated(
            self.check(self.FILE), 'check_pam_namespace',
            env_setup=env, nounset=True)
        self.assertNotIn('unbound variable', r.stderr)
        self.assertCleanRun(r)
        self.assertTrue(r.has_severity('warning'))
        self.assertIn('unreadable', r.joined())
        self.assertEqual(r.exit_code, '1')

    def test_tmp_not_polyinstantiated_errors(self) -> None:
        ## /tmp is a plain tmpfs (root '/'); the other two are fine.
        r = self._run(_mountinfo(PLAIN_TMP, GOOD_VAR_TMP, GOOD_SHM))
        self.assertNotIn('unbound variable', r.stderr)
        self.assertCleanRun(r)
        self.assertTrue(r.has_severity('warning'))
        self.assertIn('/tmp.', r.joined())  # nosec B108
        self.assertEqual(r.exit_code, '1')

    def test_lookalike_instance_rejected(self) -> None:
        ## A look-alike root ('/faketmp-inst/user') must NOT satisfy the check:
        ## the leading-'/' anchor requires the real '/tmp-inst/' component, so an
        ## unanchored substring match (false pass) is a regression.
        lookalike_tmp = (
            '26 25 0:22 /faketmp-inst/user /tmp rw,nosuid,nodev - tmpfs tmpfs rw')
        r = self._run(_mountinfo(lookalike_tmp, GOOD_VAR_TMP, GOOD_SHM))
        self.assertNotIn('unbound variable', r.stderr)
        self.assertCleanRun(r)
        self.assertTrue(r.has_severity('warning'))
        self.assertIn('/tmp.', r.joined())  # nosec B108
        self.assertEqual(r.exit_code, '1')

    def test_shm_missing_line_errors(self) -> None:
        ## No mountinfo line for /dev/shm at all -> flagged.
        r = self._run(_mountinfo(GOOD_TMP, GOOD_VAR_TMP))
        self.assertNotIn('unbound variable', r.stderr)
        self.assertCleanRun(r)
        self.assertTrue(r.has_severity('warning'))
        self.assertIn('/dev/shm', r.joined())  # nosec B108
        self.assertEqual(r.exit_code, '1')

    def test_none_polyinstantiated_errors(self) -> None:
        ## Only a plain /tmp present -> all three flagged, in order.
        r = self._run(_mountinfo(PLAIN_TMP))
        self.assertNotIn('unbound variable', r.stderr)
        self.assertCleanRun(r)
        self.assertTrue(r.has_severity('warning'))
        self.assertIn('/tmp, /var/tmp, /dev/shm', r.joined())  # nosec B108
        self.assertEqual(r.exit_code, '1')


if __name__ == '__main__':
    unittest.main()
