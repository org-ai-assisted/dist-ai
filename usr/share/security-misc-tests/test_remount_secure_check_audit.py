#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Audit-mode verification for security-misc's remount-secure --check.

remount-secure hardens filesystem mount options (nosuid/nodev/noexec plus the
read-only hardening) per a built-in per-mountpoint level policy. Its --check
mode audits the EFFECTIVE options against that same policy read-only -- no
remount, no root, no run-once markers -- and exits nonzero on any deviation.
systemcheck's check_mount_options surfaces that verdict; this test exercises the
authority (the audit itself).

The REAL remount-secure script is driven with a stub `findmnt` on PATH whose
output rows and exit code are controlled per scenario, so the audit's handling
of the kernel mount table is tested hermetically (no root, no real mounts).

CANARY: a non-compliant option set MUST make --check go red (exit 1 plus a
DEVIATION line). Covered so a weakened audit cannot pass:
- FULL compliance -> exit 0.
- NO / PARTIAL compliance -> deviation (the matcher needs ALL options, not any).
- STACKED mounts -> the EFFECTIVE (topmost) mount is findmnt's LAST row; a secure
  shadowed lower row must NOT mask an insecure effective mount.
- NON-mountpoint dir -> audited via its COVERING mount (findmnt --target), never
  skipped as N/A, so a permissive parent cannot pass a covered dir silently.
- findmnt "no mount" (exit 1) -> N/A, never a deviation.
- findmnt unreadable (exit >= 2) -> fail CLOSED (deviation), never a silent pass.
"""

import glob
import os
import subprocess
import tempfile
import unittest

REPO = os.environ.get("SECURITY_MISC_REPO", "").strip()

## genmkfile ships every source file with a '#<pkg>-shared' suffix that the glob
## absorbs; on an installed system the suffix is stripped.
RELGLOB = "usr/bin/remount-secure*"

## Contains every intended hardening option for every mountpoint the level-3
## policy covers (nosuid, nodev, noexec); extra live options are allowed.
COMPLIANT = "rw,nosuid,nodev,noexec,relatime"
## None of them -> every audited mountpoint deviates.
NONCOMPLIANT = "rw,relatime"
## Some (nodev) but not all -> /boot (wants nosuid,nodev,noexec) must deviate.
PARTIAL = "rw,nodev,relatime"
## A COVERING mount (what findmnt --target resolves to for a dir that is not its
## own mountpoint) lacking noexec -> the covered policy dir must still deviate.
COVERING_MISSING_NOEXEC = "rw,nosuid,nodev,relatime"


def _resolve_remount_secure():
    if not REPO:
        ## style-ok: allow-skip: --check is a checkout-only feature not yet in a
        ## release; mirrors test_hardening_flags_no_drift's SECURITY_MISC_REPO gate.
        raise unittest.SkipTest("SECURITY_MISC_REPO unset")
    matches = sorted(glob.glob(os.path.join(REPO, RELGLOB)))
    if len(matches) > 1:
        raise AssertionError("ambiguous remount-secure match: %r" % matches)
    if not matches:
        ## REPO set but the script absent is a broken checkout, not optional.
        raise AssertionError("remount-secure missing under SECURITY_MISC_REPO=%s" % REPO)
    return matches[0]


class RemountSecureCheckAuditTest(unittest.TestCase):
    remount_secure: str

    @classmethod
    def setUpClass(cls) -> None:
        cls.remount_secure = _resolve_remount_secure()

    def _run_with_findmnt_stub(self, stub_body):
        """Run `remount-secure --check 3` with `stub_body` installed as the
        findmnt on PATH. NEWROOT is cleared from the environment: remount-secure
        uses it as a path prefix, so a runner-inherited NEWROOT would turn the
        audited '/boot' into '${NEWROOT}/boot' and break the per-mountpoint
        assertions."""
        with tempfile.TemporaryDirectory() as stub_dir:
            stub = os.path.join(stub_dir, "findmnt")
            with open(stub, "w", encoding="utf-8") as handle:
                handle.write("#!/bin/bash\n%s" % stub_body)
            ## 0o700 (not 0o755): owner-executable only keeps the Bandit B103 gate quiet.
            os.chmod(stub, 0o700)
            env = dict(os.environ)
            env.pop("NEWROOT", None)
            env["PATH"] = stub_dir + os.pathsep + env.get("PATH", "")
            return subprocess.run(
                [self.remount_secure, "--check", "3"],
                capture_output=True, text=True, env=env, timeout=30, check=False)

    def _run_check(self, rows, findmnt_rc: int = 0, propagation: str = "shared"):
        """Drive the audit with a stub findmnt that BRANCHES on its query.

        The audit runs a SEPARATE `findmnt --noheadings --output PROPAGATION
        --target /run` for the shared mount and flags a deviation unless the value
        carries a 'shared'/'slave' token; answer THAT query with `propagation`
        (default 'shared' -> propagates, no deviation). Every other query (the
        `--output options` lookups) prints each option string in `rows` (one line
        per stacked mount, topmost LAST) then exits findmnt_rc. A stub that
        answered the PROPAGATION query with the option rows would false-DEVIATION
        on otherwise-compliant options."""
        option_rows = "".join("printf '%%s\\n' \"%s\"\n" % r for r in rows)
        body = (
            'case "$*" in\n'
            '   *PROPAGATION*)\n'
            '      printf \'%%s\\n\' "%s"\n'
            '      exit 0\n'
            '      ;;\n'
            'esac\n'
            '%s'
            'exit %d\n'
        ) % (propagation, option_rows, findmnt_rc)
        return self._run_with_findmnt_stub(body)

    def _run_check_covering(self, covering_row):
        """Drive the audit with a stub findmnt that recognizes remount-secure's
        ONE real invocation and FAILS SAFE on everything else.

        The audit calls exactly `findmnt --noheadings --output options --target
        <path>`. The stub returns the COVERING mount (prints `covering_row`, exit
        0) ONLY for that exact argv vector (a real path operand, not '--'); ANY
        other argv exits 1 (empty -> the audit reports N/A). Consequences:
        - the fixed form resolves the covering mount -> deviation (GREEN);
        - the pre-fix positional/exact-match form ('... -- <path>', no --target)
          is N/A -> no deviation -> the test fails (RED on the old code), which
          is the regression this guards.

        Matching the exact command -- not parsing findmnt's option grammar --
        means the test can NEVER false-GREEN: a regression to the positional form
        OR any other findmnt spelling yields N/A and a RED test, never a silent
        pass. It intentionally does not accept other valid findmnt spellings
        (-T, --target=, ...) the audit never emits; such a refactor would
        false-RED (safe, and flags that the audit's contract changed), not
        false-green. Emulating findmnt's parser for forms the audit never uses is
        exactly the parser-reinvention the house rules forbid."""
        printf_row = "printf '%%s\\n' \"%s\"" % covering_row
        stub_body = (
            'if [ "$#" = 5 ] && [ "$1" = "--noheadings" ] \\\n'
            '      && [ "$2" = "--output" ] && [ "$3" = "options" ] \\\n'
            '      && [ "$4" = "--target" ] && [ "$5" != "--" ] ; then\n'
            "   %s\n"
            '   exit 0\n'
            'fi\n'
            'exit 1\n'
        ) % printf_row
        return self._run_with_findmnt_stub(stub_body)

    def _deviation_lines(self, stdout):
        return [ln for ln in stdout.splitlines() if ln.startswith("DEVIATION:")]

    def test_compliant_options_pass(self) -> None:
        result = self._run_check([COMPLIANT])
        self.assertEqual(
            result.returncode, 0,
            "compliant options must exit 0:\n%s%s" % (result.stdout, result.stderr))
        self.assertNotIn("DEVIATION:", result.stdout)

    def test_bare_private_run_propagation_flags_deviation(self) -> None:
        ## Canary for the SEPARATE --output PROPAGATION audit on the shared /run
        ## mount: compliant OPTIONS but a bare 'private' propagation (neither
        ## shared nor slave) severs XDG_RUNTIME_DIR and MUST deviate + exit 1. Also
        ## proves the stub's PROPAGATION branch really drives the propagation query,
        ## not the option rows (else this would be indistinguishable from compliant).
        result = self._run_check([COMPLIANT], propagation="private")
        self.assertEqual(
            result.returncode, 1,
            "a bare-private /run propagation must exit 1:\n%s%s"
            % (result.stdout, result.stderr))
        self.assertTrue(
            any("'/run'" in ln and "propagation" in ln
                for ln in self._deviation_lines(result.stdout)),
            "a bare-private /run propagation must deviate:\n%s" % result.stdout)

    def test_noncompliant_options_flag_deviation(self) -> None:
        result = self._run_check([NONCOMPLIANT])
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertTrue(self._deviation_lines(result.stdout))

    def test_sys_mountpoint_is_dispatched(self) -> None:
        ## Regression: _sys must be wired into main()'s dispatch. A defined-but-
        ## uncalled _sys silently drops /sys from BOTH enforcement and the audit,
        ## leaving sysfs unhardened (sysfs is not nosuid,nodev,noexec by default).
        ## NONCOMPLIANT -> /sys must appear as a deviation missing all three; if
        ## _sys is undispatched, no /sys line exists and this fails.
        result = self._run_check([NONCOMPLIANT])
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        sys_line = next((ln for ln in self._deviation_lines(result.stdout)
                         if "'/sys'" in ln), "")
        self.assertTrue(
            sys_line, "/sys must be audited (is _sys dispatched?):\n%s" % result.stdout)
        self.assertIn("missing", sys_line)
        self.assertIn("nosuid", sys_line)
        self.assertIn("nodev", sys_line)
        self.assertIn("noexec", sys_line)

    def test_proc_mountpoint_is_dispatched(self) -> None:
        ## Regression: _proc must be wired into main()'s dispatch. /proc is unhardened by
        ## default (rw,relatime), is NOT covered by any other function, and the breaking
        ## hidepid story is separate -- so a defined-but-uncalled _proc silently leaves
        ## procfs without nosuid,nodev,noexec. NONCOMPLIANT -> /proc must appear as a
        ## deviation missing all three; if _proc is undispatched this fails.
        result = self._run_check([NONCOMPLIANT])
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        proc_line = next((ln for ln in self._deviation_lines(result.stdout)
                          if "'/proc'" in ln), "")
        self.assertTrue(
            proc_line, "/proc must be audited (is _proc dispatched?):\n%s" % result.stdout)
        self.assertIn("missing", proc_line)
        self.assertIn("nosuid", proc_line)
        self.assertIn("nodev", proc_line)
        self.assertIn("noexec", proc_line)

    def test_partial_compliance_flags_deviation(self) -> None:
        ## Some intended options present, some missing: the matcher must require
        ## ALL (AND), not any (OR).
        result = self._run_check([PARTIAL])
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        boot = next((ln for ln in self._deviation_lines(result.stdout)
                     if "'/boot'" in ln), "")
        self.assertIn("missing", boot)
        self.assertIn("nosuid", boot)
        self.assertIn("noexec", boot)

    def test_stacked_mount_uses_effective_topmost_row(self) -> None:
        ## A secure shadowed LOWER mount must not mask an insecure EFFECTIVE
        ## (topmost) mount -- findmnt lists the effective mount LAST.
        result = self._run_check([COMPLIANT, NONCOMPLIANT])
        self.assertEqual(
            result.returncode, 1,
            "effective (last) row is non-compliant; must deviate:\n%s%s"
            % (result.stdout, result.stderr))
        ## the flagged "have:" must be the effective (last) row, not the shadow.
        self.assertTrue(
            any("have: '%s'" % NONCOMPLIANT in ln
                for ln in self._deviation_lines(result.stdout)),
            "deviation must report the effective row's options:\n%s" % result.stdout)

    def test_covered_nonmountpoint_dir_audits_covering_mount(self) -> None:
        ## A policy dir that is not its own mountpoint must be audited via its
        ## COVERING mount, never skipped as N/A -- else a permissive parent
        ## (here missing noexec) passes silently. Regression guard against the
        ## pre-fix positional/exact-match lookup.
        result = self._run_check_covering(COVERING_MISSING_NOEXEC)
        self.assertEqual(
            result.returncode, 1,
            "a covering mount missing noexec must deviate, not pass as N/A:\n%s%s"
            % (result.stdout, result.stderr))
        ## Pin a SPECIFIC covered policy dir ('/var/log', wants noexec): its
        ## deviation must report the COVERING mount's options in 'have:', proving
        ## --target resolved the dir to its covering mount and audited THAT. A
        ## loose "any deviation mentions noexec" check would still pass if this
        ## dir were skipped as N/A while some other mountpoint deviated.
        self.assertTrue(
            any("'/var/log'" in ln
                and "have: '%s'" % COVERING_MISSING_NOEXEC in ln
                for ln in self._deviation_lines(result.stdout)),
            "covered dir '/var/log' must deviate against its covering mount:\n%s"
            % result.stdout)

    def test_absent_mount_reported_na_not_deviation(self) -> None:
        ## findmnt exit 1 = no mount for this path -> N/A, never a deviation.
        result = self._run_check([], findmnt_rc=1)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("N/A:", result.stdout)
        self.assertNotIn("DEVIATION:", result.stdout)

    def test_unreadable_mount_fails_closed(self) -> None:
        ## findmnt exit >= 2 (e.g. missing/usage error) must fail CLOSED.
        result = self._run_check([], findmnt_rc=2)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertTrue(
            any("unreadable" in ln for ln in self._deviation_lines(result.stdout)),
            result.stdout)


if __name__ == '__main__':
    unittest.main()
