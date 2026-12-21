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

The REAL remount-secure script is driven with stub `findmnt` AND `mountpoint`
binaries on PATH whose output rows and exit codes are controlled per scenario,
so the audit's handling of the kernel mount table is tested hermetically (no
root, no dependence on which host paths happen to be real mounts).

audit_mount_options first guards an absent/unreadable dir (test -d) as N/A, then
asks mountpoint(1) whether the path is a mount (not a mount -> N/A), then reads
the effective options via findmnt and compares them to the policy.

CANARY: a non-compliant option set MUST make --check go red (exit 1 plus a
DEVIATION line). Covered so a weakened audit cannot pass:
- FULL compliance -> exit 0.
- NO / PARTIAL compliance -> deviation (the matcher needs ALL options, not any).
- STACKED mounts -> the EFFECTIVE (topmost) mount is findmnt's LAST row; a secure
  shadowed lower row must NOT mask an insecure effective mount.
- not a mountpoint -> N/A, never a deviation.
- ABSENT optional dir (e.g. /boot/efi on non-EFI systems) -> N/A, never a
  deviation. mountpoint(1) returns 1 (not 32) for a nonexistent path, so a
  mountpoint-only check would mis-flag it; the test -d guard prevents that.
- findmnt unreadable (exit >= 2) -> fail CLOSED (deviation), never a silent pass.

NOT audited here: mount propagation. The rework removed remount-secure's
propagation handling by design (so disabling directory polyinstantiation stays
supported), so there is no propagation audit to test.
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
## Some (nodev) but not all -> a dir wanting nosuid,nodev,noexec must deviate.
PARTIAL = "rw,nodev,relatime"

## A dir the level-3 policy wants fully hardened (nosuid,nodev,noexec) and that
## exists on every system/container, so test -d passes and it is actually audited.
AUDITED_DIR = "/tmp"

## mountpoint(1) exit codes: 0 = is a mountpoint; 32 = exists but not a mountpoint.
MP_IS_MOUNT = 0
MP_NOT_MOUNT = 32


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

    def _run_with_stubs(self, findmnt_body, mountpoint_rc=MP_IS_MOUNT, newroot=None):
        """Run `remount-secure --check 3` with stub `findmnt` (body `findmnt_body`)
        and `mountpoint` (exits `mountpoint_rc`) on PATH.

        NEWROOT is cleared by default: remount-secure uses it as a path prefix, so a
        runner-inherited NEWROOT would turn the audited '/tmp' into '${NEWROOT}/tmp'
        and break the per-mountpoint assertions. `newroot` (a path) sets it instead,
        used by the absent-dir regression to prefix /boot(/efi) into an empty tree.

        remount_secure_qubes_marker is pointed at a nonexistent path: _run_qubes_rpc
        only audits when the Qubes marker file exists, and this suite exercises the
        generic option policy, not the Qubes qrexec exec carve-out -- so keep it
        inert, deterministically, on Qubes and non-Qubes alike."""
        with tempfile.TemporaryDirectory() as stub_dir:
            findmnt = os.path.join(stub_dir, "findmnt")
            with open(findmnt, "w", encoding="utf-8") as handle:
                handle.write("#!/bin/bash\n%s" % findmnt_body)
            mountpoint = os.path.join(stub_dir, "mountpoint")
            with open(mountpoint, "w", encoding="utf-8") as handle:
                handle.write("#!/bin/bash\nexit %d\n" % mountpoint_rc)
            ## 0o700 (not 0o755): owner-executable only keeps the Bandit B103 gate quiet.
            os.chmod(findmnt, 0o700)
            os.chmod(mountpoint, 0o700)
            env = dict(os.environ)
            if newroot is None:
                env.pop("NEWROOT", None)
            else:
                env["NEWROOT"] = newroot
            env["remount_secure_qubes_marker"] = "/nonexistent-qubes-marker-vm"
            env["PATH"] = stub_dir + os.pathsep + env.get("PATH", "")
            return subprocess.run(
                [self.remount_secure, "--check", "3"],
                capture_output=True, text=True, env=env, timeout=30, check=False)

    def _run_check(self, rows, findmnt_rc=0, mountpoint_rc=MP_IS_MOUNT, newroot=None):
        """Drive the audit with a stub findmnt that prints each option string in
        `rows` (one line per stacked mount, topmost LAST) then exits findmnt_rc.

        /run/initramfs is answered with an EXEC option set regardless of `rows`:
        _run_initramfs flags a noexec /run/initramfs as a deviation (the exitrd
        pivot must stay executable), so a noexec row there would inject a spurious
        deviation unrelated to the generic option audit under test. _run_qubes_rpc
        is kept inert via the nonexistent Qubes marker (see _run_with_stubs)."""
        option_rows = "".join("printf '%%s\\n' \"%s\"\n" % r for r in rows)
        body = (
            'case "$*" in\n'
            '   */run/initramfs*)\n'
            '      printf \'%%s\\n\' "rw,nosuid,nodev,relatime"\n'
            '      exit 0\n'
            '      ;;\n'
            'esac\n'
            '%s'
            'exit %d\n'
        ) % (option_rows, findmnt_rc)
        return self._run_with_stubs(body, mountpoint_rc=mountpoint_rc, newroot=newroot)

    def _deviation_lines(self, stdout):
        return [ln for ln in stdout.splitlines() if ln.startswith("DEVIATION:")]

    def test_compliant_options_pass(self) -> None:
        result = self._run_check([COMPLIANT])
        self.assertEqual(
            result.returncode, 0,
            "compliant options must exit 0:\n%s%s" % (result.stdout, result.stderr))
        self.assertNotIn("DEVIATION:", result.stdout)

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
        ## ALL (AND), not any (OR). AUDITED_DIR wants nosuid,nodev,noexec; PARTIAL
        ## supplies only nodev, so nosuid + noexec must be reported missing.
        result = self._run_check([PARTIAL])
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        line = next((ln for ln in self._deviation_lines(result.stdout)
                     if "'%s'" % AUDITED_DIR in ln), "")
        self.assertTrue(
            line, "%s must deviate on partial options:\n%s" % (AUDITED_DIR, result.stdout))
        self.assertIn("missing", line)
        self.assertIn("nosuid", line)
        self.assertIn("noexec", line)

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

    def test_not_a_mountpoint_reported_na_not_deviation(self) -> None:
        ## mountpoint(1) exit 32 = the dir exists but is not a mount -> N/A, never a
        ## deviation (findmnt is not even consulted).
        result = self._run_check([], mountpoint_rc=MP_NOT_MOUNT)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("N/A:", result.stdout)
        self.assertNotIn("DEVIATION:", result.stdout)

    def test_unreadable_mount_fails_closed(self) -> None:
        ## findmnt exit >= 2 (e.g. error reading the mount table) on a real mount
        ## must fail CLOSED (deviation), never a silent pass.
        result = self._run_check([], findmnt_rc=2, mountpoint_rc=MP_IS_MOUNT)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertTrue(
            any("error reading mount options" in ln
                for ln in self._deviation_lines(result.stdout)),
            result.stdout)

    def test_absent_optional_dir_is_na_not_deviation(self) -> None:
        ## Regression (rework): audit_mount_options must treat an ABSENT policy dir
        ## as N/A, not a deviation. mountpoint(1) returns 1 (NOT 32) for a
        ## nonexistent path, so the pre-fix mountpoint-only check flagged every
        ## absent dir (e.g. /boot/efi on a non-EFI system) as "error checking if
        ## ... is a mountpoint". A test -d guard fixes it.
        ##
        ## NEWROOT prefixes /boot and /boot/efi into an EMPTY tree, so those two are
        ## absent HERMETICALLY -- no dependence on the host actually lacking
        ## /boot/efi. mountpoint_rc=1 models mountpoint(1)'s exit for a nonexistent
        ## path; the guard must short-circuit to N/A before mountpoint is consulted.
        ## (The non-prefixed real dirs deviate here under mountpoint_rc=1; that is
        ## expected noise -- we assert ONLY on the prefixed /boot(/efi) lines.)
        with tempfile.TemporaryDirectory() as empty_root:
            result = self._run_check([COMPLIANT], mountpoint_rc=1, newroot=empty_root)
        boot_lines = [ln for ln in result.stdout.splitlines()
                      if ("%s/boot" % empty_root) in ln]
        self.assertTrue(
            boot_lines,
            "expected audit lines for the absent /boot(/efi):\n%s" % result.stdout)
        self.assertTrue(
            all("error checking if" not in ln for ln in boot_lines),
            "absent dir must be N/A, not a mountpoint-check deviation:\n%s"
            % "\n".join(boot_lines))
        self.assertTrue(
            all("DEVIATION:" not in ln for ln in boot_lines),
            "absent dir must not deviate:\n%s" % "\n".join(boot_lines))
        self.assertTrue(
            any("folder does not exist" in ln for ln in boot_lines),
            "absent dir must be reported N/A (folder does not exist):\n%s"
            % "\n".join(boot_lines))


if __name__ == '__main__':
    unittest.main()
