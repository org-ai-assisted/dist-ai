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

The REAL remount-secure script is driven with a fixture mount table
(remount_secure_mounts_file, default /proc/1/mounts), so the audit is tested
hermetically: no root, no dependence on the host's real mounts.

CANARY: a non-compliant option set MUST make --check go red (exit 1 plus a
DEVIATION line), and a compliant one MUST pass:
- FULL compliance -> exit 0, with noexec on /dev, /proc, /home, ... accepted
  although /run/initramfs and /run/qubes-rpc must NOT have it.
- 'exec' is never listed by the kernel -> its absence is not a deviation.
- noexec on /run/initramfs or /run/qubes-rpc -> deviation.
- NO / PARTIAL compliance -> deviation (the matcher needs ALL options, not any).
- STACKED mounts -> the EFFECTIVE (topmost) mount is the LAST line; a secure
  shadowed mount must NOT mask an insecure effective one.
- not a mount -> deviation: the intended options are not in effect.
- folder does not exist -> N/A, like when applying (Qubes templates have no
  /boot/efi). A folder that cannot be seen (non-root, inaccessible parent) is
  still a deviation.
- PRESENT mount under an UNTRAVERSABLE parent -> still audited.
- mount table unreadable -> fail CLOSED with an error naming the file, and no
  DEVIATION: nothing is known about the mounts.

NOT audited here: mount propagation. The rework removed remount-secure's
propagation handling by design (so disabling directory polyinstantiation stays
supported), so there is no propagation audit to test.
"""

import glob
import os
import subprocess
import tempfile
import unittest
from unittest import mock

REPO = os.environ.get("SECURITY_MISC_REPO", "").strip()

## genmkfile ships every source file with a '#<pkg>-shared' suffix that the glob
## absorbs; on an installed system the suffix is stripped.
RELGLOB = "usr/bin/remount-secure*"

## Contains every intended hardening option for every mountpoint the level-3
## policy covers (nosuid, nodev, noexec); extra live options are allowed.
COMPLIANT = "rw,nosuid,nodev,noexec,relatime"
## The exec carve-outs: compliant means nosuid,nodev and NO noexec.
COMPLIANT_EXEC = "rw,nosuid,nodev,relatime"
## None of them -> every audited mountpoint deviates.
NONCOMPLIANT = "rw,relatime"
## Some (nodev) but not all -> a dir wanting nosuid,nodev,noexec must deviate.
PARTIAL = "rw,nodev,relatime"

## A dir the level-3 policy wants fully hardened (nosuid,nodev,noexec), used as a
## representative audited mountpoint in the per-dir assertions.
AUDITED_DIR = "/tmp"

EXEC_DIRS = ("/run/initramfs", "/run/qubes-rpc")
## Every other mountpoint the level-3 policy covers.
POLICY_DIRS = (
    "/boot", "/boot/efi", "/run", "/dev", "/dev/shm", "/proc", "/sys", "/tmp",
    "/var/tmp", "/var/log", "/var/cache", "/var", "/usr", "/home", "/root",
    "/srv", "/media", "/mnt", "/opt", "/etc",
)
## Covered on Qubes only: /home is a bind mount of it.
QUBES_HOME = "/rw/home"


def _resolve_remount_secure():
    ## REMOUNT_SECURE_BIN (an explicit path) wins, matching the shell remount
    ## suites and dist-ai-tests-all's wire; it also lets a canary run point the
    ## suite at a pre-fix revision. Else glob the checkout via SECURITY_MISC_REPO.
    override = os.environ.get("REMOUNT_SECURE_BIN", "").strip()
    if override:
        ## Normalize to absolute: _run_with_stubs passes this as argv[0] to
        ## subprocess.run, so a bare/relative value would trigger a PATH lookup
        ## (silently testing /usr/bin/remount-secure) or resolve the isfile check
        ## against CWD -- not the intended canary binary.
        override = os.path.abspath(override)
        if not os.path.isfile(override):
            raise AssertionError("REMOUNT_SECURE_BIN not a file: %s" % override)
        return override
    if not REPO:
        ## style-ok: allow-skip: --check is a checkout-only feature not yet in a
        ## release; mirrors test_hardening_flags_no_drift's SECURITY_MISC_REPO gate.
        raise unittest.SkipTest("neither REMOUNT_SECURE_BIN nor SECURITY_MISC_REPO set")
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

    def _run_with_mounts_file(self, mounts_file, newroot=None, qubes=False):
        """Run `remount-secure --check 3` against the mount table `mounts_file`.

        NEWROOT is a path prefix for some mountpoints, so a runner-inherited value
        is cleared; `newroot` sets it instead. The Qubes marker is always
        overridden, so the qrexec carve-out is audited only when `qubes` is set,
        on Qubes and non-Qubes hosts alike."""
        env = dict(os.environ)
        env.pop("NEWROOT", None)
        if newroot is not None:
            env["NEWROOT"] = newroot
        env["remount_secure_mounts_file"] = mounts_file
        ## The marker only has to be an existing regular file.
        env["remount_secure_qubes_marker"] = (
            self.remount_secure if qubes else "/nonexistent-qubes-marker-vm")
        return subprocess.run(
            [self.remount_secure, "--check", "3"],
            capture_output=True, text=True, env=env, timeout=30, check=False)

    def _run_check(self, rows, exec_options=COMPLIANT_EXEC, absent=(),
                   newroot=None, qubes=False, qubes_home=COMPLIANT):
        """Audit a table in which every policy mountpoint has one mount per option
        string in `rows` (topmost LAST), the exec carve-outs `exec_options` and
        QUBES_HOME `qubes_home`. Mountpoints in `absent` are left out."""
        table = []
        for options in rows:
            for path in POLICY_DIRS:
                if path in absent:
                    continue
                table.append("none %s%s tmpfs %s 0 0" % (newroot or "", path, options))
        for path in EXEC_DIRS:
            table.append("none %s tmpfs %s 0 0" % (path, exec_options))
        table.append("none %s tmpfs %s 0 0" % (QUBES_HOME, qubes_home))
        with tempfile.NamedTemporaryFile("w", encoding="utf-8") as handle:
            handle.write("\n".join(table) + "\n")
            handle.flush()
            return self._run_with_mounts_file(
                handle.name, newroot=newroot, qubes=qubes)

    def _deviation_lines(self, stdout):
        return [ln for ln in stdout.splitlines() if ln.startswith("DEVIATION:")]

    def test_compliant_options_pass(self) -> None:
        for qubes in (False, True):
            with self.subTest(qubes=qubes):
                result = self._run_check([COMPLIANT], qubes=qubes)
                self.assertNotIn("DEVIATION:", result.stdout)
                self.assertEqual(
                    result.returncode, 0,
                    "compliant options must exit 0:\n%s%s"
                    % (result.stdout, result.stderr))

    def test_noexec_on_exec_carve_outs_flags_only_those(self) -> None:
        result = self._run_check([COMPLIANT], exec_options=COMPLIANT, qubes=True)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        lines = self._deviation_lines(result.stdout)
        self.assertEqual(len(lines), len(EXEC_DIRS), result.stdout)
        for path, line in zip(EXEC_DIRS, lines):
            self.assertIn("'%s' incorrectly mounted with 'noexec'" % path, line)

    def test_qubes_home_without_noexec_is_a_deviation(self) -> None:
        result = self._run_check([COMPLIANT], qubes=True, qubes_home=COMPLIANT_EXEC)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        lines = self._deviation_lines(result.stdout)
        self.assertEqual(len(lines), 1, result.stdout)
        self.assertIn("'%s' missing 'noexec'" % QUBES_HOME, lines[0])

    def test_qubes_home_is_not_audited_elsewhere(self) -> None:
        result = self._run_check([COMPLIANT], qubes_home=NONCOMPLIANT)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn(QUBES_HOME, result.stdout)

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
        ## (topmost) mount -- the mount table lists the effective mount LAST.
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

    def test_not_a_mount_is_deviation(self) -> None:
        result = self._run_check([COMPLIANT], absent=(AUDITED_DIR,))
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("N/A: '%s' no mount found" % AUDITED_DIR, result.stdout)
        lines = self._deviation_lines(result.stdout)
        self.assertEqual(len(lines), 1, result.stdout)
        self.assertIn("'%s' missing 'nosuid,nodev,noexec'" % AUDITED_DIR, lines[0])

    def _check_boot_efi(self, prepare) -> str:
        """Audit a tree without a /boot/efi mount; return the lines about it."""
        with tempfile.TemporaryDirectory() as root:
            for path in POLICY_DIRS:
                if path != "/boot/efi":
                    os.makedirs(root + path, exist_ok=True)
            prepare(root)
            try:
                result = self._run_check(
                    [COMPLIANT], absent=("/boot/efi",), newroot=root)
            finally:
                os.chmod(root + "/boot", 0o700)
        return "\n".join(
            ln for ln in result.stdout.splitlines() if "/boot/efi'" in ln)

    def test_absent_folder_is_not_a_deviation(self) -> None:
        lines = self._check_boot_efi(lambda root: None)
        self.assertIn("folder exists: no", lines)
        self.assertNotIn("DEVIATION:", lines)

    def test_absent_relative_folder_terminates(self) -> None:
        ## A drop-in can set this folder to a path without any slash.
        with mock.patch.dict(
                os.environ, {"remount_secure_initramfs_dir": "nonexistent-folder"}):
            result = self._run_check([COMPLIANT])
        self.assertIn("'nonexistent-folder' folder exists: no", result.stdout)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_relative_folder_below_inaccessible_folder_terminates(self) -> None:
        if os.geteuid() == 0:
            ## style-ok: allow-skip: root can look into every folder
            self.skipTest("root bypasses folder permissions")
        previous = os.getcwd()
        with tempfile.TemporaryDirectory() as folder:
            os.chdir(folder)
            os.chmod(folder, 0o600)
            try:
                with mock.patch.dict(os.environ, {
                        "remount_secure_initramfs_dir": "nonexistent-folder"}):
                    result = self._run_check([COMPLIANT])
            finally:
                os.chmod(folder, 0o700)
                os.chdir(previous)
        self.assertIn("DEVIATION: 'nonexistent-folder'", result.stdout)

    def test_existing_unmounted_folder_is_a_deviation(self) -> None:
        lines = self._check_boot_efi(lambda root: os.mkdir(root + "/boot/efi"))
        self.assertIn("DEVIATION:", lines)

    def test_invisible_folder_is_a_deviation(self) -> None:
        if os.geteuid() == 0:
            ## style-ok: allow-skip: root can look into every folder
            self.skipTest("root bypasses folder permissions")

        def prepare(root):
            os.mkdir(root + "/boot/efi")
            os.chmod(root + "/boot", 0)

        self.assertIn("DEVIATION:", self._check_boot_efi(prepare))

    def test_folder_behind_inaccessible_symlink_is_a_deviation(self) -> None:
        if os.geteuid() == 0:
            ## style-ok: allow-skip: root can look into every folder
            self.skipTest("root bypasses folder permissions")
        with tempfile.TemporaryDirectory() as root:
            os.makedirs(root + "/hidden/base/efi")
            os.symlink(root + "/hidden/base", root + "/boot")
            os.chmod(root + "/hidden", 0)
            try:
                result = self._run_check(
                    [COMPLIANT], absent=("/boot/efi",), newroot=root)
            finally:
                os.chmod(root + "/hidden", 0o700)
        self.assertIn("DEVIATION: '%s/boot/efi'" % root, result.stdout)

    def test_mount_table_without_content_fails_closed(self) -> None:
        ## /tmp exists on every system, so it must be reported.
        with tempfile.TemporaryDirectory() as folder:
            for mounts_file in ("/dev/null", folder):
                with self.subTest(mounts_file=mounts_file):
                    result = self._run_with_mounts_file(mounts_file)
                    self.assertEqual(result.returncode, 1, result.stdout)
                    self.assertIn("DEVIATION: '/tmp'", result.stdout)

    def test_unreadable_mount_table_fails_closed(self) -> None:
        ## Nonexistent rather than mode 000: root passes any mode check.
        missing = "/nonexistent-mount-table"
        result = self._run_with_mounts_file(missing)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("ERROR: Cannot check", result.stderr)
        self.assertIn(missing, result.stderr)
        self.assertEqual(self._deviation_lines(result.stdout), [])
        self.assertNotIn("unbound variable", result.stderr)

    def test_present_untraversable_mount_is_audited_not_na(self) -> None:
        ## A PRESENT but non-compliant mount whose directory the auditor cannot stat
        ## (absent on disk here; a 0700 parent on a real non-root --check) must
        ## still be flagged. NEWROOT prefixes /boot and /boot/efi into an EMPTY
        ## tree; assert only on those lines.
        with tempfile.TemporaryDirectory() as empty_root:
            result = self._run_check([NONCOMPLIANT], newroot=empty_root)
            boot_prefix = "%s/boot" % empty_root
            boot_lines = [ln for ln in result.stdout.splitlines() if boot_prefix in ln]
        self.assertTrue(
            boot_lines,
            "expected audit lines for the prefixed /boot(/efi):\n%s" % result.stdout)
        self.assertTrue(
            all("N/A:" not in ln for ln in boot_lines),
            "present-but-untraversable mount must NOT be a false N/A:\n%s"
            % "\n".join(boot_lines))
        self.assertTrue(
            any(ln.startswith("DEVIATION:") and "missing" in ln for ln in boot_lines),
            "a non-compliant mount must deviate even when its dir cannot be stat'd:\n%s"
            % "\n".join(boot_lines))
        self.assertEqual(
            result.returncode, 1,
            "a flagged bad mount must exit 1 (fail closed):\n%s%s"
            % (result.stdout, result.stderr))


if __name__ == '__main__':
    unittest.main()
