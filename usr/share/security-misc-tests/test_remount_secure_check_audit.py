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
rows and exit code are controlled per scenario, so the audit's handling of the
kernel mount table is tested hermetically (no root, no dependence on which host
paths happen to be real mounts).

audit_mount_options reads the mount table via `findmnt --mountpoint <path>`,
which consults world-readable /proc/self/mountinfo ONLY -- no test -d, no
mountpoint(1), so it needs no directory traversal. findmnt's exit status is
BINARY for its OWN outcome (0 = printed a match, 1 = ran-but-nothing OR an
internal error; findmnt(8) EXIT STATUS), so rc 1 cannot separate "not a mount"
from a read error -- but findmnt is SILENT on a no-match and prints a diagnostic
to stderr on an error, which settles it. No pipe to 'tail' (its output row is
taken by parameter expansion): under 'set -o pipefail' a tail failure would mask
findmnt's own rc and fail the audit OPEN. Decision:
- non-empty output            -> the path IS a mount; compare options (top row).
- rc 0/1, empty, no stderr     -> absent OR not a mount -> nothing to audit -> N/A.
- rc >= 2 (findmnt missing/crashed) -> audit BROKEN -> fail CLOSED.
- rc != 0 WITH stderr diagnostic (e.g. mountinfo unreadable) -> fail CLOSED.

CANARY: a non-compliant option set MUST make --check go red (exit 1 plus a
DEVIATION line). Covered so a weakened audit cannot pass:
- FULL compliance -> exit 0.
- NO / PARTIAL compliance -> deviation (the matcher needs ALL options, not any).
- STACKED mounts -> the EFFECTIVE (topmost) mount is findmnt's LAST row; a secure
  shadowed lower row must NOT mask an insecure effective mount.
- not a mount (empty findmnt output WITH its real rc-1 no-match exit) -> N/A,
  never a deviation. Guards TWO regressions: the original absent-/boot/efi
  mis-flag, AND the rc-driven audit that counted every non-mount (findmnt rc 1)
  as a DEVIATION -- false on any BIOS host (no /boot/efi) or absent
  /run/user/<uid>.
- PRESENT mount under an UNTRAVERSABLE parent -> still audited via mountinfo, NOT
  a false N/A. Guards the fail-OPEN regression: a non-root --check of /boot/efi
  (under this package's own 0700 /boot) must not silently pass a bad mount.
- findmnt FAILURE TO RUN (rc >= 2: missing / not-executable / crash) -> fail
  CLOSED (deviation + nonzero exit), never a silent all-N/A pass. Guards against
  a '|| true' that swallows the rc and turns a broken audit into a clean exit.
- findmnt READ ERROR (rc 1 WITH a stderr diagnostic, e.g. /proc/self/mountinfo
  unreadable) -> fail CLOSED, not mistaken for a no-match N/A. Guards against an
  rc-only guard that reads every empty rc-1 as "not a mount".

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

## A dir the level-3 policy wants fully hardened (nosuid,nodev,noexec), used as a
## representative audited mountpoint in the per-dir assertions.
AUDITED_DIR = "/tmp"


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

    def _run_with_stubs(self, findmnt_body, newroot=None):
        """Run `remount-secure --check 3` with a stub `findmnt` (body `findmnt_body`)
        on PATH.

        NEWROOT is cleared by default: remount-secure uses it as a path prefix, so a
        runner-inherited NEWROOT would turn the audited '/tmp' into '${NEWROOT}/tmp'
        and break the per-mountpoint assertions. `newroot` (a path) sets it instead,
        used by the fail-open regression to prefix /boot(/efi) into an empty tree.

        remount_secure_qubes_marker is pointed at a nonexistent path: _run_qubes_rpc
        only audits when the Qubes marker file exists, and this suite exercises the
        generic option policy, not the Qubes qrexec exec carve-out -- so keep it
        inert, deterministically, on Qubes and non-Qubes alike."""
        with tempfile.TemporaryDirectory() as stub_dir:
            findmnt = os.path.join(stub_dir, "findmnt")
            with open(findmnt, "w", encoding="utf-8") as handle:
                handle.write("#!/bin/bash\n%s" % findmnt_body)
            ## 0o700 (not 0o755): owner-executable only keeps the Bandit B103 gate quiet.
            os.chmod(findmnt, 0o700)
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

    def _run_check(self, rows, findmnt_rc=0, newroot=None):
        """Drive the audit with a stub findmnt that prints each option string in
        `rows` (one line per stacked mount, topmost LAST) then exits findmnt_rc.

        An empty `rows` models 'not a mount' (findmnt prints nothing); the code
        must then report N/A.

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
        return self._run_with_stubs(body, newroot=newroot)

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

    def test_not_a_mount_is_na_not_deviation(self) -> None:
        ## findmnt prints nothing AND exits 1 (its REAL no-match status) when the
        ## path is absent or not a mount -> nothing to audit -> N/A, never a
        ## deviation. CANARY: on the rc-driven audit (any non-zero findmnt rc ->
        ## DEVIATION) this went red on every non-mount; the output-authoritative
        ## audit reports N/A. Guards the original absent-/boot/efi mis-flag too.
        result = self._run_check([], findmnt_rc=1)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("N/A:", result.stdout)
        self.assertNotIn("DEVIATION:", result.stdout)

    def test_findmnt_read_error_fails_closed(self) -> None:
        ## findmnt rc 1 is AMBIGUOUS: a genuine no-match AND an internal read
        ## error (e.g. /proc/self/mountinfo unreadable) both exit 1 with empty
        ## stdout. findmnt is SILENT on a no-match but prints a diagnostic to
        ## stderr on an error, so a non-zero rc WITH stderr must fail CLOSED, not
        ## be mistaken for 'not a mount' N/A. CANARY against an rc-only guard that
        ## reads every rc-1 (empty stdout) as N/A regardless of stderr.
        body = (
            'case "$*" in\n'
            '   */run/initramfs*)\n'
            '      printf \'%s\\n\' "rw,nosuid,nodev,relatime"\n'
            '      exit 0\n'
            '      ;;\n'
            'esac\n'
            'echo "findmnt: cannot read /proc/self/mountinfo: Permission denied" >&2\n'
            'exit 1\n'
        )
        result = self._run_with_stubs(body)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        ## Match the stable "findmnt" token, not the exact message: the audit's
        ## error wording lives in remount-secure (another repo), so asserting its
        ## full phrasing here couples the two across a cross-repo version skew. A
        ## mount-table-error deviation names findmnt; an option deviation says
        ## "missing", so this stays specific.
        self.assertTrue(
            any("findmnt" in ln for ln in self._deviation_lines(result.stdout)),
            result.stdout)

    def test_findmnt_exec_failure_fails_closed(self) -> None:
        ## A findmnt that cannot RUN (missing / not-executable = 127/126, or a
        ## crash/signal > 128) returns rc >= 2 -- distinct from findmnt's rc-1
        ## no-match -- so the audit must fail CLOSED, never pass every mount as a
        ## silent N/A. CANARY against a fail-OPEN '|| true' that swallows the rc.
        result = self._run_check([], findmnt_rc=127)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        ## Stable "findmnt" token, not the exact message (cross-repo wording skew).
        self.assertTrue(
            any("findmnt" in ln for ln in self._deviation_lines(result.stdout)),
            result.stdout)

    def test_present_untraversable_mount_is_audited_not_na(self) -> None:
        ## Fail-OPEN regression (rework): a PRESENT but non-compliant mount whose
        ## directory the auditor cannot stat (absent-on-disk here; a 0700 parent on a
        ## real non-root --check) must STILL be audited via world-readable mountinfo
        ## and flagged -- never a false N/A.
        ##
        ## NEWROOT prefixes /boot and /boot/efi into an EMPTY tree, so test -d / stat
        ## on them fails, yet the stub findmnt reports a NON-COMPLIANT mount for every
        ## path. The findmnt-table authority must report DEVIATION for the prefixed
        ## /boot(/efi); the pre-fix test -d guard instead returned N/A and exit 0 --
        ## a silent pass of a bad mount. (Non-prefixed dirs also deviate here; assert
        ## ONLY on the prefixed /boot(/efi) lines.)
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
