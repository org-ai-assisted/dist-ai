#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
'remount-secure --check' (audit) must not write.

The audit path is read-only by contract: systemcheck runs it, possibly as root,
and may run it while '/run' is read-only. A regression that creates the
'/run/remount-secure' status directory during --check aborts the audit under
'errexit'. This drives the REAL remount-secure with --check and asserts the audit
runs to completion (its markers are printed) while creating nothing under the
status dir.

Exercised inside a mapped-root user namespace ('unshare --map-root-user'): 'id -u'
is 0 so the script takes its root branch, while writes outside the temp dir stay
unprivileged. On the pre-fix code the 'init' mkdir targets the real
'/run/remount-secure', which the mapped-root user cannot create, so the script
aborts before any audit marker -- the regression this guards.

Unprivileged user namespaces are REQUIRED; see the 'userns' marker note below.
"""

import os
import subprocess
import tempfile
import unittest

import pytest

## Runs only in the dedicated bare-runner userns CI lane (pytest -m userns): the
## hardened dist-ai container runs the suite unprivileged (uid != 0) and the GHA
## host's apparmor_restrict_unprivileged_userns LSM blocks unprivileged user
## namespaces, which the container cannot clear (the sysctl is a host knob,
## read-only from inside). The bare lane relaxes it and runs this test.
pytestmark = pytest.mark.userns


def _remount_secure_bin() -> str:
    explicit = os.environ.get("REMOUNT_SECURE_BIN")
    if explicit:
        return explicit
    repo = os.environ.get("SECURITY_MISC_REPO", "")
    return os.path.join(repo, "usr", "bin", "remount-secure#security-misc-shared")


def _userns_available() -> "subprocess.CompletedProcess[str]":
    return subprocess.run(
        ["unshare", "--map-root-user", "--", "true"],
        capture_output=True, text=True, check=False)


class RemountCheckNoWriteTest(unittest.TestCase):
    def setUp(self) -> None:
        self.rs_bin = _remount_secure_bin()
        ## The checkout the lane wires via SECURITY_MISC_REPO. Missing it in the
        ## dedicated userns lane (which promised it) is a wiring regression -> fail
        ## loud; elsewhere (unset) it is a different lane's concern -> skip.
        if not os.path.isfile(self.rs_bin):
            msg = "remount-secure not found at %r (set SECURITY_MISC_REPO)." % self.rs_bin
            if os.environ.get("DIST_AI_USERNS_LANE") == "1":
                self.fail(msg + " DIST_AI_USERNS_LANE=1 but the checkout is unwired.")
            self.skipTest(msg)
        probe = _userns_available()
        if probe.returncode != 0:
            msg = ("unprivileged user namespaces unavailable (unshare rc=%d): %s"
                   % (probe.returncode, probe.stderr.strip()))
            if os.environ.get("DIST_AI_USERNS_LANE") == "1":
                self.fail(msg + "\nDIST_AI_USERNS_LANE=1 but userns still blocked: "
                          "the lane's sysctl step regressed.")
            self.skipTest(msg + "\nexercised in the bare-runner userns CI lane.")
        self._tmp = tempfile.TemporaryDirectory(prefix="rs-check-no-write.")
        self.addCleanup(self._tmp.cleanup)
        ## Status dir path INSIDE the temp dir, not yet created: a write to it is
        ## the regression this test catches.
        self.run_dir = os.path.join(self._tmp.name, "run-remount-secure")

    def _run_check(self, extra_env: "dict[str, str]",
                   *check_args: str) -> "tuple[str, int]":
        env = {"remount_secure_runtime_dir": self.run_dir, **extra_env}
        cmd = ["unshare", "--map-root-user", "--", "env"]
        cmd += ["%s=%s" % (k, v) for k, v in env.items()]
        cmd += ["bash", "--", self.rs_bin, "--check", *check_args]
        result = subprocess.run(cmd, capture_output=True, text=True,
                                timeout=120, check=False)
        return result.stdout + result.stderr, result.returncode

    def _assert_audit_ran_no_write(self, desc: str, out: str, rc: int) -> None:
        for needle in ("INFO: --check (audit only)", "INFO: level 3/3"):
            self.assertIn(
                needle, out,
                "%s: expected audit to run and emit %r (pre-fix code aborts in "
                "init before this).\noutput:\n%s" % (desc, needle, out))
        self.assertFalse(
            os.path.exists(self.run_dir),
            "%s: --check created the status dir %r -- audit must not write."
            % (desc, self.run_dir))
        self._assert_audit_completed(desc, out, rc)

    def _assert_audit_completed(self, desc: str, out: str, rc: int) -> None:
        ## end() is the sole final step of a completed audit: it prints
        ## '$0: INFO: END' then exits, with no EXIT trap and nothing after. So the
        ## line is present iff the audit ran to completion; a write on the --check
        ## path that aborts under errexit AFTER the earlier markers never reaches
        ## end(). Match it as a WHOLE OUTPUT LINE (membership in out.splitlines(),
        ## $0 is the invoked rs_bin) -- a substring test would let a truncated/extended
        ## line like '<rs_bin>: INFO: END-not-complete' false-pass as completion.
        end_line = "%s: INFO: END" % self.rs_bin
        self.assertIn(
            end_line, out.splitlines(),
            "%s: audit did not reach end() (no whole-line %r) -- a write on the "
            "--check path aborted the run after the markers.\noutput:\n%s"
            % (desc, end_line, out))
        ## A completed --check yields only an audit VERDICT: 0 (compliant) or 1
        ## (deviation found). Any other status is an error/abort on the audit path,
        ## never a valid no-write audit -- so assert membership, not rc == 0 (which
        ## would false-fail the legitimate deviation exit on a non-compliant host).
        ## The 0-vs-1 verdict itself is test_remount_secure_check_audit.py's job.
        self.assertIn(
            rc, (0, 1),
            "%s: --check exited %d -- a completed audit exits 0 or 1; any other "
            "status is an error on the audit path.\noutput:\n%s"
            % (desc, rc, out))

    def test_explicit_check_level_3(self) -> None:
        ## --check with an explicit level 3, as (mapped) root.
        out, rc = self._run_check({}, "3")
        self._assert_audit_ran_no_write("explicit --check 3", out, rc)

    def test_bare_check_resolves_default_level(self) -> None:
        ## --check with no explicit level resolves the configured default (level 3,
        ## no drop-in). HELPER_SCRIPTS_PATH points nowhere so the drop-in read is
        ## hermetic. Still no write on the audit path.
        out, rc = self._run_check(
            {"HELPER_SCRIPTS_PATH": "/nonexistent",
             "remount_secure_cmdline_file": "/dev/null"})
        self._assert_audit_ran_no_write("bare --check", out, rc)

    def test_check_under_unwritable_runtime_dir(self) -> None:
        ## The audit contract is "runs while /run is read-only." Point the runtime
        ## dir under the real-root-owned /run, which the --map-root-user process
        ## CANNOT create into (its owner uid is outside the mapping -- the same
        ## reason the pre-fix hardcoded /run/remount-secure aborted). A correct
        ## audit never writes, so --check still runs to completion; ANY write
        ## attempt (create, OR create-then-delete) aborts before the markers. This
        ## catches the create-and-delete shape the writable-temp exists() check in
        ## the two tests above would miss.
        unwritable = "/run/remount-secure-check-test-%d" % os.getpid()
        out, rc = self._run_check(
            {"remount_secure_runtime_dir": unwritable}, "3")
        for needle in ("INFO: --check (audit only)", "INFO: level 3/3"):
            self.assertIn(
                needle, out,
                "audit did not complete with an unwritable runtime dir %r -- a "
                "write on the --check path breaks the read-only-/run contract.\n"
                "output:\n%s" % (unwritable, out))
        ## A write-then-delete after the markers leaves no dir to detect but still
        ## aborts before end(); the END marker is the completion signal that shape
        ## cannot fake (independent of the deviation exit code).
        self._assert_audit_completed("unwritable runtime dir", out, rc)


class EndMarkerWholeLineTest(unittest.TestCase):
    """_assert_audit_completed matches the END marker as a WHOLE LINE, not a substring.

    Drives the REAL _assert_audit_completed with crafted output, bypassing the userns/checkout
    gating of setUp (the method is constructed directly, never run via the test runner, so setUp
    is not invoked). CANARY: the pre-fix substring check accepts a truncated
    '<rs_bin>: INFO: END-not-complete' line, so test_truncated_end_marker_rejected sees NO
    AssertionError and fails there.
    """

    rs_bin = "/probe/remount-secure"

    def _completer(self) -> "RemountCheckNoWriteTest":
        ## A RemountCheckNoWriteTest bound to the method under test, with rs_bin set directly.
        ## Constructed here (not collected), so its setUp never runs.
        inst = RemountCheckNoWriteTest("_assert_audit_completed")
        inst.rs_bin = self.rs_bin
        return inst

    def test_truncated_end_marker_rejected(self) -> None:
        out = "%s: INFO: level 3/3\n%s: INFO: END-not-complete\n" % (self.rs_bin, self.rs_bin)
        with self.assertRaises(AssertionError):
            self._completer()._assert_audit_completed("truncated END decoy", out, 0)

    def test_exact_end_marker_accepted(self) -> None:
        out = "%s: INFO: level 3/3\n%s: INFO: END\ntrailing noise\n" % (self.rs_bin, self.rs_bin)
        ## A genuine whole-line END marker must NOT raise.
        self._completer()._assert_audit_completed("real END", out, 0)


if __name__ == "__main__":
    unittest.main()
