#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Regression: the privileged suspend markers must live in a root-only directory
and be created so a symlink cannot be followed, never in the daemon-writable
/run/sdwdate with a plain touch.

suspend-pre / suspend-post run as root and consume the two restart markers
(sdwdate_was_running.status, tor_was_running.status). When those markers lived
under /run/sdwdate -- a directory writable by the unprivileged sdwdate daemon --
a compromised daemon could pre-create a symlink there so root's marker write
followed it out of the sandbox, or forge/suppress the markers to steer the
root-run restart logic.

The fix (org-ai-assisted/sdwdate PR #17):
  * tmpfiles provisions /run/sdwdate-suspend as a 0700 root:root directory,
  * both scripts bind every marker path to that directory via one
    suspend_state_dir assignment,
  * suspend-pre creates each marker with O_EXCL + O_NOFOLLOW.

The O_EXCL/O_NOFOLLOW guarantee is checked BEHAVIORALLY: the real creation
program embedded in suspend-pre is executed against a fresh path, a pre-existing
file and a symlink, so a dropped flag (even one left in a comment) fails. The
directory-binding checks read the shipped scripts (SDWDATE_REPO -> that
checkout, else installed); whole-line AND inline '#' comments are stripped so a
commented-out reassignment cannot hide the effective path. A full suspend cycle
needs root + systemd, so it is out of scope for this headless unit suite.
"""

import os
import re
import subprocess
import sys
import tempfile
import unittest

MARKERS = ("sdwdate_was_running.status", "tor_was_running.status")
SUSPEND_DIR = "/run/sdwdate-suspend"
## Conservative: drop a whole-line comment, and cut an inline comment at the
## first whitespace-'#'. Over-stripping a '#' inside a quoted string can only
## cause a false FAILURE (safe for a security gate), never a false pass; these
## scripts carry no such '#'.
_INLINE_COMMENT = re.compile(r"\s#.*$")


def _path(rel: str) -> str:
    repo = os.environ.get("SDWDATE_REPO", "").strip()
    return os.path.join(repo if repo else "/", rel)


def _read(rel: str) -> str:
    ## A shipped script that is absent is an environment bug, not an optional
    ## target: fail loudly (AssertionError -> test failure), never skip.
    path = _path(rel)
    if not os.path.exists(path):
        raise AssertionError(
            "%s not found -- install sdwdate or set SDWDATE_REPO" % path)
    with open(path, "r", encoding="ascii") as handle:
        return handle.read()


def _code_lines(text: str):
    out = []
    for line in text.splitlines():
        if line.strip().startswith("#"):
            continue
        out.append(_INLINE_COMMENT.sub("", line))
    return out


def _code(rel: str) -> str:
    return "\n".join(_code_lines(_read(rel)))


class SuspendMarkerIsolationTest(unittest.TestCase):
    def test_tmpfiles_provisions_root_only_suspend_dir(self) -> None:
        lines = _code_lines(_read("usr/lib/tmpfiles.d/sdwdate.conf"))
        pattern = re.compile(
            r"^d\s+/run/sdwdate-suspend\s+0700\s+root\s+root\b")
        self.assertTrue(
            any(pattern.match(ln.strip()) for ln in lines),
            "tmpfiles.d/sdwdate.conf must provision %s as 0700 root:root; the "
            "daemon must not be able to write there" % SUSPEND_DIR)

    def test_state_dir_bound_only_to_root_only_dir(self) -> None:
        ## Every suspend_state_dir assignment (comments stripped, so a trailing
        ## '# fallback' reassignment is counted) must be the root-only dir.
        assign = re.compile(r"""^\s*suspend_state_dir=(['"]?)(\S*)\1\s*$""")
        for name in ("suspend-pre", "suspend-post"):
            rhs = [m.group(2) for m in
                   (assign.match(ln) for ln in _code(
                       os.path.join("usr/libexec/sdwdate", name)).splitlines())
                   if m]
            self.assertTrue(
                rhs, "%s must assign suspend_state_dir" % name)
            self.assertTrue(
                all(value == SUSPEND_DIR for value in rhs),
                "%s must bind suspend_state_dir only to %s (got %r)"
                % (name, SUSPEND_DIR, rhs))

    def test_markers_consumed_through_state_dir(self) -> None:
        for name in ("suspend-pre", "suspend-post"):
            code = _code(os.path.join("usr/libexec/sdwdate", name))
            for marker in MARKERS:
                self.assertIn(
                    "${suspend_state_dir}/%s" % marker, code,
                    "%s must reference %s through ${suspend_state_dir}"
                    % (name, marker))
                self.assertNotIn(
                    "/run/sdwdate/%s" % marker, code,
                    "%s still references the daemon-writable /run/sdwdate/%s"
                    % (name, marker))

    def test_os_open_call_declares_both_flags(self) -> None:
        ## O_EXCL alone already refuses a symlink or an existing file, so the
        ## behavioral checks cannot isolate O_NOFOLLOW removal. Require BOTH
        ## flags in the real os.open() argument text (inline comments stripped,
        ## so a flag surviving only in a comment does not count) -- this is what
        ## detects dropping either flag by itself.
        code = _code("usr/libexec/sdwdate/suspend-pre")
        match = re.search(r"os\.open\((?P<args>.*?)\)", code, re.DOTALL)
        self.assertIsNotNone(
            match, "suspend-pre must create markers via os.open()")
        args = match.group("args")
        for flag in ("O_EXCL", "O_NOFOLLOW"):
            self.assertIn(
                flag, args,
                "suspend-pre os.open() must pass %s (removing it alone must "
                "fail this test)" % flag)


class SuspendMarkerCreationBehaviorTest(unittest.TestCase):
    """Run the REAL creation program; prove O_EXCL + O_NOFOLLOW semantics."""

    @classmethod
    def setUpClass(cls) -> None:
        text = _read("usr/libexec/sdwdate/suspend-pre")
        ## The single-quoted python program suspend-pre runs to create a marker.
        match = re.search(
            r"python3\s+-c\s*\\?\s*'(?P<prog>[^']*os\.open[^']*)'", text,
            re.DOTALL)
        if match is None:
            raise AssertionError(
                "suspend-pre must create markers via a python3 -c os.open() "
                "program (none found)")
        cls.prog = match.group("prog")

    def _run(self, target: str) -> int:
        return subprocess.run(
            [sys.executable, "-c", self.prog, target],
            capture_output=True, check=False).returncode

    def test_fresh_path_created_as_regular_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            marker = os.path.join(tmp, "m.status")
            self.assertEqual(self._run(marker), 0, "fresh marker must create")
            self.assertTrue(os.path.isfile(marker) and
                            not os.path.islink(marker))

    def test_pre_existing_file_refused_exclusive(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            marker = os.path.join(tmp, "m.status")
            open(marker, "w", encoding="ascii").close()
            self.assertNotEqual(
                self._run(marker), 0,
                "O_EXCL must refuse a pre-existing marker")

    def test_symlink_refused_no_follow(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            outside = os.path.join(tmp, "outside")
            marker = os.path.join(tmp, "m.status")
            os.symlink(outside, marker)
            self.assertNotEqual(
                self._run(marker), 0,
                "O_NOFOLLOW must refuse a symlinked marker")
            self.assertFalse(
                os.path.exists(outside),
                "the symlink target must not be created through the marker")


if __name__ == "__main__":
    unittest.main()
