#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Regression: the privileged suspend markers must live in a root-only directory,
never in the daemon-writable /run/sdwdate.

suspend-pre / suspend-post run as root and consume the two restart markers
(sdwdate_was_running.status, tor_was_running.status). When those markers lived
under /run/sdwdate -- a directory writable by the unprivileged sdwdate daemon --
a compromised daemon could pre-create a symlink there so root's marker write
followed it out of the sandbox, or forge/suppress the markers to steer the
root-run restart logic.

The fix (org-ai-assisted/sdwdate PR #17):
  * tmpfiles provisions /run/sdwdate-suspend as a 0700 root:root directory,
  * both scripts read/write the markers only under that directory,
  * suspend-pre creates each marker with O_EXCL + O_NOFOLLOW so a planted
    symlink or pre-existing entry cannot be followed.

Static assertions over the shipped files (SDWDATE_REPO -> that checkout, else
the installed copy). No root, no suspend cycle: a regression is a source edit,
which is exactly what this catches.
"""

import os
import re
import unittest

MARKERS = ("sdwdate_was_running.status", "tor_was_running.status")
SUSPEND_DIR = "/run/sdwdate-suspend"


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


class SuspendMarkerIsolationTest(unittest.TestCase):
    def test_tmpfiles_provisions_root_only_suspend_dir(self) -> None:
        text = _read("usr/lib/tmpfiles.d/sdwdate.conf")
        pattern = re.compile(
            r"^d\s+/run/sdwdate-suspend\s+0700\s+root\s+root\b", re.MULTILINE)
        self.assertTrue(
            pattern.search(text),
            "tmpfiles.d/sdwdate.conf must provision %s as 0700 root:root; the "
            "daemon must not be able to write there" % SUSPEND_DIR)

    def test_scripts_use_the_root_only_dir(self) -> None:
        for name in ("suspend-pre", "suspend-post"):
            text = _read(os.path.join("usr/libexec/sdwdate", name))
            self.assertIn(
                "suspend_state_dir=%s" % SUSPEND_DIR, text,
                "%s must anchor the markers in %s" % (name, SUSPEND_DIR))

    def test_markers_never_under_daemon_writable_dir(self) -> None:
        ## The exact old location. /run/sdwdate-suspend/<marker> does not match
        ## this (it is /run/sdwdate-<...>), so only a true regression trips it.
        for name in ("suspend-pre", "suspend-post"):
            text = _read(os.path.join("usr/libexec/sdwdate", name))
            for marker in MARKERS:
                self.assertNotIn(
                    "/run/sdwdate/%s" % marker, text,
                    "%s still references the daemon-writable /run/sdwdate/%s"
                    % (name, marker))

    def test_markers_still_handled(self) -> None:
        ## Guard against a vacuous pass: the restart logic must still name both
        ## markers (just under the root-only dir now).
        pre = _read("usr/libexec/sdwdate/suspend-pre")
        post = _read("usr/libexec/sdwdate/suspend-post")
        for marker in MARKERS:
            self.assertIn(marker, pre, "suspend-pre dropped %s" % marker)
            self.assertIn(marker, post, "suspend-post dropped %s" % marker)

    def test_suspend_pre_creates_markers_no_follow_exclusive(self) -> None:
        text = _read("usr/libexec/sdwdate/suspend-pre")
        for flag in ("O_EXCL", "O_NOFOLLOW"):
            self.assertIn(
                flag, text,
                "suspend-pre must create markers with %s so a planted symlink "
                "or pre-existing entry is refused, not followed" % flag)


if __name__ == "__main__":
    unittest.main()
