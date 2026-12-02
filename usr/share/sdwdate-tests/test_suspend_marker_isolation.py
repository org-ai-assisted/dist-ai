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
  * both scripts bind every marker path to that directory via one
    suspend_state_dir assignment,
  * suspend-pre creates each marker with O_EXCL + O_NOFOLLOW so a planted
    symlink or pre-existing entry is refused, not followed.

A full suspend/resume cycle needs root + systemd, so these assertions read the
shipped scripts (SDWDATE_REPO -> that checkout, else the installed copy). To
stay robust against the vacuous-pass traps (a forbidden path or a dropped flag
surviving only in a comment, or suspend_state_dir reassigned to /run/sdwdate),
comments are stripped first and the checks bind to the EFFECTIVE assignment and
the actual os.open() call, not to a bare name appearing anywhere.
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


def _code_lines(text: str):
    """Script lines with whole-line '#' comments dropped (keeps shebang off)."""
    out = []
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("#"):
            continue
        out.append(line)
    return out


def _script(name: str):
    text = _read(os.path.join("usr/libexec/sdwdate", name))
    return text, _code_lines(text)


class SuspendMarkerIsolationTest(unittest.TestCase):
    def test_tmpfiles_provisions_root_only_suspend_dir(self) -> None:
        lines = _code_lines(_read("usr/lib/tmpfiles.d/sdwdate.conf"))
        pattern = re.compile(
            r"^d\s+/run/sdwdate-suspend\s+0700\s+root\s+root\b")
        self.assertTrue(
            any(pattern.match(ln.strip()) for ln in lines),
            "tmpfiles.d/sdwdate.conf must provision %s as 0700 root:root; the "
            "daemon must not be able to write there" % SUSPEND_DIR)

    def test_state_dir_bound_once_to_root_only_dir(self) -> None:
        ## Exactly one suspend_state_dir assignment per script, and it must be
        ## the root-only dir -- so a later reassignment to /run/sdwdate cannot
        ## hide behind a retained first assignment.
        assign = re.compile(r"""^\s*suspend_state_dir=(['"]?)(\S*?)\1\s*$""")
        for name in ("suspend-pre", "suspend-post"):
            _text, lines = _script(name)
            rhs = [m.group(2) for m in (assign.match(ln) for ln in lines) if m]
            self.assertEqual(
                len(rhs), 1,
                "%s must assign suspend_state_dir exactly once (got %r)"
                % (name, rhs))
            self.assertEqual(
                rhs[0], SUSPEND_DIR,
                "%s must bind suspend_state_dir to %s (got %r)"
                % (name, SUSPEND_DIR, rhs[0]))

    def test_markers_consumed_through_state_dir(self) -> None:
        ## Positive binding: every marker is referenced via the variable, and
        ## the daemon-writable literal path never appears in code.
        for name in ("suspend-pre", "suspend-post"):
            _text, lines = _script(name)
            code = "\n".join(lines)
            for marker in MARKERS:
                self.assertIn(
                    "${suspend_state_dir}/%s" % marker, code,
                    "%s must reference %s through ${suspend_state_dir}"
                    % (name, marker))
                self.assertNotIn(
                    "/run/sdwdate/%s" % marker, code,
                    "%s still references the daemon-writable /run/sdwdate/%s"
                    % (name, marker))

    def test_suspend_pre_creates_markers_no_follow_exclusive(self) -> None:
        ## Bind to the actual os.open() call, not to a flag name sitting in a
        ## comment. The creation runs a python3 one-liner embedded in the
        ## script; grab the os.open(...) argument text and require both flags.
        _text, lines = _script("suspend-pre")
        code = "\n".join(lines)
        match = re.search(r"os\.open\((?P<args>.*?)\)", code, re.DOTALL)
        self.assertIsNotNone(
            match, "suspend-pre must create markers via os.open()")
        args = match.group("args")
        for flag in ("O_EXCL", "O_NOFOLLOW"):
            self.assertIn(
                flag, args,
                "suspend-pre os.open() must pass %s so a planted symlink or "
                "pre-existing entry is refused, not followed" % flag)

    def test_markers_still_handled(self) -> None:
        ## Guard against a vacuous pass: the restart logic must still name both
        ## markers (creation in pre, consumption in post).
        pre = "\n".join(_script("suspend-pre")[1])
        post = "\n".join(_script("suspend-post")[1])
        for marker in MARKERS:
            self.assertIn(marker, pre, "suspend-pre dropped %s" % marker)
            self.assertIn(marker, post, "suspend-post dropped %s" % marker)


if __name__ == "__main__":
    unittest.main()
