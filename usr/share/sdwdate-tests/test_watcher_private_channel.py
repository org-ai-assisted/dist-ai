#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Regression: the anondate-set watcher must carry inotify events over a
process-private channel, never a shared FIFO on a predictable path.

The watcher relays /run/sdwdate create events to anondate-set so time recovery
runs. It used to pipe inotifywait through a named FIFO created via
mktemp + mkfifo. Any local user who guessed/raced that pathname could open the
FIFO and steal events, starving the watcher's reader and stalling time
recovery.

The fix (org-ai-assisted/sdwdate PR #18) replaces the FIFO with a bash coproc:
an anonymous pipe owned by the shell, read through its file descriptor. There
is no pathname for another user to open.

A full inotify create -> anondate-set run needs root and the /run/sdwdate owner
setup, so it is out of scope for this headless unit suite. These assertions read
the shipped script (SDWDATE_REPO -> that checkout, else installed): comments
(whole-line and inline) are stripped, and the reader check is anchored to the
`done <&` of the loop and bound to the coproc's own captured fd -- so neither a
bare `<&0` nor a stray redirection of the fd elsewhere satisfies it.
"""

import os
import re
import unittest

WATCHER_REL = "usr/libexec/sdwdate/sdwdate-start-anondate-set-file-watcher"
_INLINE_COMMENT = re.compile(r"\s#.*$")


def _read_watcher() -> str:
    repo = os.environ.get("SDWDATE_REPO", "").strip()
    path = os.path.join(repo if repo else "/", WATCHER_REL)
    if not os.path.exists(path):
        raise AssertionError(
            "%s not found -- install sdwdate or set SDWDATE_REPO" % path)
    with open(path, "r", encoding="ascii") as handle:
        text = handle.read()
    lines = []
    for line in text.splitlines():
        if line.strip().startswith("#"):
            continue
        lines.append(_INLINE_COMMENT.sub("", line))
    return "\n".join(lines)


class WatcherPrivateChannelTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.code = _read_watcher()

    def test_no_named_fifo(self) -> None:
        self.assertNotIn(
            "mkfifo", self.code,
            "watcher must not create a named FIFO -- a predictable pathname "
            "lets a local user open the channel and steal events")

    def test_no_temp_path_channel(self) -> None:
        self.assertNotIn(
            "mktemp", self.code,
            "watcher must not source its event channel from a temp pathname")

    def test_uses_private_coproc(self) -> None:
        self.assertTrue(
            re.search(r"\bcoproc\s+\w+", self.code),
            "watcher must relay events over a named private coproc pipe")

    def test_reader_loop_consumes_coproc_fd(self) -> None:
        ## The coproc fd is captured from the coproc array, and the reader LOOP
        ## (done <&) redirects from THAT fd variable -- not an arbitrary
        ## descriptor and not some unrelated command using the fd.
        fd_assign = re.search(r"(\w+)=\"?\$\{(\w+)\[0\]\}", self.code)
        self.assertIsNotNone(
            fd_assign,
            "watcher must capture the coproc read fd from ${<coproc>[0]}")
        fd_var, coproc_name = fd_assign.group(1), fd_assign.group(2)
        self.assertTrue(
            re.search(r"\bcoproc\s+%s\b" % re.escape(coproc_name), self.code),
            "the fd must come from the coproc named %r" % coproc_name)
        self.assertTrue(
            re.search(r"\bdone\s*<&\s*\"?\$\{%s\}" % re.escape(fd_var),
                      self.code),
            "the reader loop (done <&) must read from the coproc fd ${%s}, not "
            "a bare descriptor such as <&0" % fd_var)


if __name__ == "__main__":
    unittest.main()
