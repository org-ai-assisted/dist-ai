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

Static assertions over the shipped script (SDWDATE_REPO -> that checkout, else
the installed copy).
"""

import os
import unittest

WATCHER_REL = "usr/libexec/sdwdate/sdwdate-start-anondate-set-file-watcher"


def _read_watcher() -> str:
    repo = os.environ.get("SDWDATE_REPO", "").strip()
    path = os.path.join(repo if repo else "/", WATCHER_REL)
    if not os.path.exists(path):
        raise AssertionError(
            "%s not found -- install sdwdate or set SDWDATE_REPO" % path)
    with open(path, "r", encoding="ascii") as handle:
        return handle.read()


class WatcherPrivateChannelTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.text = _read_watcher()

    def test_no_named_fifo(self) -> None:
        self.assertNotIn(
            "mkfifo", self.text,
            "watcher must not create a named FIFO -- a predictable pathname "
            "lets a local user open the channel and steal events")

    def test_no_temp_path_channel(self) -> None:
        self.assertNotIn(
            "mktemp", self.text,
            "watcher must not source its event channel from a temp pathname")

    def test_uses_private_coproc(self) -> None:
        self.assertIn(
            "coproc", self.text,
            "watcher must relay events over a private coproc pipe")

    def test_reads_from_descriptor(self) -> None:
        ## The reader loop consumes the coproc's stdout fd, not a path.
        self.assertIn(
            "<&", self.text,
            "watcher reader loop must read from the coproc file descriptor")


if __name__ == "__main__":
    unittest.main()
