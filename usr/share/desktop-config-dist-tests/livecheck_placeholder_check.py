#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
A mount name or script output that contains the text of a livecheck placeholder
must be shown as it is, in the terminal output and in the window text.
"""

import contextlib
import io
import os
import sys
from unittest import mock

os.environ["QT_QPA_PLATFORM"] = "offscreen"

# pylint: disable=wrong-import-position
from PyQt6.QtWidgets import QApplication  # noqa: E402
from livecheck import livecheck  # noqa: E402

CASES = (
    ("iso-live-semi-persistent-unsafe", "XXX_UNSAFE_WRITABLE_FILESYSTEMS_XXX"),
    ("grub-live-semi-persistent-unsafe", "XXX_UNSAFE_WRITABLE_FILESYSTEMS_XXX"),
    ("error-live-mode", "XXX_EXIT_CODE_XXX"),
    ("error-get-writable-fs-lists", "XXX_EXIT_CODE_XXX"),
)
SECOND = "/second-value"


def cli_text(state):
    """Return what 'livecheck' prints for a live state."""
    out = io.StringIO()
    with mock.patch.object(
        livecheck.MountChecker, "get_live_state_info", return_value=state
    ), contextlib.redirect_stdout(out), contextlib.suppress(SystemExit):
        livecheck.main_cli()
    return out.getvalue()


def gui_text(state):
    """Return the window text for a live state."""
    tray = mock.MagicMock(os_install_active=False, prev_live_state="loading")
    livecheck.TrayUi.update_mount_state(tray, *state)
    return str(tray.active_text)


def main():
    """Run all cases."""
    app = QApplication([])
    failed = 0
    for mode, placeholder in CASES:
        first = "/media/user/" + placeholder
        for name, render in (("cli", cli_text), ("gui", gui_text)):
            text = render((mode, first, SECOND))
            if text.count(first) == 1 and text.count(SECOND) == 1:
                print(f"PASS: {name} {mode}")
            else:
                print(f"FAIL: {name} {mode}: {text!r}", file=sys.stderr)
                failed += 1
    del app
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
