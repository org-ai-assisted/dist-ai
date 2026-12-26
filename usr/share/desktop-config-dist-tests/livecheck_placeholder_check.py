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
import sys
from unittest import mock

from PyQt6.QtWidgets import QApplication
from livecheck import livecheck

MOUNT_PLACEHOLDERS = (
    "XXX_SAFE_WRITABLE_FILESYSTEMS_XXX",
    "XXX_UNSAFE_WRITABLE_FILESYSTEMS_XXX",
)
ERROR_PLACEHOLDERS = ("XXX_SCRIPT_OUTPUT_XXX", "XXX_EXIT_CODE_XXX")
CASES = (
    ("iso-live-semi-persistent-unsafe", MOUNT_PLACEHOLDERS),
    ("grub-live-semi-persistent-unsafe", MOUNT_PLACEHOLDERS),
    ("error-live-mode", ERROR_PLACEHOLDERS),
    ("error-get-writable-fs-lists", ERROR_PLACEHOLDERS),
)


def cli_text(state):
    """Return what 'livecheck' prints for a live state."""
    out = io.StringIO()
    with mock.patch.object(
        livecheck.MountChecker, "get_live_state_info", return_value=state
    ), mock.patch.object(
        livecheck, "installer_monitor_file"
    ) as monitor_file, contextlib.redirect_stdout(
        out
    ), contextlib.suppress(
        SystemExit
    ):
        monitor_file.is_file.return_value = False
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
    for mode, placeholders in CASES:
        ## Each value contains the placeholder of the other one.
        first = "/first/" + placeholders[1]
        second = "/second/" + placeholders[0]
        for name, render in (("cli", cli_text), ("gui", gui_text)):
            text = render((mode, first, second))
            if text.count(first) == 1 and text.count(second) == 1:
                print(f"PASS: {name} {mode}")
            else:
                print(f"FAIL: {name} {mode}: {text!r}", file=sys.stderr)
                failed += 1
    del app
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
