#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
A mount name or script output that contains the text of a livecheck placeholder
must be shown as it is, in the terminal output and in the window text. Different
mount names must stay different.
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


def decoded_names(encoded):
    """Return the names livecheck reads from the encoded names of the kernel."""
    result = mock.Mock(returncode=0, stdout=" ".join(encoded) + "\n\n", stderr="")
    with mock.patch.object(livecheck.subprocess, "run", return_value=result):
        return livecheck.MountChecker.get_writable_fs_lists()[1]


def check_names():
    """Return the number of failed mount name cases."""
    cases = [
        ("decoded names", decoded_names([r"/a\040b", r"/a\012b", r"/a\134012b"]),
         ["/a b", r"/a\012b", r"/a\134012b"]),
        ("non-ASCII name", livecheck.terminal_text("/media/\u6587\u66f8"),
         r"/media/\u6587\u66f8"),
        ("escape sequence", "\x1b" in livecheck.terminal_text("/a\x1b[31mb"), False),
    ]
    failed = 0
    for name, got, want in cases:
        if got == want:
            print(f"PASS: {name}")
        else:
            print(f"FAIL: {name}: {got!r}, want {want!r}", file=sys.stderr)
            failed += 1
    return failed


def main():
    """Run all cases."""
    app = QApplication([])
    failed = check_names()
    for mode, placeholders in CASES:
        ## Each value contains the placeholder of the other one.
        first = "/first/" + placeholders[1]
        second = "/second/" + placeholders[0]
        for name, render in (("cli", cli_text), ("gui", gui_text)):
            text = render((mode, first, second))
            ## Swapped values would show unsafe mounts as safe. The texts name the
            ## safe mounts first, and the exit code before the script output.
            in_order = text.find(first) < text.find(second)
            if (text.count(first) == 1 and text.count(second) == 1
                    and in_order == (placeholders is MOUNT_PLACEHOLDERS)):
                print(f"PASS: {name} {mode}")
            else:
                print(f"FAIL: {name} {mode}: {text!r}", file=sys.stderr)
                failed += 1
    del app
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
