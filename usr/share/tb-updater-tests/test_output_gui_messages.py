#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Without msgcollector, output_gui must log the text of '--message' wherever the
option stands, and must still skip messages meant for the GUI only.
"""

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import tb_updater_testlib as T  # noqa: E402

SETUP = """
TB_USE_MSGCOLLECTOR=false
log() { printf '%s\\n' "LOG $1: $2"; }
call() { output_gui "${ARGS[@]}"; }
"""


def logged(args: str) -> str:
    """Return what output_gui logs for the bash array words in args."""
    result = T.drive_sourced_function(
        T.update_torbrowser_script(), "call",
        setup=SETUP + "ARGS=( " + args + " )")
    assert result.returncode == 0, result.stderr
    return result.stdout


def test_message_after_other_options() -> None:
    """Options before '--message' do not hide it."""
    assert logged("--typecli warning --titlecli T --message hello") \
        == "LOG notice: hello\n"


def test_message_first() -> None:
    """Options after '--message' are ignored."""
    assert logged("--message hello --typecli warning") == "LOG notice: hello\n"


def test_gui_only_message_is_skipped() -> None:
    """'--messagex' stays silent."""
    assert logged("--typex info --messagex --message hello") == ""


def test_no_message() -> None:
    """A call such as '--progressx' logs nothing."""
    assert logged("--progressbaridx 1 --progressx 5") == ""
