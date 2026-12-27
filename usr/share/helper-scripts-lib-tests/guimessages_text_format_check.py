#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""Drive the real guimessages gui_message with a plain and an HTML message.

A plain message must keep the text after a bare '<'; an HTML one must render.
"""

import os
import pathlib
import sys
import tempfile

os.environ["QT_QPA_PLATFORM"] = "offscreen"

# pylint: disable=wrong-import-position
from PyQt6 import QtCore, QtGui, QtWidgets  # noqa: E402
from guimessages import guimessage  # noqa: E402

PLAIN = "free < 10 MB\nretry"
YAML = """
plain:
    icon: Information
    button: Ok
    en:
        title: t
        message: "free < 10 MB\\nretry"
html:
    icon: Information
    button: Ok
    en:
        title: t
        message: "<p>hi <b>x</b></p>"
"""


def shown_text(message: QtWidgets.QMessageBox) -> str:
    """Return the text as Qt renders it under the message's text format."""
    text = message.text()
    fmt = message.textFormat()
    rich = fmt == QtCore.Qt.TextFormat.RichText or (
        fmt == QtCore.Qt.TextFormat.AutoText and QtCore.Qt.mightBeRichText(text)
    )
    document = QtGui.QTextDocument()
    if rich:
        document.setHtml(text)
    else:
        document.setPlainText(text)
    return document.toPlainText()


def main() -> int:
    """Compare the rendered text of both messages with what a user must see."""
    app = QtWidgets.QApplication([])
    ## The constructor ends in a modal exec(); nobody is there to click it.
    guimessage.gui_message.exec = lambda self: 0
    failed = 0
    with tempfile.TemporaryDirectory() as tmp:
        path = pathlib.Path(tmp) / "messages.yaml"
        path.write_text(YAML, encoding="utf-8")
        for section, want in (("plain", PLAIN), ("html", "hi x")):
            got = shown_text(guimessage.gui_message(str(path), section))
            status = "PASS" if got == want else "FAIL"
            failed += got != want
            print(f"{status}: {section}: {got!r} (want {want!r})")
    del app
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
