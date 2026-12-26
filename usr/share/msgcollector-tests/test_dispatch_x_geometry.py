#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Offscreen-Qt regression test for msgdispatcher_dispatch_x without a screen.

QApplication.primaryScreen() is None when no output is active (Wayland hotplug,
headless compositor, all RandR outputs off). setSize() is a QTimer slot, where an
uncaught exception aborts the process, and sizing against an empty rectangle
clips the dialog and moves it off-screen.

The sibling test_dispatch_x_message.py drives the whole script as a subprocess; a
missing screen cannot be injected that way. Needs python3-pyqt6 (a hard Depends);
a missing dep fails loud, never skips.
"""

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')
# pylint: disable=wrong-import-position
## The module-level imports below are the fatal presence checks: python3-pyqt6 is
## a hard Depends. A missing required dep is a FATAL env bug, never a skip.
from PyQt6 import QtWidgets  # noqa: E402

import msgcollector_testlib as T  # noqa: E402


Ui_Dialog = T.load_script_module('msgdispatcher_dispatch_x.py').Ui_Dialog

_APP = QtWidgets.QApplication.instance() or QtWidgets.QApplication(sys.argv[:1])
assert _APP is not None


class _Args:
    ## setupUi reads title, icon, position, itype. Nonexistent icon paths yield
    ## null QImages (harmless); position '0' skips the top-left move.
    title = 'Title'
    icon = '/nonexistent/icon.png'
    itype = '/nonexistent/itype.png'
    position = '0'


def test_no_primary_screen_keeps_geometry(monkeypatch):
    ## With no screen there is nothing to size or centre against: the dialog must
    ## keep the size and position it has instead of shrinking and moving
    ## off-screen.
    monkeypatch.setattr(QtWidgets.QApplication, 'primaryScreen',
                        staticmethod(lambda: None))
    ui = Ui_Dialog()
    dialog = QtWidgets.QDialog()
    try:
        ui.setupUi(dialog, _Args(), '<p>message</p>')
        dialog.setGeometry(100, 100, 850, 400)
        before = dialog.geometry()
        ui.setSize()
        assert dialog.geometry() == before
    finally:
        dialog.close()


if __name__ == '__main__':
    import pytest
    sys.exit(pytest.main([__file__, '-v']))
