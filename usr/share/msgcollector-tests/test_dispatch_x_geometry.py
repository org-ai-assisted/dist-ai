#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Offscreen-Qt regression test for a msgdispatcher_dispatch_x primaryScreen() crash.

The PyQt6 port replaced Qt5's QDesktopWidget().availableGeometry() (null-checked,
empty QRect() on no screen) with QApplication.primaryScreen().availableGeometry().
In PyQt6 primaryScreen() returns Optional[QScreen] -- None when no output is active
(Wayland with zero wl_outputs during monitor disconnect / VM display hotplug, a
headless compositor, X11 with all RandR outputs disabled). The new code
dereferenced None -> AttributeError in setSize (a QTimer slot: an uncaught slot
exception aborts the process). Ui_Dialog now routes both geometry sites through
_available_geometry, which falls back to an empty QRect.

The class lives in an executable GUI script (importing it would run main), so its
source is extracted and defined against the real Qt classes, offscreen. The
sibling test_dispatch_x_message.py drives the whole script as a subprocess for the
stdin-decode regression; a None primaryScreen cannot be injected that way, so this
exercises Ui_Dialog in-process. Needs python3-pyqt6 (a hard Depends); a missing dep
fails loud, never skips.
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
from PyQt6 import QtCore, QtGui, QtWidgets  # noqa: E402
from PyQt6.QtGui import QIcon, QPixmap  # noqa: E402

import msgcollector_testlib as T  # noqa: E402


## A missing subject or class is an environment bug: fail, never skip.
_SCRIPT = T.dispatch_script()
_SAFE_SRC = T.extract_python_class(_SCRIPT, 'SafeTextBrowser')
_CLASS_SRC = T.extract_python_class(_SCRIPT, 'Ui_Dialog')

## Define the REAL classes against the real Qt bases, without importing the script.
_NS = {
    'QtWidgets': QtWidgets, 'QtCore': QtCore, 'QtGui': QtGui,
    'QIcon': QIcon, 'QPixmap': QPixmap, 'os': os, 'sys': sys,
}
exec(_SAFE_SRC, _NS)   # noqa: S102  # nosec B102 -- trusted first-party class source
exec(_CLASS_SRC, _NS)  # noqa: S102  # nosec B102 -- trusted first-party class source
Ui_Dialog = _NS['Ui_Dialog']

_APP = QtWidgets.QApplication.instance() or QtWidgets.QApplication(sys.argv[:1])
assert _APP is not None


class _Args:
    ## setupUi reads title, icon, position, itype. Nonexistent icon paths yield
    ## null QImages (harmless); position '0' skips the top-left move.
    title = 'Title'
    icon = '/nonexistent/icon.png'
    itype = '/nonexistent/itype.png'
    position = '0'


def test_sizing_survives_no_primary_screen(monkeypatch):
    ## With primaryScreen() None, setSize() (the QTimer slot) and the center()
    ## it calls must not dereference None. _available_geometry's empty-QRect
    ## fallback keeps both crash-free; the unguarded code raises here.
    monkeypatch.setattr(QtWidgets.QApplication, 'primaryScreen',
                        staticmethod(lambda: None))
    ui = Ui_Dialog()
    dialog = QtWidgets.QDialog()
    try:
        ui.setupUi(dialog, _Args(), '<p>message</p>')
        ui.setSize()  ## runs setSize + center under the missing screen
    finally:
        dialog.close()


if __name__ == '__main__':
    import pytest
    sys.exit(pytest.main([__file__, '-v']))
