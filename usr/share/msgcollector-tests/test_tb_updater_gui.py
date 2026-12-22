#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Offscreen-Qt regression tests for two tb_updater_gui defects.

1. OK-button hang: the class must NOT run a nested modal loop (self.exec() in
   setup_ui) on top of main()'s app.exec(). The OK button is wired to the
   default QDialog.accept(), which returns from a nested loop without exiting;
   control then falls into the outer app.exec() with no window left to end it,
   hanging forever. Guard: the class must not call self.exec() -- a behavioural
   check cannot fail cleanly (a Qt C++ loop does not yield to Python signals).

2. Rich-text version spoofing: installed_version and each online_versions entry
   are caller-supplied and rendered in a RichText QLabel, so an unsanitized
   value could inject markup and spoof the version shown in the
   download-confirmation dialog. Each is passed through sanitize_string, which
   strips markup AND control/ANSI/escape bytes (html.escape would leave the
   latter).

The class lives in an executable GUI script (importing it would run main), so
its source is extracted and defined against the real Qt classes, offscreen.
Needs python3-pyqt6 (a hard Depends); a missing dep fails loud, never skips.
"""

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')
# pylint: disable=wrong-import-position
## The module-level imports below are the fatal presence checks. An importorskip
## would downgrade a missing REQUIRED dep into a skip (which reads as a pass):
##   - python3-pyqt6 is a hard Depends.
##   - sanitize_string is the helper-scripts module the subject imports
##     unconditionally; the runner wires helper-scripts onto PYTHONPATH.
## A missing required dep is a FATAL env bug, never a skip.
from PyQt6 import QtCore, QtGui, QtWidgets  # noqa: E402
from PyQt6.QtGui import QIcon, QPixmap  # noqa: E402
from sanitize_string.sanitize_string_lib import sanitize_string  # noqa: E402

import msgcollector_testlib as T  # noqa: E402


def _tb_updater_gui_script():
    return os.path.join(os.path.dirname(T.msgcollector_script()), 'tb_updater_gui.py')


## A missing subject or class is an environment bug: fail, never skip.
_SCRIPT = _tb_updater_gui_script()
_CLASS_SRC = T.extract_python_class(_SCRIPT, 'GuiMessage')

## Define the REAL class against the real Qt bases, without importing the script.
_NS = {
    'QtWidgets': QtWidgets, 'QtCore': QtCore, 'QtGui': QtGui,
    'QIcon': QIcon, 'QPixmap': QPixmap, 'os': os, 'sys': sys,
    'sanitize_string': sanitize_string,
}
exec(_CLASS_SRC, _NS)  # noqa: S102  # nosec B102 -- trusted first-party class source
GuiMessage = _NS['GuiMessage']

_APP = QtWidgets.QApplication.instance() or QtWidgets.QApplication(sys.argv[:1])
assert _APP is not None


class _Args:
    def __init__(self, installed='1.0', online='1.1,1.2', button='ok'):
        self.message_type = 'info'
        self.title = 'Title'
        self.installed_version = installed
        self.online_versions = online
        self.message = 'body'
        self.question = 'Continue?'
        self.button_type = button


def test_no_nested_modal_loop():
    ## setup_ui must not run its own modal loop: only the outer app.exec() may
    ## own the event loop, else the OK path hangs with no window left to end it.
    assert 'self.exec()' not in _CLASS_SRC, \
        'GuiMessage runs a nested modal loop -- the OK-button hang is back'


def test_construction_does_not_block():
    ## Building the dialog must RETURN offscreen; a modal loop in setup_ui would
    ## block here instead of handing control back to the caller.
    dialog = GuiMessage(_Args())
    try:
        assert dialog is not None
    finally:
        dialog.close()


def test_version_label_declares_rich_text():
    ## Regression guard for the Qt 6.14 default-text-format flip (QLabel default
    ## AutoText -> PlainText): the version label carries HTML (<p>/<b>/<code>),
    ## so it must declare RichText explicitly. Dropping the declaration renders
    ## the markup as literal tags on Qt 6.14 -- the exact bug this guards.
    dialog = GuiMessage(_Args())
    try:
        assert dialog.label.textFormat() == QtCore.Qt.TextFormat.RichText, \
            'version label lost explicit RichText; HTML renders literally on Qt 6.14'
    finally:
        dialog.close()


def test_version_markup_is_stripped():
    ## Use markup tags the label's own template never contains (<img>, <u>), so
    ## the assertion cannot false-positive on the template's own <b>/<p>/<code>.
    dialog = GuiMessage(_Args(installed='<img src=x>9.9', online='<u>7.0</u>,8.0'))
    try:
        labels = ' '.join(w.text() for w in dialog.findChildren(QtWidgets.QLabel))
        radios = [w.text() for w in dialog.findChildren(QtWidgets.QRadioButton)]
        ## QLabel.text() returns the source HTML; the injected tag must be gone,
        ## the numeric value kept.
        assert '<img' not in labels, 'installed_version markup not stripped'
        assert '9.9' in labels, 'installed_version value lost'
        ## radio text is the bare sanitized version -- no markup at all remains.
        assert not any('<' in r for r in radios), 'online_versions markup not stripped'
        assert '7.0' in ' '.join(radios), 'online_versions value lost'
    finally:
        dialog.close()


def test_centering_survives_no_primary_screen(monkeypatch):
    ## PyQt6 primaryScreen() is Optional[QScreen] -- None when no output is active
    ## (Wayland hotplug, headless compositor, all RandR outputs off). setup_ui
    ## centers synchronously, so an unguarded None-deref crashes construction
    ## outright; the deferred setSize() path must survive too. GuiMessage routes
    ## both through _available_geometry, which falls back to an empty QRect.
    monkeypatch.setattr(QtWidgets.QApplication, 'primaryScreen',
                        staticmethod(lambda: None))
    ## Construction runs center() -- on the unguarded code this raises here.
    dialog = GuiMessage(_Args())
    try:
        ## The deferred slot: must also tolerate the missing screen.
        dialog.setSize()
    finally:
        dialog.close()


def test_version_control_bytes_are_stripped():
    ## The point of sanitize_string over html.escape: it also removes control
    ## and ANSI/escape bytes, which html.escape would pass through unchanged and
    ## which can spoof the version shown in the confirmation dialog.
    zwsp = chr(0x200b)  ## zero-width space (kept out of the source as ASCII)
    dialog = GuiMessage(_Args(installed='9.9\x1b[31m\x07' + zwsp,
                              online='1.0\x1b]8;;http://evil\x07,2.0'))
    try:
        widgets = dialog.findChildren((QtWidgets.QLabel, QtWidgets.QRadioButton))
        shown = ' '.join(w.text() for w in widgets)
        assert '\x1b' not in shown, 'ESC byte survived into the dialog'
        assert '\x07' not in shown, 'BEL byte survived into the dialog'
        assert zwsp not in shown, 'zero-width space survived into the dialog'
    finally:
        dialog.close()
