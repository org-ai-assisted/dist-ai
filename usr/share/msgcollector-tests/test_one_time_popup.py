#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Regression test for a one-time-popup defect.

notify-send option injection: show_passive_popup() passed the caller-supplied
title/message as trailing notify-send arguments with no '--' terminator, so a
value beginning with '-' (e.g. '-1', which argparse's negative-number
heuristic lets through) was parsed as a notify-send option instead of text.
The fix inserts '--' before the positionals. Verified by capturing the argv
show_passive_popup builds.

one-time-popup.py is a script (main() is __main__-guarded), so it is loaded by
path, running only its top-level imports (guimessages + PyQt6), not main().
Needs python3-pyqt6 (a hard Depends); a missing dep fails loud, never skips.
"""

import os
import sys
import importlib.util

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')
## python3-pyqt6 is a hard Depends, needed by the subject this loads by path.
## Probe for it here so a missing REQUIRED dep fails loud -- a skip reads as a pass
## and hides the gap. find_spec (not importorskip) keeps this FATAL-on-missing and
## leaves no unused import for a linter to flag. 'PyQt6' is a top-level package, so
## find_spec returns None cleanly when absent.
if importlib.util.find_spec('PyQt6') is None:
    raise ModuleNotFoundError('python3-pyqt6 (a hard Depends) is missing')

# pylint: disable=wrong-import-position
from PyQt6 import QtCore, QtWidgets  # noqa: E402

import msgcollector_testlib as T  # noqa: E402

## PopupWindow construction needs a QApplication. Reuse the process-wide one.
_APP = QtWidgets.QApplication.instance() or QtWidgets.QApplication(sys.argv[:1])
assert _APP is not None


def _one_time_popup_script():
    return os.path.join(os.path.dirname(T.msgcollector_script()), 'one-time-popup.py')


## one-time-popup.py is a shipped msgcollector script (the subject under test), so
## its absence is an environment bug: fail, never skip. A skipped module reads as a
## pass and hides the gap (matches dispatch_script()'s raise-on-missing sibling).
_SCRIPT = _one_time_popup_script()
assert os.path.isfile(_SCRIPT), f'one-time-popup.py absent (subject under test): {_SCRIPT}'


def _load_module():
    ## one-time-popup.py is __main__-guarded, so loading it by path runs only its
    ## top-level imports (guimessages + PyQt6), not main().
    spec = importlib.util.spec_from_file_location('one_time_popup', _SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_notify_send_uses_option_terminator(monkeypatch, tmp_path):
    module = _load_module()

    captured = {}

    class _Result:
        stdout = 'SUPPRESS'

    def _fake_run(argv, **_kwargs):
        captured['argv'] = argv
        return _Result()

    monkeypatch.setattr(module.subprocess, 'run', _fake_run)

    ## show_passive_popup exits after writing the status file; a title of '-1'
    ## must reach notify-send as text, guarded by a preceding '--'.
    with pytest.raises(SystemExit):
        module.show_passive_popup(tmp_path / 'status', '-1', 'body')

    argv = captured['argv']
    assert '--' in argv, 'notify-send argv lacks the "--" option terminator'
    assert argv.index('--') < argv.index('-1'), '"--" must precede the title'
    assert argv.index('-1') < argv.index('body'), 'title then message order'


def test_message_label_declares_autotext(tmp_path):
    ## Regression guard for the Qt 6.14 default-text-format flip (QLabel default
    ## AutoText -> PlainText). one-time-popup has MIXED callers: host-boot-popup
    ## and deprecation-popup pass HTML markup, while wlr_resize_watcher and
    ## updatecheck pass plain multi-line '\n' text. A hard PlainText (the
    ## regression) renders the HTML callers' tags as literal text to the user.
    ## AutoText renders as RichText iff the text looks like markup, else as
    ## PlainText (newlines kept) -- preserving BOTH caller styles and restoring
    ## the pre-6.14 default. Mirrors test_tb_updater_gui's RichText guard.
    module = _load_module()
    popup = module.PopupWindow(tmp_path / 'status', 'title',
                               '<p>formatted<br /><b>bold</b></p>')
    try:
        assert popup.message_label.textFormat() == QtCore.Qt.TextFormat.AutoText, \
            'message QLabel must declare AutoText; PlainText shows HTML tags literally'
    finally:
        ## hide(), never close(): PopupWindow.closeEvent treats a close as an OK
        ## press and calls sys.exit(), which would abort the whole pytest process.
        popup.hide()


def test_message_label_keeps_autotext_under_plaintext_default(monkeypatch, tmp_path):
    ## True canary for the explicit AutoText declaration, COMPLEMENT to the runtime check
    ## above. On Qt 6.8 AutoText IS the QLabel default, so that assertion still passes even
    ## if the explicit setTextFormat line is deleted; the regression (HTML callers' tags
    ## rendered literally) stays silent until the Qt 6.14 default flips to PlainText. Here we
    ## SIMULATE that flip: monkeypatch the QLabel the module constructs to a subclass whose
    ## __init__ defaults to PlainText, so the ONLY thing that can leave message_label at
    ## AutoText is the production's explicit setTextFormat(AutoText). Drop/comment/dead-code
    ## that call and message_label stays PlainText -> this FAILS today, on Qt 6.8. Robust to
    ## comments, docstrings, and multi-line wrapping (unlike a source-text scan).
    module = _load_module()

    class _PlainDefaultLabel(QtWidgets.QLabel):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            ## Simulate ONLY the default flip: an explicitly requested textFormat must still
            ## win. PyQt6 accepts textFormat= as a QObject-property constructor kwarg (also
            ## immune to the flip), so do not clobber one passed that way -- forcing PlainText
            ## unconditionally would false-red that valid form.
            if 'textFormat' not in kwargs:
                self.setTextFormat(QtCore.Qt.TextFormat.PlainText)

    ## PopupWindow.__init__ builds the label via module-qualified QtWidgets.QLabel(...), so
    ## patching the QLabel on the module's QtWidgets intercepts that construction.
    monkeypatch.setattr(module.QtWidgets, 'QLabel', _PlainDefaultLabel)
    popup = module.PopupWindow(tmp_path / 'status', 'title',
                               '<p>formatted<br /><b>bold</b></p>')
    try:
        ## Fail loud if the monkeypatch did NOT intercept (e.g. a future refactor binds QLabel
        ## at import time): otherwise an unpatched Qt 6.8 QLabel defaults to AutoText and the
        ## canary would silently pass even with the explicit declaration gone.
        assert isinstance(popup.message_label, _PlainDefaultLabel), \
            'monkeypatch did not intercept QLabel construction; this canary would be invalid'
        assert popup.message_label.textFormat() == QtCore.Qt.TextFormat.AutoText, \
            'message QLabel lost its explicit AutoText; under a PlainText default ' \
            '(the Qt 6.14 flip) HTML callers would render tags literally'
    finally:
        ## hide(), never close(): closeEvent treats a close as OK and calls sys.exit().
        popup.hide()
