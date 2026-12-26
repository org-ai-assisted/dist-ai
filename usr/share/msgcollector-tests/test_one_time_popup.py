#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Regression tests for one-time-popup.

notify-send option injection: show_passive_popup() passed the caller-supplied
title/message as trailing notify-send arguments with no '--' terminator, so a
value beginning with '-' (e.g. '-1', which argparse's negative-number
heuristic lets through) was parsed as a notify-send option instead of text.
The fix inserts '--' before the positionals. Verified by capturing the argv
show_passive_popup builds.

Needs python3-pyqt6 (a hard Depends); a missing dep fails loud, never skips.
"""

import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')
# pylint: disable=wrong-import-position
from PyQt6 import QtWidgets  # noqa: E402

import msgcollector_testlib as T  # noqa: E402

## PopupWindow construction needs a QApplication. Reuse the process-wide one.
_APP = QtWidgets.QApplication.instance() or QtWidgets.QApplication(sys.argv[:1])
assert _APP is not None


def test_notify_send_uses_option_terminator(monkeypatch, tmp_path):
    module = T.load_script_module('one-time-popup.py')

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


@pytest.mark.parametrize('message, shown', [
    ('<p>formatted<br /><b>bold</b></p>', 'formatted\nbold'),
    ('first line\nsecond line\n\nfourth line', 'first line\nsecond line\n\nfourth line'),
])
def test_html_and_plain_messages_both_render(tmp_path, message, shown):
    ## Callers are mixed: host-boot-popup and deprecation-popup pass HTML, while
    ## wlr_resize_watcher and updatecheck pass plain text with line breaks. Tags
    ## must not show up literally and line breaks must not collapse.
    popup = T.load_script_module('one-time-popup.py').PopupWindow(
        tmp_path / 'status', 'title', message)
    try:
        assert popup.message_text.toPlainText() == shown
    finally:
        ## hide(), never close(): PopupWindow.closeEvent treats a close as an OK
        ## press and calls sys.exit(), which would abort the whole pytest process.
        popup.hide()
