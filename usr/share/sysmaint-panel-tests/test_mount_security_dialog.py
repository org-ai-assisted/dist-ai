#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Offscreen-Qt regression test for sysmaint-panel's MountSecurityDialog.

Qt 6.14 flip (QLabel default AutoText -> PlainText): doc_link_label carries an
<a href> and must declare RichText explicitly, else the link renders as literal
markup. get_current_level() reads host mount state, so it is stubbed to a fixed
level to construct the dialog offscreen.

The pyuic6 UI is built by the runner (sysmaint-panel-tests), which also wires
helper-scripts' guimessages onto PYTHONPATH. Needs python3-pyqt6; a missing dep
fails loud at import, never skips.
"""

import subprocess

import pytest

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import QApplication

import sysmaint_panel.sysmaint_panel as sp


@pytest.fixture(scope="module")
def app():
    application = QApplication.instance() or QApplication([])
    yield application


def test_doc_link_label_declares_rich_text(app, monkeypatch):
    monkeypatch.setattr(
        sp.MountSecurityDialog, "get_current_level", lambda self: 2
    )
    dialog = sp.MountSecurityDialog()
    try:
        assert (
            dialog.doc_link_label.textFormat() == Qt.TextFormat.RichText
        )
    finally:
        dialog.close()


def _fake_run(monkeypatch, returncode, stdout):
    def run(args, **_kwargs):
        if returncode is None:
            raise FileNotFoundError(args[0])
        return subprocess.CompletedProcess(args, returncode, stdout, "")

    monkeypatch.setattr(sp.subprocess, "run", run)


@pytest.mark.parametrize(
    ("returncode", "stdout"),
    [(None, ""), (1, "3\n"), (0, ""), (0, "9\n")],
)
def test_unknown_level_is_not_shown_as_a_setting(
    app, monkeypatch, returncode, stdout
):
    _fake_run(monkeypatch, returncode, stdout)
    dialog = sp.MountSecurityDialog()
    try:
        assert dialog.level_button_group.checkedId() == -1
        assert not dialog.apply_button.isEnabled()
        dialog.radio_button_list[1].click()
        assert dialog.level_button_group.checkedId() == 1
        assert dialog.apply_button.isEnabled()
    finally:
        dialog.close()


def test_known_level_is_preselected(app, monkeypatch):
    _fake_run(monkeypatch, 0, "1\n")
    dialog = sp.MountSecurityDialog()
    try:
        assert dialog.level_button_group.checkedId() == 1
        assert dialog.apply_button.isEnabled()
    finally:
        dialog.close()
