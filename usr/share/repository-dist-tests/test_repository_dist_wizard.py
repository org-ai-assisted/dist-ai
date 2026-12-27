#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Offscreen-Qt regression tests for repository-dist's wizard.

1. OSError on the privileged enable: when subprocess.call raises (e.g. pkexec
   absent), nextId() must finish cleanly -- restore the override cursor, show the
   escaped error, disable Cancel, stop re-running (one_shot False) and return -1.
   Returning currentId()+1 pointed at a nonexistent page and left the cursor
   stuck as WaitCursor.
2. Qt 6.14 flip (QLabel default AutoText -> PlainText): the three HTML labels
   (enable / repo / finish) must declare RichText explicitly.

The wizard imports helper-scripts' guimessages; the runner wires it onto
PYTHONPATH. Needs python3-pyqt6; a missing dep fails loud at import, never skips.
"""

import os

import pytest

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import QApplication, QWizard

import repository_dist_wizard.repository_dist_wizard as rdw


@pytest.fixture(scope="module")
def app():
    application = QApplication.instance() or QApplication([])
    yield application


@pytest.fixture
def wizard(app, monkeypatch):
    ## In a checkout/CI run the installed /usr/share/translations yaml is absent,
    ## so point the wizard at the checkout's copy; else RepositoryDistWizard()
    ## raises FileNotFoundError at construction before any test runs.
    ## Verbatim, matching the runner's use of REPOSITORY_DIST_REPO -- stripping
    ## here would disagree with it (a whitespace path tested one way, skipped the
    ## other).
    repo = os.environ.get("REPOSITORY_DIST_REPO", "")
    if repo:
        monkeypatch.setattr(
            rdw.common,
            "tr_file",
            os.path.join(
                repo, "usr", "share", "translations", "repository-dist.yaml"),
        )
    widget = rdw.RepositoryDistWizard()
    try:
        yield widget
    finally:
        widget.close()


def test_html_labels_declare_rich_text(wizard):
    for attr in ("enable_text", "repo_text", "finish_text"):
        label = getattr(wizard, attr)
        assert label.textFormat() == Qt.TextFormat.RichText, attr


def test_enable_oserror_finishes_cleanly(wizard, monkeypatch):
    ## Force the page-2 enable branch, then make the privileged call raise
    ## OSError. Only the inputs are controlled; the real nextId() handler runs.
    monkeypatch.setattr(wizard, "currentId", lambda: 2)
    wizard.repo1.setChecked(True)
    wizard.one_shot = True

    ## Carry HTML metacharacters in the error so the test actually guards the
    ## html.escape of str(e): an unescaped handler would leak the raw '<img' tag
    ## into the RichText finish_text label.
    def _raise(*_args, **_kwargs):
        raise OSError("pkexec <img src=x>")

    monkeypatch.setattr(rdw.subprocess, "call", _raise)

    result = wizard.nextId()

    assert result == -1
    assert wizard.one_shot is False
    assert not wizard.button(QWizard.WizardButton.CancelButton).isEnabled()
    text = wizard.finish_text.text()
    assert "could not execute command" in text
    ## the OSError message is html-escaped into the RichText label: the escaped
    ## form is present and no raw markup survives (the injection regression).
    assert "&lt;img src=x&gt;" in text
    assert "<img" not in text
    ## the wait cursor must be balanced (set then restored), not left stuck.
    assert QApplication.overrideCursor() is None


def test_disable_oserror_shows_error(wizard, monkeypatch):
    monkeypatch.setattr(wizard, "currentId", lambda: 0)
    wizard.disable_button.setChecked(True)
    wizard.one_shot = True

    def _raise(*_args, **_kwargs):
        raise OSError("pkexec <img src=x>")

    monkeypatch.setattr(rdw.subprocess, "call", _raise)

    assert wizard.nextId() == 2
    assert wizard.one_shot is False
    text = wizard.finish_text.text()
    assert "could not execute command" in text
    assert "&lt;img src=x&gt;" in text
    assert "<img" not in text
