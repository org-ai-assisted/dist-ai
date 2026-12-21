#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Offscreen-Qt regression tests for browser-choice's BrowserCard.

1. HTML injection: install-method names are caller-supplied and rendered in a
   RichText QLabel <li> list. Each is passed through html.escape, so a name
   '<beta>' must render as '&lt;beta&gt;' in both the available and installed
   lists -- an unescaped '<' would inject markup into the card.
2. Qt 6.14 flip (QLabel default AutoText -> PlainText): the four HTML-bearing
   labels must declare RichText explicitly, else the markup renders as literal
   tags.

The pyuic6 UI is built by the runner (browser-choice-tests). Needs
python3-pyqt6; a missing dep fails loud at import, never skips.
"""

import pytest

from PyQt6.QtCore import Qt
from PyQt6.QtGui import QPixmap
from PyQt6.QtWidgets import QApplication

from browser_choice.browsercard import BrowserCard


@pytest.fixture(scope="module")
def app():
    application = QApplication.instance() or QApplication([])
    yield application


@pytest.fixture
def card(app):
    ## Positional args follow BrowserCard.__init__: app_name, vendor_name,
    ## app_url, wiki_url, vendor_url, app_icon, vendor_icon, then the two method
    ## lists. Each list carries a '<...>' so the escaping is observable.
    widget = BrowserCard(
        "App",
        "Vendor",
        "http://app.example",
        "http://wiki.example",
        "http://vendor.example",
        QPixmap(),
        QPixmap(),
        ["Repo <beta>"],
        ["Flatpak <x>"],
    )
    try:
        yield widget
    finally:
        widget.close()


def test_method_names_are_escaped(card):
    available = card.ui.availableInstallListLabel.text()
    installed = card.ui.installedLabel.text()
    assert "<beta>" not in available and "&lt;beta&gt;" in available, available
    assert "<x>" not in installed and "&lt;x&gt;" in installed, installed


def test_html_labels_declare_rich_text(card):
    for name in (
        "appVendorLabel",
        "appWikiLabel",
        "availableInstallListLabel",
        "installedLabel",
    ):
        label = getattr(card.ui, name)
        assert label.textFormat() == Qt.TextFormat.RichText, name
