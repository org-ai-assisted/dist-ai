#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Offscreen-Qt tests for the shared SafeTextBrowser (helper-scripts,
guimessages.safe_text_browser) and for its use in every msgcollector dialog.

  * No image loads, by path, file:// or data: URL. Each case first proves that an
    unprotected QTextBrowser DOES load the same image, so a pass cannot come from
    an image Qt would not have shown anyway.
  * A mouse click on a link in each of the four dialogs still opens exactly that
    address, and the message stays visible.

Needs python3-pyqt6 (a hard Depends); a missing dep fails loud, never skips.
"""

import base64
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')
# pylint: disable=wrong-import-position
from PyQt6 import QtCore, QtGui, QtTest, QtWidgets  # noqa: E402

from guimessages.safe_text_browser import SafeTextBrowser  # noqa: E402

import msgcollector_testlib as T  # noqa: E402

_APP = QtWidgets.QApplication.instance() or QtWidgets.QApplication(sys.argv[:1])
assert _APP is not None

IMAGE_HEIGHT = 400


@pytest.fixture(name='image_sources')
def _image_sources(tmp_path):
    path = tmp_path / 'image.png'
    image = QtGui.QImage(20, IMAGE_HEIGHT, QtGui.QImage.Format.Format_RGB32)
    image.fill(QtCore.Qt.GlobalColor.red)
    assert image.save(str(path))
    encoded = base64.b64encode(path.read_bytes()).decode('ascii')
    return {
        'path': str(path),
        'file': f'file://{path}',
        'data': f'data:image/png;base64,{encoded}',
    }


def _shows_image(browser):
    """True when any part of the red test image is painted. Judged by pixels:
    neither the return value of loadResource nor the document size tells
    whether Qt read the file."""
    browser.resize(500, 300)
    shot = browser.grab().toImage()
    return any(
        shot.pixelColor(x, y).getRgb()[:3] == (255, 0, 0)
        for y in range(0, shot.height(), 2)
        for x in range(0, shot.width(), 2))


HTML_KINDS = {
    'img': 'before<img src="{source}">after',
    'css-background': '<table><tr><td style="background-image: url(\'{source}\')">'
                      'before<br>after</td></tr></table>',
    ## Qt caches a resource by URL alone, so the answer to the stylesheet request
    ## is reused for the image.
    'css-import-then-img': '<style>@import url("{source}");</style>'
                           'before<img src="{source}">after',
    'css-link-then-img': '<html><head><link type="text/css" rel="stylesheet" '
                         'href="{source}"></head>'
                         '<body>before<img src="{source}">after</body></html>',
}


@pytest.mark.parametrize('html_kind', list(HTML_KINDS))
@pytest.mark.parametrize('kind', ['path', 'file', 'data'])
def test_image_is_not_loaded(image_sources, kind, html_kind):
    html = HTML_KINDS[html_kind].format(source=image_sources[kind])
    control = QtWidgets.QTextBrowser()
    control.setHtml(html)
    assert _shows_image(control), \
        'control failed: an unprotected QTextBrowser did not show the image'
    browser = SafeTextBrowser()
    browser.setHtml(html)
    assert not _shows_image(browser), 'image was loaded'
    assert 'before' in browser.toPlainText()
    assert 'after' in browser.toPlainText()


def test_stylesheet_is_not_loaded(tmp_path):
    sheet = tmp_path / 'style.css'
    sheet.write_text('p { color: #ff0000; font-size: 60pt }', encoding='ascii')
    html = '<html><head><link type="text/css" rel="stylesheet" ' \
           f'href="{sheet}"></head><body><p>MMMM</p></body></html>'
    control = QtWidgets.QTextBrowser()
    control.setHtml(html)
    assert _shows_image(control), \
        'control failed: an unprotected QTextBrowser did not apply the stylesheet'
    browser = SafeTextBrowser()
    browser.setHtml(html)
    assert not _shows_image(browser), 'stylesheet was loaded'
    assert browser.toPlainText() == 'MMMM'


def test_adversarial_html_does_not_crash():
    browser = SafeTextBrowser()
    for html in [
        '<img src="http://example.com/x">',
        '<img src=http://example.com><style>@import url(http://example.com)</style>',
        '<font color="green">OK.</font><br>' * 50,
        '<' * 200,
        '<img src="data:image/png;base64,AAAA">',
    ]:
        browser.setHtml(html)
        browser.toPlainText()


def _dispatch(message):
    module = T.load_script_module('msgdispatcher_dispatch_x.py')

    class _Args:
        title = 'Title'
        icon = '/nonexistent/icon.png'
        itype = '/nonexistent/itype.png'
        position = '0'

    dialog = QtWidgets.QDialog()
    dialog.ui = module.Ui_Dialog()
    dialog.ui.setupUi(dialog, _Args(), message)
    return dialog


def _generic(message):
    module = T.load_script_module('generic_gui_message.py')

    class _Args:
        message_type = 'info'
        title = 'Title'
        question = ''
        button_type = 'ok'

        def __init__(self):
            self.message = message

    return module.GuiMessage(_Args())


def _tb_updater(message):
    module = T.load_script_module('tb_updater_gui.py')

    class _Args:
        message_type = 'info'
        title = 'Title'
        installed_version = '1.0'
        online_versions = '1.1'
        question = ''
        button_type = 'ok'

        def __init__(self):
            self.message = message

    return module.GuiMessage(_Args())


def _one_time_popup(message, tmp_path):
    module = T.load_script_module('one-time-popup.py')
    return module.PopupWindow(tmp_path / 'status', 'Title', message)


@pytest.fixture(name='make_dialog', params=[
    'dispatch', 'generic', 'tb_updater', 'one_time_popup'])
def _make_dialog(request, tmp_path):
    dialogs = []

    def make(message):
        if request.param == 'dispatch':
            dialog = _dispatch(message)
        elif request.param == 'generic':
            dialog = _generic(message)
        elif request.param == 'tb_updater':
            dialog = _tb_updater(message)
        else:
            dialog = _one_time_popup(message, tmp_path)
        dialogs.append(dialog)
        return dialog

    yield make
    for dialog in dialogs:
        ## Not close(): PopupWindow treats that as OK and exits the process.
        dialog.hide()


class _UrlRecorder(QtCore.QObject):
    def __init__(self):
        super().__init__()
        self.opened = []

    @QtCore.pyqtSlot(QtCore.QUrl)
    def record(self, url):
        self.opened.append(url.toString())


def _message_browser(dialog):
    browsers = dialog.findChildren(QtWidgets.QTextBrowser)
    assert len(browsers) == 1
    return browsers[0]


@pytest.mark.parametrize('url', [
    'https://www.example.com/wiki/Page?a=1&b=2#section',
    'http://example.onion/path',
    'mailto:user@example.com',
])
def test_link_click_opens_exact_url(make_dialog, url):
    dialog = make_dialog(
        f'<p>message <a href="{url.replace("&", "&amp;")}">link text</a></p>')
    dialog.show()
    _APP.processEvents()
    browser = _message_browser(dialog)
    viewport = browser.viewport()
    point = next(
        (QtCore.QPoint(x, y)
         for y in range(0, viewport.height(), 4)
         for x in range(0, viewport.width(), 4)
         if browser.anchorAt(QtCore.QPoint(x, y))), None)
    assert point is not None, 'link is not visible in the dialog'

    recorder = _UrlRecorder()
    scheme = QtCore.QUrl(url).scheme()
    QtGui.QDesktopServices.setUrlHandler(scheme, recorder.record)
    try:
        QtTest.QTest.mouseClick(
            viewport, QtCore.Qt.MouseButton.LeftButton, pos=point)
        _APP.processEvents()
    finally:
        QtGui.QDesktopServices.unsetUrlHandler(scheme)
    assert recorder.opened == [url]
    assert 'link text' in browser.toPlainText(), 'message vanished after the click'


def test_dialog_does_not_load_image(make_dialog, image_sources):
    dialog = make_dialog(f'<p>before<img src="{image_sources["path"]}">after</p>')
    assert not _shows_image(_message_browser(dialog)), 'image was loaded'


if __name__ == '__main__':
    sys.exit(pytest.main([__file__, '-v']))
