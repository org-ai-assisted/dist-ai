#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Offscreen-Qt regression checks for backlight_tool_dist's ErrorWindow.

1. Qt 6.14 flip (QLabel default AutoText -> PlainText): ErrorWindow renders HTML
   (<br>, <pre>), so its label must declare RichText explicitly, else the markup
   shows as literal tags.
2. HTML-injection guard, BEHAVIOURAL (not a source parser): apply_brightness()
   builds an ErrorWindow from subprocess stdout/stderr and from a traceback. This
   drives the REAL method with markup-bearing failures, captures the text the real
   ErrorWindow is constructed with, and asserts the injected markup is html.escape'd
   -- so dropping an html.escape at either sink FAILS here. A static escaping
   analysis was tried and removed: it reinvents a parser the repo rules forbid and
   lied both ways (missed non-html escapers / bare format_exc, false-flagged
   len()/keyword forms). The real module is imported, never copied.
"""

import sys
import types

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import QApplication

import backlight_tool_dist.backlight_tool_dist as backlight


## Hold the QApplication in a module global: an unreferenced QApplication([]) has
## its PyQt wrapper garbage-collected, and the next QWidget then aborts with
## "Must construct a QApplication before a QWidget".
_QAPP = None


def _app():
    global _QAPP
    _QAPP = QApplication.instance() or QApplication([])
    return _QAPP


def check_error_window_declares_rich_text():
    _app()
    window = backlight.ErrorWindow("<pre>trace &amp; &lt;x&gt;</pre>")
    try:
        if window.error_label.textFormat() != Qt.TextFormat.RichText:
            return "ErrorWindow label lost explicit RichText; HTML renders literally"
    finally:
        window.close()
    return None


def _drive_apply_brightness(run_stub):
    """
    Run the real BacklightToolWindow.apply_brightness() with subprocess.run
    replaced by run_stub, returning the list of texts the real ErrorWindow was
    constructed with. apply_brightness exec()s the dialog then sys.exit(1)s on an
    error, so ErrorWindow.exec is neutralised and SystemExit is swallowed.
    """
    _app()
    captured = []
    real_error_window = backlight.ErrorWindow

    class CapturingErrorWindow(backlight.ErrorWindow):
        def __init__(self, text, *args, **kwargs):
            captured.append(text)
            super().__init__(text, *args, **kwargs)

        def exec(self):
            return 0

    real_subprocess = backlight.subprocess
    backlight.ErrorWindow = CapturingErrorWindow
    backlight.subprocess = types.SimpleNamespace(run=run_stub)
    try:
        window = backlight.BacklightToolWindow(50)
        try:
            window.apply_brightness()
        except SystemExit:
            ## apply_brightness() calls sys.exit(1) after showing the error
            ## window; the window's exec() is neutralized above, so swallow the
            ## exit and let the caller assert on the captured text.
            pass
        finally:
            window.close()
    finally:
        backlight.ErrorWindow = real_error_window
        backlight.subprocess = real_subprocess
    return captured


def _markup_escaped(texts, payloads):
    ## payloads: (raw, escaped) pairs. Each raw must be absent from, and its
    ## escaped form present in, every captured ErrorWindow text.
    if not texts:
        return "apply_brightness built no ErrorWindow; the error path never ran"
    for text in texts:
        for raw, escaped in payloads:
            if raw in text:
                return f"raw markup {raw!r} reached a RichText ErrorWindow unescaped"
            if escaped not in text:
                return f"expected escaped {escaped!r} absent from ErrorWindow text"
    return None


def check_apply_brightness_escapes_subprocess_output():
    ## Distinct markup in BOTH stdout and stderr: apply_brightness escapes the two
    ## streams separately, so an html.escape dropped on EITHER must fail here.
    def _bad(*_args, **_kwargs):
        return types.SimpleNamespace(
            returncode=1, stdout="<img src=out>", stderr="<img src=err>")

    texts = _drive_apply_brightness(_bad)
    return _markup_escaped(
        texts,
        [("<img src=out>", "&lt;img src=out&gt;"),
         ("<img src=err>", "&lt;img src=err&gt;")])


def check_apply_brightness_escapes_traceback():
    def _raise(*_args, **_kwargs):
        raise RuntimeError("boom <img src=trace>")

    texts = _drive_apply_brightness(_raise)
    return _markup_escaped(texts, [("<img src=trace>", "&lt;img src=trace&gt;")])


def main():
    checks = (
        check_error_window_declares_rich_text,
        check_apply_brightness_escapes_subprocess_output,
        check_apply_brightness_escapes_traceback,
    )
    failures = []
    for check in checks:
        result = check()
        status = "FAIL" if result else "pass"
        print(f"{status}: {check.__name__}" + (f" -- {result}" if result else ""))
        if result:
            failures.append(result)
    if failures:
        sys.exit(1)
    print(f"{len(checks)} pass, 0 fail, 0 skip")


if __name__ == "__main__":
    main()
