#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Offscreen-Qt regression check for backlight_tool_dist's ErrorWindow.

Qt 6.14 flip (QLabel default AutoText -> PlainText): ErrorWindow renders HTML
(<br>, <pre>), so its label must declare RichText explicitly, else the markup
shows as literal tags. The real backlight_tool_dist module is imported and the
window constructed offscreen -- never copied.

NOT guarded here: a static audit that every ErrorWindow call site html.escape's
its traceback / subprocess output. A reliable version is an escaping analysis
(reinventing a parser the repo rules forbid) -- a simple AST form both MISSES
non-html escapers and aliased values and FALSE-FLAGS len()/keyword forms, i.e.
lies in both directions. The escape is enforced in review; the right future
guard is behavioural (drive the real error path with a monkeypatched
ErrorWindow + markup-bearing failure, assert the captured text is escaped),
which backlight's argv / sysfs / subprocess / app.exec main loop makes a larger
effort than this change.
"""

import sys

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import QApplication

import backlight_tool_dist.backlight_tool_dist as backlight


def check_error_window_declares_rich_text():
    _app = QApplication.instance() or QApplication([])
    window = backlight.ErrorWindow("<pre>trace &amp; &lt;x&gt;</pre>")
    try:
        if window.error_label.textFormat() != Qt.TextFormat.RichText:
            return "ErrorWindow label lost explicit RichText; HTML renders literally"
    finally:
        window.close()
    return None


def main():
    result = check_error_window_declares_rich_text()
    status = "FAIL" if result else "pass"
    print(
        f"{status}: check_error_window_declares_rich_text"
        + (f" -- {result}" if result else "")
    )
    if result:
        sys.exit(1)
    print("1 pass, 0 fail, 0 skip")


if __name__ == "__main__":
    main()
