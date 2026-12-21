#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Offscreen-Qt regression checks for backlight_tool_dist's ErrorWindow.

1. Qt 6.14 flip (QLabel default AutoText -> PlainText): ErrorWindow renders HTML
   (<br>, <pre>), so its label must declare RichText explicitly.
2. HTML injection tripwire: a traceback (traceback.format_exc()) or subprocess
   stream (.stdout / .stderr) interpolated or concatenated directly into an
   ErrorWindow argument must be wrapped in html.escape. Checked against the
   module's real AST (python's own parser -- no grammar is reimplemented). Scope
   stated honestly: it checks each dangerous value individually (a compound
   expression that escapes one stream but not another is caught) but does NOT
   follow a value aliased through an intermediate variable -- a regression
   tripwire for the direct sink, not a total escaping proof.

Driven by backlight_error_window_test.sh (sets PYTHONPATH + offscreen Qt). The
real backlight_tool_dist module is imported, never copied.
"""

import ast
import sys
from pathlib import Path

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


def check_error_text_interpolations_are_escaped():
    source = Path(backlight.__file__).read_text(encoding="utf-8")
    tree = ast.parse(source)
    problems = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        name = None
        if isinstance(func, ast.Name):
            name = func.id
        elif isinstance(func, ast.Attribute):
            name = func.attr
        if name != "ErrorWindow":
            continue
        ## The error_text sits anywhere in the call (f-string, "..." + x
        ## concatenation, .format(), or a direct argument). Build the escaped-set
        ## over the WHOLE call, then flag any traceback / subprocess-stream value
        ## not inside an escape(...) call -- per value, so a compound expression
        ## that escapes one stream but not another is still caught.
        escaped = set()
        for sub in ast.walk(node):
            if not isinstance(sub, ast.Call):
                continue
            sfunc = sub.func
            sname = sfunc.id if isinstance(sfunc, ast.Name) else (
                sfunc.attr if isinstance(sfunc, ast.Attribute) else None)
            if sname == "escape":
                for arg in sub.args:
                    for inner in ast.walk(arg):
                        escaped.add(id(inner))
        for sub in ast.walk(node):
            dangerous = (
                isinstance(sub, ast.Call)
                and isinstance(sub.func, ast.Attribute)
                and sub.func.attr == "format_exc"
            ) or (
                isinstance(sub, ast.Attribute)
                and sub.attr in ("stdout", "stderr")
            )
            if dangerous and id(sub) not in escaped:
                segment = ast.get_source_segment(source, sub) or ""
                problems.append((sub.lineno, segment))
    if problems:
        return f"unescaped ErrorWindow interpolation(s): {problems}"
    return None


def main():
    failures = []
    for check in (
        check_error_window_declares_rich_text,
        check_error_text_interpolations_are_escaped,
    ):
        result = check()
        status = "FAIL" if result else "pass"
        print(f"{status}: {check.__name__}" + (f" -- {result}" if result else ""))
        if result:
            failures.append(result)
    if failures:
        sys.exit(1)
    print("2 pass, 0 fail, 0 skip")


if __name__ == "__main__":
    main()
