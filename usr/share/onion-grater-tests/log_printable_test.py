#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Control port clients choose what onion-grater logs. Their control characters
must be shown as text; the layout other tests parse must stay as it is.

ONION_GRATER_REPO points at a checkout; onion_grater_testlib has the defaults.
"""

import contextlib
import io
import sys

import onion_grater_testlib


def logged(module, text):
    """Return what log() writes for text."""
    stream = io.StringIO()
    with contextlib.redirect_stderr(stream):
        module.log(text)
    return stream.getvalue()


def main():
    """Run all cases."""
    module = onion_grater_testlib.load_onion_grater()
    cases = [
        ("escape sequence", "GETINFO \x1b]0;t\x07 x", "GETINFO \\x1b]0;t\\x07 x\n"),
        ("literal backslash", "GETINFO \\x1b", "GETINFO \\\\x1b\n"),
        ("lone carriage return", "a\rb", "a\\rb\n"),
        ("C1 control and Unicode", "\x9b \u202e", "\\x9b \\u202e\n"),
        ("line layout", "rewrote:\r\n    a\n\tb", "rewrote:\n    a\n\tb\n"),
        ("plain command", "ADD_ONION NEW:BEST Port=1,'x'", "ADD_ONION NEW:BEST Port=1,'x'\n"),
    ]
    failed = 0
    for name, text, want in cases:
        got = logged(module, text)
        if got == want:
            print(f"PASS: {name}")
        else:
            failed += 1
            print(f"FAIL: {name}: {got!r}, want {want!r}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
