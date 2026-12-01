#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Regression: the integration harnesses must exit on their PASS/FAIL verdict DETERMINISTICALLY
-- flush stdout, then os._exit(code) -- BEFORE app.exec_() returns into PyQt5's QApplication /
QSystemTrayIcon / QMenu teardown.

The bash orchestrator (sdwdate-gui-tests-integration) keys pass/fail off the harness PROCESS
EXIT CODE, not the printed PASS/FAIL token. So a tray-teardown segfault on interpreter shutdown
-- happening AFTER a PASS verdict was already decided and printed -- would flip the exit code
and count a passed test as a product FAIL (observed as a nondeterministic 1-of-3 flake on a
loaded host: three structurally-identical tray teardowns, exactly one flipped).

Structural, same tradeoff as wl_headless_bringup_lock_test.sh: these tokens are subtle and easy
to drop in a refactor, and a functional repro would need to force a nondeterministic teardown
crash. Non-tautological: drop the os._exit / flush and this fails.
"""

import os
import re
import unittest

HERE = os.path.dirname(os.path.realpath(__file__))
HARNESSES = (
    os.path.join(HERE, 'integration', 'x11_click_harness.py'),
    os.path.join(HERE, 'integration', 'wayland_menu_harness.py'),
)


class DeterministicVerdictExit(unittest.TestCase):
    def test_harnesses_exit_verdict_via_os_exit(self) -> None:
        for path in HARNESSES:
            with self.subTest(harness=os.path.basename(path)):
                with open(path, encoding='utf-8') as fh:
                    src = fh.read()
                self.assertRegex(
                    src, r'(?m)^import os$',
                    f'{path}: must import os for the deterministic verdict exit')
                ## Match UNCOMMENTED statements: a leading '#' breaks the `^[ \t]*` anchor, while a
                ## TRAILING inline comment (e.g. '# pylint: disable=protected-access' on os._exit --
                ## the harnesses already carry pylint pragmas) is allowed via the optional `(#.*)?`.
                ## Require flush BEFORE os._exit. SCOPE: a text scan cannot prove REACHABILITY, so a
                ## verdict placed after an earlier return/sys.exit or wrapped in a string is out of
                ## scope (a refactor does not do that by accident); it catches the realistic drop,
                ## comment-out, or mis-order of the verdict exit.
                exit_m = re.search(r'(?m)^[ \t]*os\._exit\(code\)[ \t]*(#.*)?$', src)
                flush_m = re.search(r'(?m)^[ \t]*sys\.stdout\.flush\(\)[ \t]*(#.*)?$', src)
                self.assertIsNotNone(
                    exit_m,
                    f'{path}: the verdict must exit via an UNCOMMENTED os._exit(code), not fall '
                    f'through to sys.exit(app.exec_()) and PyQt5 teardown')
                self.assertIsNotNone(
                    flush_m,
                    f'{path}: must flush stdout on an UNCOMMENTED line (it skips stdio buffering)')
                assert exit_m is not None and flush_m is not None
                self.assertLess(
                    flush_m.start(), exit_m.start(),
                    f'{path}: sys.stdout.flush() must come BEFORE os._exit(code)')


if __name__ == '__main__':
    unittest.main()
