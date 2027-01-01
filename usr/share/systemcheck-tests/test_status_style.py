#!/usr/bin/python3 -Bsu

## Copyright (C) 2027 - 2027 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Style of the 'Label: STATUS' lines: 'OK.' or ONE colored word. Orange means acceptable but
not perfect, so it is for info lines only; warnings and errors are red.

Simple text match of emit_status_line calls with a literal severity, color and status word.
A call that computes one of them (check_tirdad_module) needs a scenario test.
"""

import re
import unittest
from pathlib import Path

from systemcheck_testlib import systemcheck_dir

CALL = re.compile(
    r'emit_status_line (info|warning|error) [^\n]*?(?:\\\n[^\n]*?)?'
    r' ?\b(green|orange|yellow|red) (?:\\\n *)?"([^"]*)"')


class TestStatusStyle(unittest.TestCase):

    def _calls(self):
        for path in sorted(Path(systemcheck_dir()).glob('check_*.bsh')):
            for severity, color, status in CALL.findall(path.read_text(encoding='utf-8')):
                yield path.name, severity, color, status

    def test_calls_are_found(self) -> None:
        self.assertGreater(len(list(self._calls())), 40)

    def test_one_word(self) -> None:
        for name, _, _, status in self._calls():
            if status == '${level_word}':
                continue
            with self.subTest(file=name, status=status):
                self.assertRegex(status, r'^(OK\.|[A-Za-z]+)$')

    def test_color_matches_severity(self) -> None:
        for name, severity, color, status in self._calls():
            with self.subTest(file=name, status=status):
                if severity == 'info':
                    self.assertIn(color, ('green', 'orange'))
                else:
                    self.assertEqual(color, 'red')


if __name__ == '__main__':
    unittest.main()
