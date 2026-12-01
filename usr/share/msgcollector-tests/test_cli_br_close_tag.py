#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Regression: msgcollector's CLI markup translator (cli_translate_gui_markup) must
render a '<br></br>' break as a single newline and leave NO literal '</br>' in the
terminal output.

THE BUG: the translator turned '<br>'/'<br/>'/'<br />' into a newline with
`sed 's#...<br ?/?>...#\\n#'`, which does NOT match the separate close tag
'</br>'. Several callers write the break as '<br></br>' (msgcollector's own
error_handler and msgdispatcher, and a systemcheck hardening message), so the
close tag printed LITERALLY as '</br>' in the terminal. Fixed by deleting a stray
'</br>' BEFORE the '<br>'-to-newline pass (deleting after would eat the inserted
newline as the close tag's leading whitespace).

Drives the REAL cli_translate_gui_markup via msgcollector_testlib (the fuzzer's
run_translate entry), color disabled. No synthetic copy.
"""

import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import msgcollector_testlib as T


def _translate(message: str):
    body = ('green="" yellow="" red="" reset=""\n'
            'cli_translate_gui_markup "$1"')
    proc = T.run_sourced(T.msgcollector_script(), ('cli_translate_gui_markup',),
                         body, message)
    return proc.returncode, proc.stdout


class CliBrCloseTag(unittest.TestCase):
    def test_br_close_tag_is_one_newline_no_literal(self) -> None:
        rc, out = _translate('alpha<br></br>beta')
        self.assertEqual(rc, 0, f"cli_translate_gui_markup exit {rc}")
        self.assertNotIn(
            '</br>', out,
            f"literal </br> survived into CLI output: {out!r}")
        self.assertEqual(
            out, 'alpha\nbeta',
            f"'<br></br>' must become exactly one newline: {out!r}")

    def test_self_closing_br_unaffected(self) -> None:
        ## The already-correct form stays a single newline (no regression).
        rc, out = _translate('alpha<br/>beta')
        self.assertEqual(rc, 0)
        self.assertEqual(out, 'alpha\nbeta', f"{out!r}")

    def test_adjacent_breaks_not_merged(self) -> None:
        ## codex/grok: collapsing '<br></br>' straight to a newline let the next
        ## rule's leading whitespace eat it, merging two explicit breaks into one.
        ## '<br></br>' must reduce to a single '<br>' so the blank line survives.
        rc, out = _translate('first<br></br><br>second')
        self.assertEqual(rc, 0, f"exit {rc}")
        self.assertEqual(
            out, 'first\n\nsecond',
            f"two explicit breaks must stay two newlines: {out!r}")

    def test_whitespace_between_tags_is_one_break(self) -> None:
        ## codex/grok: HTML whitespace between the open and close ('<br> </br>')
        ## missed the tight pair match, leaving a stray close / extra blank line.
        ## The pair tolerates whitespace, so it stays exactly one break.
        rc, out = _translate('first<br> </br>\nsecond')
        self.assertEqual(rc, 0, f"exit {rc}")
        self.assertNotIn('</br>', out, f"stray </br> survived: {out!r}")
        self.assertEqual(
            out, 'first\nsecond',
            f"'<br> </br>' must be exactly one newline, no blank line: {out!r}")

    def test_split_close_tag_does_not_forge_newline(self) -> None:
        ## grok: a GLOBAL '</br>' delete would glue '<' + '</br>' + 'br>' into a
        ## '<br>' and forge a newline the raw text never had -- in CLI mode only the
        ## first line gets the '[TYPE] [id]' prefix, so a forged second line reads as
        ## an unprefixed status line. The pair-collapse (vs global delete) must NOT
        ## synthesize a break here: the input has no literal '<br>'/'<br></br>'.
        rc, out = _translate('status OK<</br>br>ERROR: compromised')
        self.assertEqual(rc, 0, f"exit {rc}")
        self.assertNotIn(
            '\n', out,
            f"must not forge a line break from a split close tag: {out!r}")


if __name__ == '__main__':
    unittest.main()
