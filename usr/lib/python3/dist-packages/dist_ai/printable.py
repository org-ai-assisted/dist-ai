## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""One display filter for untrusted text (page content, file names, exception messages, OCR)."""

import re

# Characters str.isprintable() accepts although a terminal draws nothing for them: Unicode
# Default_Ignorable_Code_Point (combining grapheme joiner, Hangul fillers, variation selectors)
# and the blank braille pattern.
_INVISIBLE = re.compile(
    r"[\u034f\u115f\u1160\u17b4\u17b5\u180b-\u180f\u2800\u3164\ufe00-\ufe0f\uffa0"
    r"\U000e0100-\U000e01ef]")


def printable(value: object) -> str:
    """VALUE as one line that cannot act on a terminal: every non-printable character -- control
    (ESC, CR, LF, C1), bidi override, zero-width or invisible, line/paragraph separator, lone
    surrogate -- becomes its backslash escape, so the text stays identifiable. Printable Unicode
    is kept.

    Apply to a DISPLAY copy at the print, never to a value also used as a key or a path."""
    return "".join(
        ch if ch.isprintable() and not _INVISIBLE.match(ch)
        else ch.encode("unicode_escape").decode("ascii")
        for ch in str(value))
