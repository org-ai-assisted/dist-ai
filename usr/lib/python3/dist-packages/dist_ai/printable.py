## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""One display filter for untrusted text (page content, file names, exception messages, OCR)."""


def printable(value: object) -> str:
    """VALUE as one line that cannot act on a terminal: every non-printable character -- control
    (ESC, CR, LF, C1), bidi override, zero-width, line/paragraph separator, lone surrogate --
    becomes its backslash escape, so the text stays identifiable. Printable Unicode is kept.

    Apply to a DISPLAY copy at the print, never to a value also used as a key or a path."""
    return "".join(
        ch if ch.isprintable() else ch.encode("unicode_escape").decode("ascii")
        for ch in str(value))
