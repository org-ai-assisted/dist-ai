#!/usr/bin/python3 -Bsu
## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""US Set-1 (AT scancode set 1) make-code tables + lookups.

ONE home for the tables so the two guest-keyboard drivers cannot drift:
  - vbox-ctl-local injects raw make+break scancodes via vboxapi putScancodes, so it
    appends the break code (make | 0x80) itself;
  - kvm-ctl-local injects via `virsh send-key --codeset atset1`, which PRESSES the given
    keycodes and RELEASES them itself, so it sends make codes only (no break).
Each backend keeps its own make/break SEQUENCING (it differs by injection API); only the
tables + the char/key -> make-code lookups are shared here. Pure module, no deps, so both
executables (no .py extension, loaded by SourceFileLoader) import it and it stays unit-
testable on a host without any hypervisor bindings.
"""

BREAK_BIT = 0x80
SHIFT_MAKE = 0x2a
SHIFT_BREAK = SHIFT_MAKE | BREAK_BIT  # 0xaa
## Extended-key prefix: a navigation/edit key or a right-hand modifier is sent as
## [EXT_PREFIX, make] / [EXT_PREFIX, make | BREAK_BIT] (the set-1 "E0" grey-key escape).
EXT_PREFIX = 0xe0

## US set-1 make scancodes for every UNSHIFTED printable key; break = make | BREAK_BIT.
MAKE = {
    'a': 0x1e, 'b': 0x30, 'c': 0x2e, 'd': 0x20, 'e': 0x12, 'f': 0x21, 'g': 0x22,
    'h': 0x23, 'i': 0x17, 'j': 0x24, 'k': 0x25, 'l': 0x26, 'm': 0x32, 'n': 0x31,
    'o': 0x18, 'p': 0x19, 'q': 0x10, 'r': 0x13, 's': 0x1f, 't': 0x14, 'u': 0x16,
    'v': 0x2f, 'w': 0x11, 'x': 0x2d, 'y': 0x15, 'z': 0x2c,
    '0': 0x0b, '1': 0x02, '2': 0x03, '3': 0x04, '4': 0x05, '5': 0x06, '6': 0x07,
    '7': 0x08, '8': 0x09, '9': 0x0a,
    ' ': 0x39, '-': 0x0c, '=': 0x0d, '[': 0x1a, ']': 0x1b, '\\': 0x2b,
    ';': 0x27, "'": 0x28, '`': 0x29, ',': 0x33, '.': 0x34, '/': 0x35,
}
## Shifted printable -> the unshifted key that yields it with Shift held (so the full
## ASCII command set -- $ > | ; ( ) etc. -- can be typed, needed to drive a shell in-guest).
SHIFTED = {
    '!': '1', '@': '2', '#': '3', '$': '4', '%': '5', '^': '6', '&': '7',
    '*': '8', '(': '9', ')': '0', '_': '-', '+': '=', '{': '[', '}': ']',
    '|': '\\', ':': ';', '"': "'", '~': '`', '<': ',', '>': '.', '?': '/',
}
## Named non-printable keys for a chord (modifiers + function/navigation keys): set-1 MAKE
## codes. Lets a caller express a key combo by NAME -- 'ctrl alt f2' to switch a virtual
## terminal -- instead of hand-coding scancodes.
CHORD_MAKE = {
    'ctrl': 0x1d, 'lctrl': 0x1d, 'alt': 0x38, 'lalt': 0x38,
    'shift': 0x2a, 'lshift': 0x2a,
    'enter': 0x1c, 'esc': 0x01, 'tab': 0x0f, 'backspace': 0x0e, 'space': 0x39,
    'f1': 0x3b, 'f2': 0x3c, 'f3': 0x3d, 'f4': 0x3e, 'f5': 0x3f, 'f6': 0x40,
    'f7': 0x41, 'f8': 0x42, 'f9': 0x43, 'f10': 0x44, 'f11': 0x57, 'f12': 0x58,
}
## Basic (single-byte) named non-printable keys, for a key/press encoder. enter/esc/tab/
## backspace/space also appear in CHORD_MAKE (they double as chord keys).
NAMED = {
    'enter': 0x1c, 'esc': 0x01, 'backspace': 0x0e, 'tab': 0x0f, 'space': 0x39,
}
## Extended (E0-prefixed) named keys: the navigation + edit cluster and the right-hand
## modifiers. The grey-key make is the SAME base code as the keypad twin; the EXT_PREFIX
## is what distinguishes it. Values are the base make code (prefix applied by the lookups).
NAMED_EXT = {
    'up': 0x48, 'down': 0x50, 'left': 0x4b, 'right': 0x4d,
    'home': 0x47, 'end': 0x4f, 'pageup': 0x49, 'pagedown': 0x51,
    'pgup': 0x49, 'pgdn': 0x51, 'insert': 0x52, 'delete': 0x53,
    'ins': 0x52, 'del': 0x53,
    'rctrl': 0x1d, 'ralt': 0x38,
}


def char_make(char):
    """(make_code, needs_shift) for a printable CHAR. Uppercase letters and the shifted
    symbol set need Shift held. Raises ValueError on a char with no US-keyboard scancode.

    The ValueError message NEVER echoes the offending char: this runs on in-guest `type`
    input that may be a LUKS passphrase, so a leaked byte in an exception / log is a
    CWE-532 disclosure. Callers that need to report which char is theirs to add safely."""
    if char in SHIFTED:
        base, shift = SHIFTED[char], True
    elif char.isupper():
        base, shift = char.lower(), True
    else:
        base, shift = char, False
    make = MAKE.get(base)
    if make is None:
        raise ValueError('character has no US-keyboard scancode')
    return make, shift


def chord_key_make_bytes(key):
    """Make-code BYTE SEQUENCE for a chord/named KEY: [make] for a single-byte key, or
    [EXT_PREFIX, make] for an E0-prefixed navigation/edit/right-modifier key. Accepts a
    CHORD_MAKE name (modifier/function), a NAMED_EXT name (nav/edit/right-mod), or a single
    printable key from MAKE -- e.g. 'ctrl'/'f2'/'up'/'c'. Case-insensitive. Raises
    ValueError on an unknown key."""
    k = key.lower()
    if k in NAMED_EXT:
        return [EXT_PREFIX, NAMED_EXT[k]]
    code = CHORD_MAKE.get(k)
    if code is None:
        code = MAKE.get(k)
    if code is None:
        raise ValueError('no scancode for chord key %r' % (key,))
    return [code]


def break_bytes(make_seq):
    """BREAK sequence for a make BYTE SEQUENCE from chord_key_make_bytes: the EXT_PREFIX is
    preserved and the BREAK_BIT is set on the make code (never on the prefix)."""
    if make_seq[0] == EXT_PREFIX:
        return [EXT_PREFIX, make_seq[1] | BREAK_BIT]
    return [make_seq[0] | BREAK_BIT]
