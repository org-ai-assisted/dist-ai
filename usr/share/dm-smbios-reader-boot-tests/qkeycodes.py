#!/usr/bin/python3 -Bsu
## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""US-keyboard char/key -> QEMU QKeyCode NAME lookups, for the KVM input path.

kvm-ctl-local injects keyboard via QMP `input-send-event` key events, whose KeyValue is a
QKeyCode NAME ('a', 'ret', 'up', 'ctrl', ...) with an explicit down/up (make/break) flag.
That is the ecosystem-idiomatic QEMU/libvirt headless key path (libvirt itself drives
input-send-event internally): it gives TRUE make+break -- so modifiers can be held around an
inner key and navigation keys (arrows, Home/End/PgUp/PgDn, Delete/Insert) work -- none of
which `virsh send-key`'s timed-tap could do. No set-1 scancodes here: QKeyCode names are the
native language of this channel, so the translation layer vbox-ctl-local still needs
(set1_scancodes, for vboxapi putScancodes) is not shared onto this path.

Pure module, no deps, so kvm-ctl-local (an executable with no .py extension, loaded by
SourceFileLoader) imports it and it stays unit-testable on a host without any hypervisor.
"""

SHIFT_QCODE = 'shift'

## US make QKeyCode for every UNSHIFTED printable key. Letters + digits ARE their own
## QKeyCode name ('a', '1'); punctuation/space have symbolic names.
_PUNCT_QCODE = {
    ' ': 'spc', '-': 'minus', '=': 'equal', '[': 'bracket_left', ']': 'bracket_right',
    '\\': 'backslash', ';': 'semicolon', "'": 'apostrophe', '`': 'grave_accent',
    ',': 'comma', '.': 'dot', '/': 'slash',
}
## Shifted printable -> the unshifted key that yields it with Shift held (the full US ASCII
## command set -- $ > | ; ( ) etc. -- so a shell can be driven in-guest). Mirrors
## set1_scancodes.SHIFTED exactly (same US layout), just resolved to QKeyCode names.
_SHIFTED = {
    '!': '1', '@': '2', '#': '3', '$': '4', '%': '5', '^': '6', '&': '7',
    '*': '8', '(': '9', ')': '0', '_': '-', '+': '=', '{': '[', '}': ']',
    '|': '\\', ':': ';', '"': "'", '~': '`', '<': ',', '>': '.', '?': '/',
}
## Named non-printable keys for chord/key, mapped to their QKeyCode (with usability aliases).
## Includes modifiers, function AND navigation keys -- the navigation set (arrows, Home/End/
## PgUp/PgDn, Delete/Insert, Super) is what the make-only send-key path could not express.
NAMED_QCODE = {
    'ctrl': 'ctrl', 'lctrl': 'ctrl', 'rctrl': 'ctrl_r',
    'alt': 'alt', 'lalt': 'alt', 'ralt': 'alt_r',
    'shift': 'shift', 'lshift': 'shift', 'rshift': 'shift_r',
    'super': 'meta_l', 'meta': 'meta_l', 'win': 'meta_l',
    'enter': 'ret', 'ret': 'ret', 'esc': 'esc', 'tab': 'tab',
    'backspace': 'backspace', 'space': 'spc', 'spc': 'spc',
    'up': 'up', 'down': 'down', 'left': 'left', 'right': 'right',
    'home': 'home', 'end': 'end',
    'pgup': 'pgup', 'pageup': 'pgup', 'pgdn': 'pgdn', 'pagedown': 'pgdn',
    'delete': 'delete', 'del': 'delete', 'insert': 'insert', 'ins': 'insert',
    'f1': 'f1', 'f2': 'f2', 'f3': 'f3', 'f4': 'f4', 'f5': 'f5', 'f6': 'f6',
    'f7': 'f7', 'f8': 'f8', 'f9': 'f9', 'f10': 'f10', 'f11': 'f11', 'f12': 'f12',
}


def _unshifted_qcode(base):
    """QKeyCode for a single UNSHIFTED printable BASE char ('a', '4', '-'), or None.
    Rejects a BASE that is not exactly one char: some Unicode lowercases to MULTIPLE code
    points (e.g. U+0130 -> 'i' + U+0307), which must NOT pass the a-z range test as a bogus
    multi-char qcode -- QEMU would reject it and its error would echo the normalized secret."""
    if len(base) != 1:
        return None
    if base in _PUNCT_QCODE:
        return _PUNCT_QCODE[base]
    if ('a' <= base <= 'z') or ('0' <= base <= '9'):
        return base
    return None


def char_qcode(char):
    """(qcode_name, needs_shift) for a printable CHAR. Uppercase letters and the shifted
    symbol set need Shift held.

    The ValueError message NEVER echoes the offending char: this runs on in-guest `type`
    input that may be a LUKS passphrase, so a leaked byte in an exception / log is a
    CWE-532 disclosure (mirrors set1_scancodes.char_make)."""
    if char in _SHIFTED:
        base, shift = _SHIFTED[char], True
    elif char.isascii() and char.isupper():
        ## ASCII-only: a non-ASCII uppercase char whose .lower() FOLDS to an ASCII letter
        ## (U+212A KELVIN SIGN -> 'k', the letterlike-symbols class) must NOT be silently
        ## coerced to that key -- it has no US-keyboard key, so it falls through to raise.
        base, shift = char.lower(), True
    else:
        base, shift = char, False
    qcode = _unshifted_qcode(base)
    if qcode is None:
        raise ValueError('character has no US-keyboard scancode')
    return qcode, shift


def chord_key_qcode(key):
    """QKeyCode for a chord/key KEY -- a name from NAMED_QCODE (modifier / function /
    navigation) OR a single printable key ('c', '2', '/'). Case-insensitive. Raises
    ValueError on an unknown key (the key NAME is not secret, so it is echoed, unlike
    char_qcode's passphrase-bearing input)."""
    lowered = key.lower()
    if lowered in NAMED_QCODE:
        return NAMED_QCODE[lowered]
    if len(key) == 1:
        qcode = _unshifted_qcode(lowered)
        if qcode is not None:
            return qcode
    raise ValueError('no QKeyCode for chord key %r' % (key,))
