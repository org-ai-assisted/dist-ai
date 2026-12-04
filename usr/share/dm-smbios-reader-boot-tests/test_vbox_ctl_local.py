#!/usr/bin/python3 -Bsu
## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""Unit tests for vbox-ctl-local: the pure, host-only logic -- set-1 make+break scancode
encoding (shared with kvm-ctl-local via set1_scancodes), chord make/break ordering, and the
redact-on-unmappable-char guard that keeps `type`/`type-stdin` from echoing a secret byte
(CWE-532). No vboxapi, no running VM: the vboxapi import is lazy (inside _console), so the
module loads for these pure tests on a host without the VirtualBox bindings.

Loaded with SourceFileLoader because vbox-ctl-local is an executable with no .py extension.
"""
import importlib.machinery
import importlib.util
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
TOOL = HERE / 'vbox-ctl-local'


def _load(name, path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


VC = _load('vbox_ctl_local', TOOL)

BREAK = 0x80


# --- set-1 make+break encoding (vboxapi putScancodes appends the break itself) ----------------
def test_text_scancodes_make_then_break():
    ## 'a' = make, break; 'A' = shift-make, a-make, a-break, shift-break (shift wraps the key).
    assert VC.text_scancodes('a') == [0x1e, 0x1e | BREAK]
    assert VC.text_scancodes('A') == [0x2a, 0x1e, 0x1e | BREAK, 0x2a | BREAK]
    assert VC.text_scancodes('$') == [0x2a, 0x05, 0x05 | BREAK, 0x2a | BREAK]
    assert VC.text_scancodes('') == []


def test_chord_scancodes_make_forward_break_reverse():
    ## makes in order, breaks in REVERSE so a modifier is released last (held around the key).
    assert VC.chord_scancodes(['ctrl', 'c']) == [0x1d, 0x2e, 0x2e | BREAK, 0x1d | BREAK]
    assert VC.chord_scancodes(['ctrl', 'alt', 'f2']) == [
        0x1d, 0x38, 0x3c, 0x3c | BREAK, 0x38 | BREAK, 0x1d | BREAK]


def test_chord_scancodes_extended_nav_key():
    ## A navigation key is E0-prefixed on BOTH make and break (set-1 grey-key escape); the
    ## prefix never carries the BREAK_BIT. Parity with KVM, whose qkeycodes path already has
    ## nav keys. (Old code raised ValueError on 'up' -- nav keys were absent from the table.)
    assert VC.chord_scancodes(['up']) == [0xe0, 0x48, 0xe0, 0x48 | BREAK]
    ## held around a modifier: ctrl down, E0 up down, E0 up up, ctrl up.
    assert VC.chord_scancodes(['ctrl', 'up']) == [
        0x1d, 0xe0, 0x48, 0xe0, 0x48 | BREAK, 0x1d | BREAK]


def test_chord_scancodes_rejects_unmapped():
    with pytest.raises(ValueError):
        VC.chord_scancodes(['ctrl', 'nope'])


def test_key_scancodes_taps_named_keys_in_turn():
    ## `key` now takes NAMED keys (parity with KVM key_events), each a make+break tap in turn;
    ## a nav key keeps its E0 prefix. Raw hex moved to the `scancode` verb. (Old `key` took raw
    ## hex and key_scancodes did not exist.)
    assert VC.key_scancodes(['down', 'enter']) == [
        0xe0, 0x50, 0xe0, 0x50 | BREAK, 0x1c, 0x1c | BREAK]


def test_key_scancodes_rejects_unmapped():
    with pytest.raises(ValueError):
        VC.key_scancodes(['nope'])


# --- redact-on-unmappable: type/type-stdin never echo a secret byte (CWE-532) -----------------
def test_text_scancodes_or_redact_passthrough():
    ## a mappable string returns exactly text_scancodes(text) -- the guard is transparent.
    assert VC.text_scancodes_or_redact('type', 'ab') == VC.text_scancodes('ab')


def test_text_scancodes_or_redact_unmappable_returns_none_and_hides_byte(capsys):
    ## a tab has no US scancode and stands in for a secret passphrase byte. The guard returns
    ## None (caller clean-exits 2) and the stderr note NEVER echoes the offending char -- not
    ## even via the sanitized char_make ValueError (which no longer carries the char repr).
    assert VC.text_scancodes_or_redact('type-stdin', 'pw\tword') is None
    err = capsys.readouterr().err
    assert 'redacted' in err
    assert '\t' not in err and 'word' not in err


if __name__ == '__main__':
    raise SystemExit(pytest.main([__file__, '-v']))
