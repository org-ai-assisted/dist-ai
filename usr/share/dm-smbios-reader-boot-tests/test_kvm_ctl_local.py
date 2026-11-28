#!/usr/bin/python3 -Bsu
## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""Unit tests for kvm-ctl-local: the pure, host-only logic -- set-1 keycode encoding
(shared with vbox-ctl-local via set1_scancodes), virsh argv building, QMP input-send-event
construction + coordinate normalization, PPM parsing and PPM->PNG re-encoding, the click
press/release ordering, and the arg parser. No libvirt, no running domain: the one
subprocess seam (`_run`) is monkeypatched. Live key/mouse DELIVERY to a real SPICE domain
is covered by the on-OVH boot-and-drive test, not here.

Loaded with SourceFileLoader because kvm-ctl-local is an executable with no .py extension.
"""
import importlib.machinery
import importlib.util
import io
import os
import struct
import zlib
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
TOOL = HERE / 'kvm-ctl-local'


def _load(name, path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


KC = _load('kvm_ctl_local', TOOL)


# --- set-1 keycode encoding (make-only; send-key releases) -- shared tables, kvm sequencing --
def test_type_keyseqs_make_only():
    ## one send-key per char: make code only (no break bit), shift prepended for upper/symbol.
    assert KC.type_keyseqs('a') == [[0x1e]]
    assert KC.type_keyseqs('A') == [[0x2a, 0x1e]]
    assert KC.type_keyseqs('$') == [[0x2a, 0x05]]
    assert KC.type_keyseqs('>') == [[0x2a, 0x34]]
    assert KC.type_keyseqs(';') == [[0x27]]
    assert KC.type_keyseqs('') == []
    ## a word is a list of per-char presses.
    assert KC.type_keyseqs('ab') == [[0x1e], [0x30]]


def test_type_keyseqs_rejects_unmapped():
    with pytest.raises(ValueError):
        KC.type_keyseqs('\t')


def test_chord_keyseq():
    ## chord = all make codes held together (send-key releases); matches the vbox make set.
    assert KC.chord_keyseq(['ctrl', 'alt', 'f2']) == [0x1d, 0x38, 0x3c]
    assert KC.chord_keyseq(['Ctrl', 'C']) == [0x1d, 0x2e]
    assert KC.chord_keyseq(['enter']) == [0x1c]


def test_chord_keyseq_rejects_unmapped():
    with pytest.raises(ValueError):
        KC.chord_keyseq(['ctrl', 'nope'])


# --- shared tables: kvm make codes agree with the vbox driver (no drift) ----------------------
def test_shared_tables_match_vbox_make_codes():
    VC = _load('vbox_ctl_local_cmp', HERE / 'vbox-ctl-local')
    ## vbox text_scancodes('A') = [shift_make, a_make, a_break, shift_break]; the MAKE codes
    ## it uses must equal the kvm per-char make codes -- both import set1_scancodes.
    assert VC.text_scancodes('A')[:2] == [0x2a, 0x1e]
    assert KC.type_keyseqs('A') == [[0x2a, 0x1e]]
    ## vbox chord makes (first half) == kvm chord makes.
    vbox_chord = VC.chord_scancodes(['ctrl', 'alt', 'f2'])
    assert vbox_chord[:3] == KC.chord_keyseq(['ctrl', 'alt', 'f2'])


# --- virsh send-key argv ----------------------------------------------------------------------
def test_send_key_argv():
    argv = KC.send_key_argv('Whonix-Workstation', [0x2a, 0x1e])
    assert argv[0] == 'virsh'
    assert 'send-key' in argv and 'Whonix-Workstation' in argv
    i = argv.index('--codeset')
    assert argv[i + 1] == 'atset1'
    ## codes are decimal strings after the codeset.
    assert argv[-2:] == ['42', '30']


def test_send_key_argv_rejects_empty_and_overflow():
    with pytest.raises(ValueError):
        KC.send_key_argv('d', [])
    with pytest.raises(ValueError):
        KC.send_key_argv('d', list(range(KC.SEND_KEY_MAX + 1)))


def test_connect_uri_default_and_override(monkeypatch):
    monkeypatch.delenv('LIBVIRT_DEFAULT_URI', raising=False)
    assert KC._connect_uri() == 'qemu:///session'
    monkeypatch.setenv('LIBVIRT_DEFAULT_URI', 'qemu:///system')
    assert KC._connect_uri() == 'qemu:///system'


# --- QMP coordinate normalization + input-send-event ------------------------------------------
def test_abs_value_normalization():
    assert KC.abs_value(0, 1920) == 0
    assert KC.abs_value(1919, 1920) == KC.ABS_MAX
    ## midpoint ~ half of ABS_MAX.
    assert abs(KC.abs_value(959, 1920) - KC.ABS_MAX // 2) <= 32
    ## degenerate / out-of-range inputs are safe (no divide-by-zero, clamped).
    assert KC.abs_value(5, 1) == 0
    assert KC.abs_value(9999, 1920) == KC.ABS_MAX


def test_move_events_structure():
    events = KC.move_events(0, 0, 1920, 1080)
    assert events[0]['type'] == 'abs' and events[0]['data']['axis'] == 'x'
    assert events[1]['data']['axis'] == 'y'
    assert events[0]['data']['value'] == 0 and events[1]['data']['value'] == 0


def test_button_events():
    assert KC.button_events(1, True)[0]['data'] == {'down': True, 'button': 'left'}
    assert KC.button_events(2, False)[0]['data'] == {'down': False, 'button': 'right'}
    assert KC.button_events(4, True)[0]['data']['button'] == 'middle'
    ## a combined bitmask presses every set bit (VBox putMouseEventAbsolute parity).
    combined = KC.button_events(3, True)
    assert [e['data']['button'] for e in combined] == ['left', 'right']
    ## non-positive, an unknown bit (8), or a negative two's-complement mask (-1) is refused
    ## loudly -- never silently pressing left-only (9) / all buttons (-1) / nothing (0).
    for bad in (0, 8, 9, -1):
        with pytest.raises(ValueError):
            KC.button_events(bad, True)


def test_input_send_event_argv():
    argv = KC.input_send_event_argv('dom', KC.move_events(1, 2, 100, 100))
    assert 'qemu-monitor-command' in argv and 'dom' in argv
    import json
    payload = json.loads(argv[-1])
    assert payload['execute'] == 'input-send-event'
    assert payload['arguments']['events'][0]['type'] == 'abs'


# --- PPM parsing (virsh screenshot output) ----------------------------------------------------
def _ppm(width, height, fill=b'\x11\x22\x33'):
    return b'P6\n%d %d\n255\n' % (width, height) + fill * (width * height)


def test_parse_ppm_basic():
    w, h, maxval, pixels = KC.parse_ppm(_ppm(3, 2))
    assert (w, h, maxval) == (3, 2, 255)
    assert len(pixels) == 3 * 2 * 3


def test_parse_ppm_with_comment():
    data = b'P6\n# virsh screenshot\n4 2\n255\n' + b'\x00' * (4 * 2 * 3)
    w, h, _maxval, _pixels = KC.parse_ppm(data)
    assert (w, h) == (4, 2)


def test_parse_ppm_rejects_non_p6():
    with pytest.raises(ValueError):
        KC.parse_ppm(b'P3\n1 1\n255\n0 0 0\n')


# --- PPM -> PNG re-encode (parity with the vbox PNG screenshot) -------------------------------
def test_ppm_to_png_valid():
    png = KC.ppm_to_png(_ppm(2, 3))
    assert png[:8] == b'\x89PNG\r\n\x1a\n'
    ## IHDR starts at byte 8: len(4) + 'IHDR' + width,height.
    assert png[12:16] == b'IHDR'
    width, height = struct.unpack('>II', png[16:24])
    assert (width, height) == (2, 3)
    assert png[24] == 8 and png[25] == 2  # bit depth 8, colour type 2 (RGB)
    ## the IDAT round-trips to the filtered raster (filter byte 0 per scanline).
    idat_start = png.index(b'IDAT') + 4
    idat_len = struct.unpack('>I', png[idat_start - 8:idat_start - 4])[0]
    raw = zlib.decompress(png[idat_start:idat_start + idat_len])
    assert len(raw) == height * (1 + width * 3)
    assert raw[0] == 0  # first scanline filter type


def test_ppm_to_png_rejects_non_8bit():
    with pytest.raises(ValueError):
        KC.ppm_to_png(b'P6\n1 1\n65535\n' + b'\x00' * 6)


# --- click press/release ordering (never strands the button) ----------------------------------
def test_perform_pointer_press_release_order(monkeypatch):
    calls: list = []
    monkeypatch.setattr(KC, '_resolution', lambda domain: (1920, 1080))
    monkeypatch.setattr(KC, '_run', _recorder(calls))
    KC.perform_pointer('dom', 100, 200, True, 1, settle=0, hold=0, sleep=lambda _s: None)
    kinds = [_event_kind(a) for a in calls]
    ## move (abs), then button down, then button up -- in that order.
    assert kinds == ['abs', 'btn-down', 'btn-up']


def test_perform_pointer_releases_even_if_hold_raises(monkeypatch):
    calls: list = []
    monkeypatch.setattr(KC, '_resolution', lambda domain: (800, 600))
    monkeypatch.setattr(KC, '_run', _recorder(calls))

    ## raise on the HOLD (2nd sleep), AFTER the press dispatched -- so only the finally can
    ## still send the release. (A raise on the settle, before any press, correctly releases
    ## nothing.)
    state = {'n': 0}

    def _boom(_s):
        state['n'] += 1
        if state['n'] >= 2:
            raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        KC.perform_pointer('dom', 1, 1, True, 1, settle=0, hold=0, sleep=_boom)
    ## move, press, then the finally's release -- the button never strands down.
    assert [_event_kind(a) for a in calls] == ['abs', 'btn-down', 'btn-up']


def test_move_makes_no_button_event(monkeypatch):
    calls: list = []
    monkeypatch.setattr(KC, '_resolution', lambda domain: (640, 480))
    monkeypatch.setattr(KC, '_run', _recorder(calls))
    KC.perform_pointer('dom', 10, 10, False, 1, sleep=lambda _s: None)
    assert [_event_kind(a) for a in calls] == ['abs']


# --- parser -----------------------------------------------------------------------------------
def test_parser_verbs():
    p = KC._build_parser()
    assert p.parse_args(['d', 'res']).cmd == 'res'
    assert p.parse_args(['d', 'shot', '/out/x.png']).path == '/out/x.png'
    ns = p.parse_args(['d', 'click', '10', '20'])
    assert (ns.x, ns.y, ns.button) == (10, 20, 1)
    assert p.parse_args(['d', 'click', '1', '2', '2']).button == 2
    assert p.parse_args(['d', 'key', '0x1e', '0x9e']).codes == ['0x1e', '0x9e']
    assert p.parse_args(['d', 'chord', 'ctrl', 'c']).keys == ['ctrl', 'c']
    assert p.parse_args(['d', 'poweroff']).cmd == 'poweroff'


# --- main dispatch: keystrokes never echo text; verbs hit the right virsh subcommand ----------
def test_main_type_sends_per_char_and_never_echoes(monkeypatch, capsys):
    sent: list = []
    monkeypatch.setattr(KC, '_run', _recorder(sent))
    monkeypatch.setattr(KC.time, 'sleep', lambda _s: None)
    rc = KC.main(['Whonix-Workstation', 'type', 'aB'])
    assert rc == 0
    ## two send-key hops (one per char); 'B' carries the shift make.
    sendkeys = [a for a in sent if 'send-key' in a]
    assert len(sendkeys) == 2
    assert sendkeys[1][-2:] == ['42', '48']  # shift(0x2a=42), b(0x30=48)
    out = capsys.readouterr().out
    assert 'type: 2 char(s)' in out and 'aB' not in out


def test_main_poweroff_calls_destroy(monkeypatch, capsys):
    sent: list = []
    monkeypatch.setattr(KC, '_run', _recorder(sent))
    KC.main(['dom', 'poweroff'])
    assert any('destroy' in a and 'dom' in a for a in sent)
    assert 'poweroff: ok' in capsys.readouterr().out


def test_main_key_make_codes_per_press(monkeypatch):
    sent: list = []
    monkeypatch.setattr(KC, '_run', _recorder(sent))
    monkeypatch.setattr(KC.time, 'sleep', lambda _s: None)
    KC.main(['dom', 'key', '0x1e', '0x30'])
    sendkeys = [a for a in sent if 'send-key' in a]
    ## each make code is its OWN send-key (a sequence, not a chord), decimal keycodes.
    assert len(sendkeys) == 2
    assert sendkeys[0][-1] == '30' and sendkeys[1][-1] == '48'


def test_main_key_rejects_break_codes(monkeypatch, capsys):
    sent: list = []
    monkeypatch.setattr(KC, '_run', _recorder(sent))
    monkeypatch.setattr(KC.time, 'sleep', lambda _s: None)
    ## 0x9c = 0x1c | 0x80 (Enter break): a VBox-style make+break stream must be REFUSED, not
    ## silently mis-delivered to send-key (which does its own release).
    rc = KC.main(['dom', 'key', '0x1c', '0x9c'])
    assert rc == 2
    assert not [a for a in sent if 'send-key' in a]  # nothing injected
    assert 'BREAK' in capsys.readouterr().err


# --- helpers ----------------------------------------------------------------------------------
# --- QMP error reply is NOT a silent no-op (virsh exits 0 even on a QMP error) --------------
def test_qmp_raises_on_qmp_error_reply(monkeypatch):
    class _Err:
        returncode = 0
        stdout = b'{"error": {"class": "GenericError", "desc": "Input handler not found for abs"}}'
        stderr = b''

    monkeypatch.setattr(KC, '_run', lambda argv, **kw: _Err())
    with pytest.raises(RuntimeError):
        KC._qmp('dom', KC.move_events(1, 1, 100, 100))


def test_perform_pointer_propagates_qmp_error(monkeypatch):
    class _Err:
        returncode = 0
        stdout = b'{"error": {"desc": "Input handler not found for abs"}}'
        stderr = b''

    monkeypatch.setattr(KC, '_resolution', lambda domain: (800, 600))
    monkeypatch.setattr(KC, '_run', lambda argv, **kw: _Err())
    ## a domain with no tablet device must FAIL, not silently no-op the move.
    with pytest.raises(RuntimeError):
        KC.perform_pointer('dom', 1, 1, False, 1, sleep=lambda _s: None)


# --- screenshot stage must NOT pre-exist (O_EXCL-safe) ----------------------------------------
def test_screenshot_bytes_does_not_precreate_file(monkeypatch):
    seen = {}

    def fake_run(argv, **kw):
        ## virsh ... screenshot DOMAIN PATH --screen 0 : the output path must not yet exist.
        path = argv[argv.index('screenshot') + 2]
        seen['pre_exists'] = os.path.exists(path)
        with open(path, 'wb') as fh:
            fh.write(_ppm(2, 2))
        return _Ok()

    monkeypatch.setattr(KC, '_run', fake_run)
    data = KC._screenshot_bytes('dom')
    assert seen['pre_exists'] is False
    assert KC.parse_ppm(data)[:2] == (2, 2)


# --- screenshot format detection: virsh emits PNG (modern libvirt/qemu) OR P6 PPM (older) -----
def _png(width, height):
    return KC.ppm_to_png(_ppm(width, height))


def test_image_size_png():
    ## libvirt 11 `virsh screenshot` returns a PNG; dims come from its IHDR, not a PPM header.
    assert KC._image_size(_png(7, 5)) == (7, 5)


def test_image_size_ppm():
    assert KC._image_size(_ppm(4, 9)) == (4, 9)


def test_image_size_rejects_unknown_format():
    ## neither PNG nor P6 -> loud ValueError, never a silent/garbage size.
    with pytest.raises(ValueError):
        KC._image_size(b'GIF89a\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00')


def test_to_png_passes_png_through_unchanged():
    png = _png(3, 2)
    assert KC._to_png(png) is png  # identity: an already-PNG screenshot is not lossy-re-encoded


def test_to_png_reencodes_ppm():
    out = KC._to_png(_ppm(3, 2))
    assert out[:8] == b'\x89PNG\r\n\x1a\n' and out[12:16] == b'IHDR'


def test_main_res_from_png_screenshot(monkeypatch, capsys):
    ## res must read dims from a PNG screenshot (the live libvirt-11 format), not assume PPM.
    monkeypatch.setattr(KC, '_screenshot_bytes', lambda domain: _png(640, 480))
    assert KC.main(['dom', 'res']) == 0
    assert capsys.readouterr().out.strip() == '640 480'


def test_main_shot_writes_png_from_png_screenshot(monkeypatch, capsys, tmp_path):
    png = _png(16, 9)
    monkeypatch.setattr(KC, '_screenshot_bytes', lambda domain: png)
    out = tmp_path / 'shot.png'
    assert KC.main(['dom', 'shot', str(out)]) == 0
    assert out.read_bytes() == png  # PNG screenshot written through byte-for-byte
    assert 'shot 16x9' in capsys.readouterr().out


def test_main_shot_reencodes_ppm_screenshot(monkeypatch, capsys, tmp_path):
    monkeypatch.setattr(KC, '_screenshot_bytes', lambda domain: _ppm(5, 4))
    out = tmp_path / 'shot.png'
    assert KC.main(['dom', 'shot', str(out)]) == 0
    assert out.read_bytes()[:8] == b'\x89PNG\r\n\x1a\n'
    assert 'shot 5x4' in capsys.readouterr().out


# --- `type` redacts an unmappable char like type-stdin (clean exit 2, no traceback, no echo) --
def test_main_type_redacts_unmappable_char(monkeypatch, capsys):
    sent: list = []
    monkeypatch.setattr(KC, '_run', _recorder(sent))
    monkeypatch.setattr(KC.time, 'sleep', lambda _s: None)
    ## a tab has no US scancode; `type` must clean-exit 2 like type-stdin -- never an uncaught
    ## traceback that echoes the offending byte (it could be a passphrase char; CWE-532/214).
    rc = KC.main(['dom', 'type', 'pw\tx'])
    assert rc == 2
    err = capsys.readouterr().err
    assert 'redacted' in err and 'Traceback' not in err and '\t' not in err
    assert not [a for a in sent if 'send-key' in a]  # nothing injected


# --- type-stdin never echoes an unmappable secret byte ----------------------------------------
def test_main_type_stdin_redacts_unmappable_char(monkeypatch, capsys):
    sent: list = []
    monkeypatch.setattr(KC, '_run', _recorder(sent))
    monkeypatch.setattr(KC.time, 'sleep', lambda _s: None)
    ## a tab has no US scancode; it stands in for a secret byte. The error must NOT echo it.
    monkeypatch.setattr('sys.stdin', io.StringIO('pw\tword'))
    rc = KC.main(['dom', 'type-stdin'])
    assert rc == 2
    err = capsys.readouterr().err
    assert 'redacted' in err and '\t' not in err and 'word' not in err
    assert not [a for a in sent if 'send-key' in a]  # nothing injected


class _Ok:
    returncode = 0
    stdout = b''  # _qmp reads the QMP reply off stdout; an empty reply = no error
    stderr = b''


def _recorder(sink):
    """A `_run` stand-in that records each argv into SINK and returns a rc-0 result. (A
    lambda doing `sink.append(x) or _Ok()` trips mypy func-returns-value: append returns
    None.)"""
    def run(argv, **_kw):
        sink.append(argv)
        return _Ok()

    return run


def _event_kind(argv):
    """Classify an input-send-event argv by its single event for ordering assertions."""
    import json
    payload = json.loads(argv[-1])
    event = payload['arguments']['events'][0]
    if event['type'] == 'abs':
        return 'abs'
    return 'btn-down' if event['data']['down'] else 'btn-up'
