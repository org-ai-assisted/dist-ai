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
import subprocess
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


# --- QKeyCode make+break encoding (input-send-event; kvm speaks qcodes, not set-1) -----------
def _keys(events):
    """(qcode, down) pairs from a list of input-send-event key events, for ordering asserts."""
    return [(e['data']['key']['data'], e['data']['down']) for e in events]


def test_type_events_make_then_break():
    ## 'a' = down a, up a; a shifted char wraps Shift AROUND the key.
    assert _keys(KC.type_events('a')[0]) == [('a', True), ('a', False)]
    assert _keys(KC.type_events('A')[0]) == [
        ('shift', True), ('a', True), ('a', False), ('shift', False)]
    assert _keys(KC.type_events('$')[0]) == [
        ('shift', True), ('4', True), ('4', False), ('shift', False)]
    assert _keys(KC.type_events(';')[0]) == [('semicolon', True), ('semicolon', False)]
    assert KC.type_events('') == []
    ## a word is a list of per-char event lists.
    assert [_keys(seq) for seq in KC.type_events('ab')] == [
        [('a', True), ('a', False)], [('b', True), ('b', False)]]


def test_type_events_rejects_unmapped_without_echoing_char():
    ## a tab has no US scancode; the ValueError must NOT carry the offending char (it could be
    ## a LUKS passphrase byte -- CWE-532), so the sanitized message never echoes it.
    with pytest.raises(ValueError) as exc:
        KC.type_events('\t')
    assert '\t' not in str(exc.value)


def test_chord_events_splits_makes_then_breaks():
    ## TWO batches: all makes (in order), then all breaks (REVERSE, so a modifier is held
    ## around the inner key + released last). SPLIT so the guest PS/2 queue drains the makes
    ## before the breaks arrive -- one combined make+break list can overflow the 16-byte queue
    ## and silently drop the trailing breaks, leaving keys stuck down.
    seqs = KC.chord_events(['ctrl', 'alt', 'f2'])
    assert len(seqs) == 2
    assert _keys(seqs[0]) == [('ctrl', True), ('alt', True), ('f2', True)]
    assert _keys(seqs[1]) == [('f2', False), ('alt', False), ('ctrl', False)]
    ## each batch is pure make OR pure break (no same-key make+break crammed into one delivery).
    for seq in seqs:
        assert len({e['data']['down'] for e in seq}) == 1
    seqs2 = KC.chord_events(['Ctrl', 'C'])
    assert _keys(seqs2[0]) == [('ctrl', True), ('c', True)]
    assert _keys(seqs2[1]) == [('c', False), ('ctrl', False)]


def test_chord_events_rejects_unmapped():
    with pytest.raises(ValueError):
        KC.chord_events(['ctrl', 'nope'])


def test_char_qcode_rejects_multicodepoint_lowercase():
    ## U+0130 (LATIN CAPITAL I WITH DOT ABOVE) lowercases to the TWO code points 'i' + U+0307.
    ## The a-z range test must NOT accept that multi-char string as a bogus qcode (QEMU would
    ## reject it and its error would echo the normalized secret form) -- it is a clean
    ## redactable ValueError that NEVER echoes the char (CWE-532).
    dotted_i = chr(0x0130)        ## kept out of the source bytes (ASCII-only policy)
    combining = chr(0x0307)
    with pytest.raises(ValueError) as exc:
        KC.qkeycodes.char_qcode(dotted_i)
    ## neither the original char nor its normalized 'i' + U+0307 form may appear.
    assert dotted_i not in str(exc.value) and combining not in str(exc.value)


def test_key_events_sequential_taps_incl_navigation():
    ## each named key is its own make+break TAP, in turn -- and navigation keys now work
    ## (send-key's make-only timed tap could not express arrows / Home-End / PgUp-PgDn).
    assert [_keys(s) for s in KC.key_events(['down', 'down', 'ret'])] == [
        [('down', True), ('down', False)],
        [('down', True), ('down', False)],
        [('ret', True), ('ret', False)]]
    ## usability aliases resolve to their QKeyCode (enter->ret, super->meta_l).
    assert _keys(KC.key_events(['enter'])[0]) == [('ret', True), ('ret', False)]
    assert _keys(KC.key_events(['super'])[0]) == [('meta_l', True), ('meta_l', False)]


def test_key_events_rejects_unknown():
    with pytest.raises(ValueError):
        KC.key_events(['nope'])


# --- coverage parity: kvm (qcodes) + vbox (set-1) use different ENCODINGS, SAME char set ------
def test_qcode_covers_same_printable_set_as_vbox_set1():
    import string
    VC = _load('vbox_ctl_local_cmp', HERE / 'vbox-ctl-local')
    ## the two backends no longer share a table (kvm = QKeyCode names, vbox = set-1 scancodes),
    ## but they MUST cover the same US printable set -- else a passphrase typeable on one
    ## backend silently fails on the other.
    for ch in string.printable:
        try:
            KC.qkeycodes.char_qcode(ch)
            kvm_ok = True
        except ValueError:
            kvm_ok = False
        try:
            VC.text_scancodes(ch)
            vbox_ok = True
        except ValueError:
            vbox_ok = False
        assert kvm_ok == vbox_ok, 'coverage drift on %r' % (ch,)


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
    assert p.parse_args(['d', 'key', 'up', 'ret']).keys == ['up', 'ret']
    assert p.parse_args(['d', 'chord', 'ctrl', 'c']).keys == ['ctrl', 'c']
    assert p.parse_args(['d', 'poweroff']).cmd == 'poweroff'


# --- main dispatch: keystrokes never echo text; verbs hit the right virsh subcommand ----------
def test_main_type_sends_per_char_and_never_echoes(monkeypatch, capsys):
    sent: list = []
    monkeypatch.setattr(KC, '_run', _recorder(sent))
    monkeypatch.setattr(KC.time, 'sleep', lambda _s: None)
    rc = KC.main(['Whonix-Workstation', 'type', 'aB'])
    assert rc == 0
    ## two input-send-event hops (one per char); 'B' wraps Shift around b (make+break).
    ise = [a for a in sent if 'qemu-monitor-command' in a]
    assert len(ise) == 2
    assert _keys(_events_of(ise[1])) == [
        ('shift', True), ('b', True), ('b', False), ('shift', False)]
    out = capsys.readouterr().out
    assert 'type: 2 char(s)' in out and 'aB' not in out


def test_main_poweroff_calls_destroy(monkeypatch, capsys):
    sent: list = []
    monkeypatch.setattr(KC, '_run', _recorder(sent))
    KC.main(['dom', 'poweroff'])
    assert any('destroy' in a and 'dom' in a for a in sent)
    assert 'poweroff: ok' in capsys.readouterr().out


def test_main_key_taps_named_keys(monkeypatch):
    sent: list = []
    monkeypatch.setattr(KC, '_run', _recorder(sent))
    monkeypatch.setattr(KC.time, 'sleep', lambda _s: None)
    KC.main(['dom', 'key', 'down', 'ret'])
    ise = [a for a in sent if 'qemu-monitor-command' in a]
    ## each named key is its OWN make+break tap (a sequence, not a chord).
    assert len(ise) == 2
    assert _keys(_events_of(ise[0])) == [('down', True), ('down', False)]
    assert _keys(_events_of(ise[1])) == [('ret', True), ('ret', False)]


def test_main_chord_holds_together_then_releases(monkeypatch, capsys):
    sent: list = []
    monkeypatch.setattr(KC, '_run', _recorder(sent))
    monkeypatch.setattr(KC.time, 'sleep', lambda _s: None)
    KC.main(['dom', 'chord', 'ctrl', 'alt', 'f2'])
    ise = [a for a in sent if 'qemu-monitor-command' in a]
    ## TWO input-send-events: makes held together (batch 1), then breaks in reverse (batch 2),
    ## paced apart so the guest PS/2 queue drains the makes before the breaks (no dropped break).
    assert len(ise) == 2
    assert _keys(_events_of(ise[0])) == [('ctrl', True), ('alt', True), ('f2', True)]
    assert _keys(_events_of(ise[1])) == [('f2', False), ('alt', False), ('ctrl', False)]
    assert 'chord ctrl alt f2' in capsys.readouterr().out


def test_main_type_redacts_virsh_drive_failure(monkeypatch, capsys):
    ## a virsh failure mid-type must NOT propagate the CalledProcessError: its argv carries the
    ## secret-derived QKeyCode names (a LUKS passphrase byte -- CWE-532). main returns non-zero
    ## with a redacted note, and neither the key names nor the raw argv reach stderr.
    def _boom(argv, **_kw):
        raise subprocess.CalledProcessError(1, argv)
    monkeypatch.setattr(KC, '_run', _boom)
    monkeypatch.setattr(KC.time, 'sleep', lambda _s: None)
    rc = KC.main(['dom', 'type', 'S'])
    assert rc == 1
    err = capsys.readouterr().err
    assert 'redacted' in err
    assert 'shift' not in err and 'input-send-event' not in err


def test_main_unknown_key_name_is_clean_exit_not_traceback(monkeypatch, capsys):
    ## an unknown key/chord NAME is a clean input error (exit 2, like argparse), never an
    ## uncaught ValueError traceback. key/chord names are non-secret, so the message echoes them.
    sent: list = []
    monkeypatch.setattr(KC, '_run', _recorder(sent))
    assert KC.main(['dom', 'key', 'nope']) == 2
    assert 'nope' in capsys.readouterr().err
    assert KC.main(['dom', 'chord', 'ctrl', 'bogus']) == 2
    ## nothing was sent to virsh -- the key list is built (and rejected) before any event.
    assert not sent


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


# --- early-boot display-not-ready: res/shot/click clean-exit 3, never a traceback / 0x0 PNG ---
def test_main_res_display_not_ready(monkeypatch, capsys):
    ## a pre-framebuffer guest captures a 0x0 image; res must clean-exit 3 for a poller,
    ## not print "0 0" (a false "ready") nor traceback.
    monkeypatch.setattr(KC, '_screenshot_bytes', lambda domain: _ppm(0, 0))
    assert KC.main(['dom', 'res']) == 3
    assert 'not ready' in capsys.readouterr().err


def test_main_shot_display_not_ready_writes_nothing(monkeypatch, capsys, tmp_path):
    ## shot on a 0x0 framebuffer must exit 3 and write NO file -- a degenerate 0x0 PNG on
    ## disk would read as a captured (ready) screen to a caller polling for readiness.
    monkeypatch.setattr(KC, '_screenshot_bytes', lambda domain: _ppm(0, 0))
    out = tmp_path / 'shot.png'
    assert KC.main(['dom', 'shot', str(out)]) == 3
    assert not out.exists()
    assert 'not ready' in capsys.readouterr().err


def test_perform_pointer_display_not_ready(monkeypatch):
    ## click/move read the resolution from a screenshot; a 0x0 capture surfaces as
    ## DisplayNotReady (caught by main -> exit 3), never a divide/parse traceback.
    monkeypatch.setattr(KC, '_screenshot_bytes', lambda domain: _ppm(0, 0))
    with pytest.raises(KC.DisplayNotReady):
        KC.perform_pointer('dom', 1, 1, False, 1, sleep=lambda _s: None)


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
    assert not [a for a in sent if 'qemu-monitor-command' in a]  # nothing injected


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
    assert not [a for a in sent if 'qemu-monitor-command' in a]  # nothing injected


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


def _events_of(argv):
    """The input-send-event `events` list carried by a recorded virsh qemu-monitor-command argv."""
    import json
    return json.loads(argv[-1])['arguments']['events']
