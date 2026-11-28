#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Terminal-escape-injection safety for sdwdate's server-controlled log output.

A hostile time server controls the HTTP Date header value and the other header
bytes. sdwdate surfaces those bytes to stderr/journal from two sinks:

  * url_to_unixtime            -- prints http_time + headers on reject paths.
  * remote_times.check_remote  -- re-prints the captured child stdout/stderr.

Both wrap every server-controlled value in the stdlib builtin ascii(), which
escapes each non-printable and non-ASCII codepoint (ESC, the C0/C1 control
ranges, DEL, bidi/zero-width controls, anything >= 0x7f) to a backslash escape.
The emitted text is therefore pure printable ASCII and can never start or carry
a terminal control sequence -- a sequence requires an ESC (0x1b) or an 8-bit C1
introducer (0x80-0x9f), and ascii() escapes both.

Three layers:
  1. The SECURITY INVARIANT of ascii() itself, proven exhaustively over the
     whole Unicode scalar space plus a curated adversarial corpus (reused from
     the helper-scripts stdisplay suite, the canonical terminal sanitizer).
  2. url_to_unixtime applies it at every server-controlled print site.
  3. remote_times.check_remote applies it to the child's stdout/stderr.

Control bytes are written as \\x / \\u escapes so this source stays pure ASCII;
the bytes under test exist only at runtime.
"""

import ast
import io
import unittest
from contextlib import redirect_stderr, redirect_stdout
from typing import Any

import fuzz_sdwdate
import sdwdate_testlib


## Adversarial terminal-control corpus, curated from the helper-scripts
## stdisplay/tests fixtures (the canonical terminal sanitizer's own cases):
## C0 controls, 7-bit ESC introducers (CSI/OSC/DCS/APC/PM/SOS/charset), 8-bit
## C1 introducers, DEL, and Unicode direction / zero-width tricks. Each would
## alter terminal state if emitted raw.
TERMINAL_CONTROL_INPUTS = [
    "\x1b[2J",                       ## CSI erase display
    "\x1b[31m",                      ## CSI SGR colour
    "\x1b]0;evil title\x07",         ## OSC window title (BEL-terminated)
    "\x1b]52;c;cGF5bG9hZA==\x07",    ## OSC 52 clipboard write
    "\x1bP1;2|payload\x1b\\",        ## DCS .. ST
    "\x1b_Gf=24,s=1;AAAA\x1b\\",     ## APC (kitty graphics) .. ST
    "\x1b^privacy\x1b\\",            ## PM .. ST
    "\x1bXsos\x1b\\",                ## SOS .. ST
    "\x1b%G",                        ## charset selection
    "\x9b31mnot-sgr",                ## C1 CSI (0x9b)
    "\x9d0;title\x9c",               ## C1 OSC .. ST
    "\x90dcs\x9c",                   ## C1 DCS .. ST
    "\x9fapc\x9c",                   ## C1 APC .. ST
    "\x98sos\x9c",                   ## C1 SOS .. ST
    "\a", "\b", "\t", "\n", "\v", "\f", "\r", "\x00",
    "\x0e", "\x0f", "\x18", "\x1a", "\x1c", "\x1f", "\x7f",
    "A\u202er",                      ## RTL override
    "prefix\u202astack\u202cpostfix",## LRE / PDF bidi embedding
    "isolate\u2066ltr\u2069end",     ## bidi isolates
    "zero\u200bwidth",               ## zero-width space
    "join\u200dhere",                ## zero-width joiner
    "soft\u00adhyphen",              ## soft hyphen
    "byte\ufefforder",               ## BOM / zero-width no-break space
    "object\ufffcreplacement",       ## object replacement char
    "\u00d6 or \u00f6",              ## non-ASCII latin
]

## Raw bytes that can start or terminate a terminal control sequence; none may
## survive in the escaped output.
DANGEROUS_RAW = (
    "\x1b", "\x9b", "\x9d", "\x90", "\x9f", "\x98", "\x9c",
    "\x07", "\x08", "\x7f", "\x00", "\x9e",
)

SAFE_MIN = 0x20
SAFE_MAX = 0x7e
## print() separates the tool's own lines with a raw '\n' -- the only raw control
## the sink legitimately emits. A raw '\t' (or any other sub-0x20 / >= 0x7f byte)
## in the captured output means a server value reached it WITHOUT ascii(), which
## would have escaped '\n'->'\\n' and '\t'->'\\t'. So the invariant tolerates only
## '\n' and forbids everything else -- '\t' included.
SAFE_WHITESPACE = "\n"


def _is_terminal_safe(text: str) -> bool:
    """True if nothing in text can drive the terminal: only printable ASCII
    plus the structural '\\n' that print() inserts between the tool's lines."""
    return all(
        c in SAFE_WHITESPACE or SAFE_MIN <= ord(c) <= SAFE_MAX for c in text)


class AsciiEscapeInvariant(unittest.TestCase):
    """ascii() output can never contain a terminal-active byte."""

    def test_full_codepoint_sweep(self) -> None:
        ## Exhaustive: every Unicode scalar value. ascii() must map each to pure
        ## printable ASCII (isascii and isprintable together == every char in
        ## 0x20-0x7e); even \n and \t are escaped inside ascii()'s repr, so none
        ## leak through.
        for cp in range(0x110000):
            if 0xd800 <= cp <= 0xdfff:
                continue  ## lone surrogates are not scalar values
            out = ascii(chr(cp))
            if not (out.isascii() and out.isprintable()):
                self.fail('ascii(U+%04X) emitted non-safe text: %r' % (cp, out))

    def test_all_surrogate_codepoints(self) -> None:
        ## Header bytes decoded with errors="surrogateescape" become lone
        ## surrogates. Cover that whole range plus every other lone surrogate
        ## omitted from the Unicode scalar sweep above.
        for cp in range(0xd800, 0xe000):
            out = ascii(chr(cp))
            self.assertTrue(_is_terminal_safe(out), repr(out))
            self.assertEqual(ast.literal_eval(out), chr(cp))

    def test_all_byte_values(self) -> None:
        ## bytes.__repr__ has its own escaping rules. Exercise every byte in a
        ## single value so this actual sink input type is covered directly.
        payload = bytes(range(0x100))
        out = ascii(payload)
        self.assertTrue(out.isascii() and out.isprintable(), repr(out))
        self.assertEqual(ast.literal_eval(out), payload)

    def test_dict_of_str_keys_and_values(self) -> None:
        ## The no-Date diagnostic passes a dict to ascii(), so pin the nested
        ## repr behavior for hostile string keys as well as string values.
        payload = {
            ''.join(chr(cp) for cp in range(0x100)):
                '\u061c\u200b\u202e\u2067\u2069\ufeff',
            'surrogateescape':
                bytes(range(0x80, 0x100)).decode('ascii', 'surrogateescape'),
        }
        out = ascii(payload)
        self.assertTrue(out.isascii() and out.isprintable(), repr(out))
        self.assertEqual(ast.literal_eval(out), payload)

    def test_adversarial_corpus(self) -> None:
        for payload in TERMINAL_CONTROL_INPUTS:
            with self.subTest(payload=payload):
                out = ascii(payload)
                self.assertTrue(
                    out.isascii() and out.isprintable(),
                    'ascii(%r) not pure-printable: %r' % (payload, out))
                for raw in DANGEROUS_RAW:
                    self.assertNotIn(raw, out)

    def test_escape_is_reversible_not_lossy(self) -> None:
        ## ascii() neutralizes without silently dropping bytes: the escaped form
        ## round-trips back to the original (unlike a strip-to-"_" sanitizer),
        ## so debug output stays faithful. literal_eval parses only the string
        ## literal ascii() emits -- never arbitrary code, unlike eval().
        for payload in TERMINAL_CONTROL_INPUTS:
            with self.subTest(payload=payload):
                self.assertEqual(ast.literal_eval(ascii(payload)), payload)


class _HeadersResponse:
    """
    Minimal requests.Response stand-in exposing only .headers (+ a constant
    repr), to force the no-Date branch and adversarial header VALUES through the
    REAL url_to_unixtime parser. The untrusted surface is the header bytes.
    """

    def __init__(self, headers: dict) -> None:
        self.headers = headers

    def __str__(self) -> str:
        return '<HeadersResponse>'


class UrlToUnixtimeSinks(unittest.TestCase):
    """Every url_to_unixtime reject path escapes the server-controlled value."""

    u2u: Any

    @classmethod
    def setUpClass(cls) -> None:
        cls.u2u = fuzz_sdwdate._load_url_to_unixtime()

    def _stderr_of_exit(self, call) -> str:
        buf = io.StringIO()
        with redirect_stderr(buf):
            with self.assertRaises(SystemExit):
                call()
        return buf.getvalue()

    def _assert_safe(self, out: str, *must_contain: str) -> None:
        ## Positive: the sink was actually reached AND the untrusted value landed
        ## in the output in ESCAPED form. Without this an empty capture (sink not
        ## exercised) passes every negative check vacuously.
        self.assertTrue(must_contain, 'caller must pin an escaped marker')
        for marker in must_contain:
            self.assertIn(
                marker, out, 'escaped payload %r absent: %r' % (marker, out))
        ## Negative: nothing terminal-active survives.
        self.assertTrue(_is_terminal_safe(out), repr(out))
        for raw in DANGEROUS_RAW:
            self.assertNotIn(raw, out)

    def test_no_date_headers_dump_escaped(self) -> None:
        ## X-NL carries a raw newline: its escaped form 'line1\\nline2' must
        ## appear, proving the dump does not print a server value's '\n' raw
        ## (log-line injection) -- the one byte the lenient _is_terminal_safe
        ## would otherwise wave through.
        resp = _HeadersResponse(
            {'X-Evil': '\x1b]0;pwn\x07', 'X-C1': '\x9b31m',
             'X-Bidi': 'A\u202er', 'X-NL': 'line1\nline2'})
        out = self._stderr_of_exit(lambda: self.u2u.data_to_http_time(resp))
        self._assert_safe(
            out, r'\x1b]0;pwn\x07', r'\x9b31m', r'A\u202er', r'line1\nline2')

    def test_too_long_date_value_escaped(self) -> None:
        ## len > 100 -> length-violation branch prints the http_time value.
        resp = fuzz_sdwdate._FakeResponse('\x1b[2J' + 'x' * 120)
        out = self._stderr_of_exit(lambda: self.u2u.data_to_http_time(resp))
        self._assert_safe(out, r'\x1b[2J')

    def test_too_short_date_value_escaped(self) -> None:
        resp = fuzz_sdwdate._FakeResponse('\x1b]0;t\x07')
        out = self._stderr_of_exit(lambda: self.u2u.data_to_http_time(resp))
        self._assert_safe(out, r'\x1b]0;t\x07')

    def test_sanity_check_http_time_escaped(self) -> None:
        resp = fuzz_sdwdate._FakeResponse('x' * 29)
        out = self._stderr_of_exit(
            lambda: self.u2u.unixtime_sanity_check(
                resp, 'ht\x1b]0;x\x07\x9b1m', 'not-a-number'))
        self._assert_safe(out, r'ht\x1b]0;x\x07\x9b1m')

    def test_parse_failure_http_time_escaped(self) -> None:
        resp = fuzz_sdwdate._FakeResponse('x' * 29)
        out = self._stderr_of_exit(
            lambda: self.u2u.http_time_to_parsed_unixtime(
                resp, 'garbage\x1b[2J\x9d0;x\x9c'))
        self._assert_safe(out, r'garbage\x1b[2J\x9d0;x\x9c')

    def test_connect_error_exits_5(self) -> None:
        ## Resolves the former 'TODO: test' on the connect path: no proxy is
        ## listening on port 1, so requests raises and the function exits 5.
        with self.assertRaises(SystemExit) as ctx:
            with redirect_stderr(io.StringIO()):
                self.u2u.request_data_from_remote_server(
                    '127.0.0.1', 1, 'http://127.0.0.1')
        self.assertEqual(ctx.exception.code, 5)


class _FakeProc:
    """remote_times.check_remote reads only process.returncode."""

    def __init__(self, returncode: int) -> None:
        self.returncode = returncode


class RemoteTimesSink(unittest.TestCase):
    """check_remote escapes the child's server-influenced stdout/stderr."""

    mod: Any

    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = sdwdate_testlib.import_sdwdate_submodule('remote_times')

    def test_check_remote_escapes_child_output(self) -> None:
        mod = self.mod
        ## Isolate get_comment: pool-config parsing is not the subject, the
        ## escaping of the child's stdout/stderr is.
        saved = mod.get_comment
        mod.get_comment = lambda pools, remote: 'comment'
        try:
            buf = io.StringIO()
            with redirect_stdout(buf):
                mod.check_remote(
                    0, None, 'clean.onion', _FakeProc(1), 'error',
                    1000.0, 0.1,
                    'ut\x1b[2J\nn',
                    'err\x1b]0;x\x07\x9b31m\nnext')
            out = buf.getvalue()
        finally:
            mod.get_comment = saved
        ## Positive: both child streams reached the output ESCAPED -- guards
        ## against this (returncode, status) tuple silently not routing to the
        ## sink, which would pass every negative check on an empty capture.
        self.assertIn(r'ut\x1b[2J\nn', out, repr(out))
        self.assertIn(r'err\x1b]0;x\x07\x9b31m\nnext', out, repr(out))
        ## Negative: nothing terminal-active survives.
        self.assertTrue(_is_terminal_safe(out), repr(out))
        for raw in DANGEROUS_RAW:
            self.assertNotIn(raw, out)


if __name__ == '__main__':
    unittest.main()
