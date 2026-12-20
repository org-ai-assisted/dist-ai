#!/usr/bin/python3 -Bsu
"""
Comprehensive test + fuzz for grep-find-unicode-wrapper: the helper-scripts bash
wrapper around grep that scans FILES for suspicious content and lists the files
that contain any. It is grep-like: exit 0 if a match was found, exit 1 if not,
and it fails loud (grep's error code, e.g. 2) on a grep error such as an
unreadable path. Matching files are printed one path per line, sorted -u and
routed through stecho so a filename that itself contains Unicode cannot smuggle
anything to the terminal.

What counts as suspicious is a single byte class (grep -P, LC_ALL=C, so the scan
is purely byte-oriented): a file matches iff it contains ANY byte that is NOT
printable ASCII (0x20..0x7E) and NOT tab/newline (0x09/0x0A). That one class
covers BOTH groups the tool exists to catch:
  - every non-ASCII byte (0x80..0xFF), which is how the Unicode Trojan-Source
    bidi control set (RHSB-2021-007) is caught: those codepoints all encode to
    UTF-8 bytes >= 0x80;
  - the ASCII control bytes 0x00..0x08, 0x0B..0x1F and 0x7F (C0 minus tab and
    newline, plus DEL / NUL), which a non-ASCII-only check cannot see.
This is EXACTLY as strong as the historical four greps (two non-ASCII, one bidi
subset, one ASCII-control), proven byte for byte by [X] below.

Contrast with unicode-show (the sibling detector, its own suite): this wrapper
does NOT flag trailing whitespace or a missing final newline -- only the byte
classes above. The suite encodes that difference.

Checks, end to end against the real wrapper:

  [X] exhaustive: for EVERY byte 0x00..0xFF, a file containing just that byte
      (and one with it embedded in clean ASCII) is flagged iff the byte is not
      clean -- the complete byte-level proof the single pass matches the spec.
  [D] detection: a hostile corpus (the full bidi Trojan-Source set, zero-width
      and other invisibles, line/paragraph separators, BOM, homoglyph,
      combining, C1, CJK, emoji, accented, and C0 control / NUL / DEL) each
      makes the wrapper exit 0 and list the file.
  [C] control-isolation: a file whose ONLY suspicious content is an ASCII
      control byte (no non-ASCII at all) still exits 0 -- proving the control
      part of the class, which a non-ASCII-only check would miss.
  [I] invalid / overlong UTF-8: lone continuation, overlong NUL, truncated and
      surrogate-encoded sequences are flagged (each has a byte >= 0x80); the
      byte-oriented scan neither decodes nor crashes on them.
  [B] benign: a pure printable-ASCII file (incl. tabs, and even trailing
      whitespace, which this tool does NOT flag) exits 1 with no output, so [D]
      is non-vacuous.
  [M] multi-file: given clean + dirty files, only the dirty ones are listed,
      sorted and de-duplicated.
  [P] self-safety: a filename that itself contains suspicious Unicode is
      sanitized by stecho -- the wrapper's stdout stays pure ASCII.
  [E] errors: a nonexistent path fails loud (exit 2), not a silent "no match".
  [K] stdin: piped stdin is scanned in a single grep pass (no tempfile, no pipe
      drain), so a control / NUL byte on stdin is caught just like in a file and
      a match is labelled "(standard input)".
  [A] stdin spellings: a '-' operand names stdin (before or after a '--'
      end-of-options marker), and a bare '--' with no path reads stdin because
      no file operand follows; each is scanned.
  [H] no hang on recursion: '-r' with no path recurses the working directory
      and (like plain grep) does NOT read stdin, so it never blocks on an open
      pipe.
  [O] grep options: stdin is scanned regardless of --include / --exclude /
      --label (a filename filter does not apply to stdin).
  [L] locale/env: detection holds under a UTF-8 parent locale and a hostile
      GREP_OPTIONS -- guards the wrapper's own 'export LC_ALL=C'.
  [DD] leading-dash filenames ('-n', '--include=zzz') after '--' are scanned as
      FILES, not options -- the exact point the old stdin-sniffing wrapper broke.
  [G] large input: a trailing bad byte in a multi-MiB file and a >1 MiB single
      line are still flagged (no size / line-length cutoff).
  [S] FIFO / symlink / dangling link under '-r' neither hang nor crash the scan.
  [V] option pass-through: --help / -V exit 0; an unknown option exits 2.
  [F] fuzz: random byte files checked against an independent byte-level oracle
      (matches iff any non-clean byte) -- exit code must agree exactly, and the
      output must stay pure ASCII.

No root, no network. The wrapper is resolved from GREP_FIND_UNICODE_WRAPPER_REPO
(a helper-scripts checkout, whose usr/bin is put on PATH so its stecho is used)
else the installed /usr/bin/grep-find-unicode-wrapper.

This file is ASCII-only: every suspicious character is written as a Python escape
and encoded to real UTF-8 bytes at runtime.

Usage: grep_find_unicode_wrapper_test.py [--iterations N] [--seed N] [--fuzz-only]
"""

import argparse
import os
import subprocess
import tempfile

REPO = os.environ.get('GREP_FIND_UNICODE_WRAPPER_REPO')
if REPO:
    ## Absolute, so tool_path()/PATH/PYTHONPATH still resolve after a case runs the
    ## child with cwd=<tempdir>: a relative REPO (e.g. '.') would otherwise resolve
    ## against that tempdir and the wrapper would not be found (FileNotFoundError).
    REPO = os.path.abspath(REPO)
INSTALLED = '/usr/bin/grep-find-unicode-wrapper'

TIMEOUT_SECONDS = 30

## Bytes the wrapper considers CLEAN: printable ASCII plus tab and newline.
## Any other byte (non-ASCII, a C0 control other than tab/newline, or DEL) makes
## a file match. This is the oracle the fuzzer checks the tool against.
CLEAN_BYTES = frozenset(range(0x20, 0x7F)) | {0x09, 0x0A}


def tool_path():
    return os.path.join(REPO, 'usr/bin/grep-find-unicode-wrapper') if REPO \
        else INSTALLED


def tool_env():
    env = dict(os.environ)
    if REPO:
        ## The wrapper calls stecho / sort from PATH; put the checkout's usr/bin
        ## first so its stecho is used, and set PYTHONPATH so that stecho (a thin
        ## python entry point) can import its stdisplay module from the checkout.
        env['PATH'] = os.path.join(REPO, 'usr/bin') + os.pathsep + env.get('PATH', '')
        env['PYTHONPATH'] = os.path.join(REPO, 'usr/lib/python3/dist-packages')
    return env


def _invoke(argv, data=None, env_extra=None, cwd=None):
    env = tool_env()
    if env_extra:
        env.update(env_extra)
    try:
        return subprocess.run(
            argv, input=data, capture_output=True, env=env,
            check=False, timeout=TIMEOUT_SECONDS, cwd=cwd,
        )
    except subprocess.TimeoutExpired as exc:
        return subprocess.CompletedProcess(
            argv, 124, exc.stdout or b'', b'TIMEOUT'
        )


def run_paths(paths):
    return _invoke([tool_path()] + list(paths))


def run_stdin(data):
    return _invoke([tool_path()], data)


def run_stdin_args(data, extra_args):
    """Pipe stdin with extra argv -- the explicit stdin operands '-' / '--'."""
    return _invoke([tool_path()] + list(extra_args), data)


def output_violations(out):
    r"""The wrapper's stdout (a list of file paths via stecho) must be pure
    printable ASCII plus newline/tab: no Unicode, no control char (other than
    \n / \t), no ESC, no DEL."""
    v = []
    if any(b >= 0x80 for b in out):
        v.append('non-ASCII ' + str([hex(b) for b in out if b >= 0x80][:6]))
    ctl = [b for b in out if b < 0x20 and b not in (0x09, 0x0A)]
    if ctl:
        v.append('control ' + str([hex(b) for b in ctl][:6]))
    if 0x1B in out:
        v.append('ESC')
    if 0x7F in out:
        v.append('DEL')
    return v


def should_match(data):
    """Independent oracle: the wrapper matches iff the bytes contain anything
    that is not clean printable ASCII / tab / newline."""
    return any(b not in CLEAN_BYTES for b in data)


## ---------------------------------------------------------------------------
## Hostile corpus: name -> (payload bytes, class). "nonascii" = a byte >= 0x80;
## "control" = a C0/DEL byte a non-ASCII check cannot see. Both are caught by the
## single byte class. Each is a NAMED regression/threat fixture; [X] below proves
## the class exhaustively. Unicode via escapes (ASCII source).
## ---------------------------------------------------------------------------
def hostile_corpus():
    def u(text):
        return text.encode('utf-8')

    return {
        ## Non-ASCII (bidi Trojan-Source set, invisibles, homoglyph, CJK, etc).
        'rlo': (u('\u202e'), 'nonascii'),        # U+202E right-to-left override
        'lre': (u('\u202a'), 'nonascii'),        # U+202A
        'pdi': (u('\u2069'), 'nonascii'),        # U+2069
        'alm': (u('\u061c'), 'nonascii'),        # U+061C arabic letter mark
        'zwsp': (u('\u200b'), 'nonascii'),       # U+200B zero-width space
        'bom': (u('\ufeff'), 'nonascii'),        # U+FEFF
        'homoglyph': (u('\u0430'), 'nonascii'),   # U+0430 cyrillic small a
        'combining': (u('\u0301'), 'nonascii'),    # U+0301
        'cjk': (u('\u4f60'), 'nonascii'),        # U+4F60
        'emoji': (u('\U0001f600'), 'nonascii'),
        'accented': (u('\u00e9'), 'nonascii'),    # U+00E9
        'c1_nel': (u('\u0085'), 'nonascii'),      # U+0085 NEL -> 0xC2 0x85
        'c1_csi': (u('\u009b'), 'nonascii'),      # U+009B CSI -> 0xC2 0x9B
        'lro': (u('\u202d'), 'nonascii'),        # U+202D left-to-right override
        'rle': (u('\u202b'), 'nonascii'),        # U+202B right-to-left embedding
        'pdf': (u('\u202c'), 'nonascii'),        # U+202C pop directional fmt
        'lri': (u('\u2066'), 'nonascii'),        # U+2066 left-to-right isolate
        'rli': (u('\u2067'), 'nonascii'),        # U+2067 right-to-left isolate
        'fsi': (u('\u2068'), 'nonascii'),        # U+2068 first strong isolate
        'lrm': (u('\u200e'), 'nonascii'),        # U+200E left-to-right mark
        'rlm': (u('\u200f'), 'nonascii'),        # U+200F right-to-left mark
        'zwnj': (u('\u200c'), 'nonascii'),       # U+200C zero-width non-joiner
        'zwj': (u('\u200d'), 'nonascii'),        # U+200D zero-width joiner
        'word_joiner': (u('\u2060'), 'nonascii'),  # U+2060 word joiner
        'func_app': (u('\u2061'), 'nonascii'),   # U+2061 invisible function app
        'inv_times': (u('\u2062'), 'nonascii'),  # U+2062 invisible times
        'inv_separator': (u('\u2063'), 'nonascii'),  # U+2063 invisible separator
        'inv_plus': (u('\u2064'), 'nonascii'),   # U+2064 invisible plus
        'mongolian_vs': (u('\u180e'), 'nonascii'),  # U+180E mongolian vowel sep
        'soft_hyphen': (u('\u00ad'), 'nonascii'),  # U+00AD soft hyphen
        'cgj': (u('\u034f'), 'nonascii'),        # U+034F combining grapheme joiner
        'vs16': (u('\ufe0f'), 'nonascii'),       # U+FE0F variation selector 16
        'nbsp': (u('\u00a0'), 'nonascii'),        # U+00A0 no-break space
        'line_sep': (u('\u2028'), 'nonascii'),   # U+2028 line separator
        'para_sep': (u('\u2029'), 'nonascii'),   # U+2029 paragraph separator
        ## ASCII control bytes -- the class a non-ASCII-only check cannot see.
        'nul': (b'\x00', 'control'),
        'soh': (b'\x01', 'control'),
        'bell': (b'\x07', 'control'),
        'backspace': (b'\x08', 'control'),
        'vtab': (b'\x0b', 'control'),
        'formfeed': (b'\x0c', 'control'),
        'carriage_return': (b'\r', 'control'),
        'shift_out': (b'\x0e', 'control'),
        'esc': (b'\x1b', 'control'),
        'file_sep': (b'\x1c', 'control'),
        'unit_sep': (b'\x1f', 'control'),
        'del': (b'\x7f', 'control'),
    }


def main():  # pylint: disable=too-many-branches,too-many-statements,too-many-locals
    parser = argparse.ArgumentParser(
        description='grep-find-unicode-wrapper test + fuzz')
    parser.add_argument('--iterations', type=int, default=400,
                        help='fuzz iterations')
    parser.add_argument('--seed', type=int, default=1)
    parser.add_argument('--fuzz-only', action='store_true')
    args = parser.parse_args()

    print('grep-find-unicode-wrapper test + fuzz')
    print('tool: ' + (('checkout ' + REPO) if REPO else 'installed /usr/bin'))
    if not REPO and not os.path.exists(INSTALLED):
        print('ERROR: %s not found '
              '(set GREP_FIND_UNICODE_WRAPPER_REPO to a helper-scripts checkout)'
              % INSTALLED)
        return 2
    print()

    passed = 0
    failed = 0
    fail_samples: list[str] = []

    def check(name, ok, detail=''):
        nonlocal passed, failed
        if ok:
            passed += 1
        else:
            failed += 1
            if len(fail_samples) < 40:
                fail_samples.append(name + ': ' + detail)

    def write(tmp, name, payload):
        path = os.path.join(tmp, name)
        with open(path, 'wb') as handle:
            handle.write(b'prefix ' + payload + b' suffix\n')
        return path

    if not args.fuzz_only:
        with tempfile.TemporaryDirectory() as tmp:
            ## [D] detection + [S] self-safety over the hostile corpus.
            print('[D] detection: each suspicious file is found and listed')
            print('[C] control-isolation: pure-ASCII control bytes are caught')
            for case, (payload, cls) in hostile_corpus().items():
                path = write(tmp, 'case_' + case + '.txt', payload)
                proc = run_paths([path])
                tag = 'D' if cls == 'nonascii' else 'C'
                check('%s:%s:exit' % (tag, case), proc.returncode == 0,
                      'exit %d stderr=%r' % (proc.returncode, proc.stderr[:120]))
                check('%s:%s:listed' % (tag, case),
                      os.path.basename(path).encode() in proc.stdout,
                      'path not listed: %r' % proc.stdout[:120])
                check('%s:%s:safe' % (tag, case),
                      not output_violations(proc.stdout),
                      repr(proc.stdout[:64]))

        ## [X] exhaustive bytes: for EVERY byte 0x00..0xFF, a file containing it
        ## (alone, and embedded in clean ASCII) must be flagged IFF the byte is
        ## not clean. The complete byte-level proof that the single grep pass
        ## detects exactly the specified class -- no gap, no over-match, as strong
        ## as the historical four greps.
        print('[X] exhaustive: all 256 bytes classified exactly per the oracle')
        with tempfile.TemporaryDirectory() as tmp:
            for byte in range(256):
                want = byte not in CLEAN_BYTES
                for variant, data in (('alone', bytes([byte])),
                                      ('embedded', b'A' + bytes([byte]) + b'B\n')):
                    path = os.path.join(tmp, 'x_%02x_%s' % (byte, variant))
                    with open(path, 'wb') as handle:
                        handle.write(data)
                    proc = run_paths([path])
                    check('X:byte-%02x-%s' % (byte, variant),
                          proc.returncode in (0, 1)
                          and (proc.returncode == 0) == want,
                          'byte 0x%02x: want match=%s got exit %d'
                          % (byte, want, proc.returncode))

        ## [I] invalid / overlong UTF-8: the byte-oriented scan (LC_ALL=C) flags
        ## these (each has a byte >= 0x80) and neither decodes nor crashes.
        print('[I] invalid / overlong UTF-8 byte sequences are flagged')
        with tempfile.TemporaryDirectory() as tmp:
            invalid = {
                'lone_continuation': b'a\x80b\n',
                'lone_ff': b'a\xffb\n',
                'lone_fe': b'a\xfeb\n',
                'overlong_nul': b'a\xc0\x80b\n',
                'truncated_3byte': b'a\xe2\x80\n',
                'cesu_surrogate': b'a\xed\xa0\x80b\n',
                'lone_lead_c2': b'a\xc2b\n',
            }
            for case, data in invalid.items():
                path = os.path.join(tmp, 'inv_' + case)
                with open(path, 'wb') as handle:
                    handle.write(data)
                proc = run_paths([path])
                check('I:%s' % case, proc.returncode == 0,
                      'invalid-UTF-8 %r not flagged (exit %d)'
                      % (data, proc.returncode))

        ## [B] benign: clean ASCII files exit 1 with no output.
        print('[B] benign: clean ASCII (incl. trailing ws) is not flagged')
        with tempfile.TemporaryDirectory() as tmp:
            benign = {
                'plain': b'hello world\nsecond line\n',
                'tabs': b'col1\tcol2\tcol3\n',              # tab is clean
                'trailing_ws': b'line with trailing spaces   \n',  # NOT flagged
                'empty': b'',
                'punct': b'pi=3.14; f(x)=x^2+1! [ok] {y}\n',
            }
            for case, data in benign.items():
                path = os.path.join(tmp, 'benign_' + case + '.txt')
                with open(path, 'wb') as handle:
                    handle.write(data)
                proc = run_paths([path])
                check('B:%s' % case,
                      proc.returncode == 1 and proc.stdout == b'',
                      'exit %d out=%r' % (proc.returncode, proc.stdout[:80]))

        ## [M] multi-file: only the dirty files are listed, sorted and unique.
        print('[M] multi-file: only dirty files listed, sorted -u')
        with tempfile.TemporaryDirectory() as tmp:
            clean1 = os.path.join(tmp, 'a_clean.txt')
            clean2 = os.path.join(tmp, 'b_clean.txt')
            dirty1 = os.path.join(tmp, 'c_dirty.txt')
            dirty2 = os.path.join(tmp, 'd_dirty.txt')
            for p in (clean1, clean2):
                with open(p, 'wb') as handle:
                    handle.write(b'totally fine\n')
            with open(dirty1, 'wb') as handle:
                handle.write('bidi \u202e here\n'.encode('utf-8'))
            with open(dirty2, 'wb') as handle:
                handle.write(b'control \x07 here\n')
            proc = run_paths([clean1, dirty1, clean2, dirty2])
            listed = proc.stdout.decode('ascii', 'replace').split()
            check('M:exit', proc.returncode == 0, 'exit %d' % proc.returncode)
            check('M:only-dirty',
                  set(os.path.basename(x) for x in listed)
                  == {'c_dirty.txt', 'd_dirty.txt'},
                  'listed=%r' % proc.stdout[:160])
            check('M:sorted',
                  listed == sorted(listed),
                  'not sorted: %r' % proc.stdout[:160])

        ## [P] self-safety: a hostile FILENAME must be sanitized in the output.
        print('[P] self-safety: hostile filename sanitized in output')
        with tempfile.TemporaryDirectory() as tmp:
            uni_name = 'ev\u202eil\U0001f600.txt'
            path = os.path.join(tmp, uni_name)
            with open(path, 'wb') as handle:
                handle.write(b'content \x07 here\n')
            proc = run_paths([path])
            check('P:exit', proc.returncode == 0, 'exit %d' % proc.returncode)
            check('P:safe', not output_violations(proc.stdout),
                  'filename leaked into output: ' + repr(proc.stdout[:96]))

        ## [E] errors: a nonexistent path must fail loud, not report "no match".
        print('[E] errors: nonexistent path fails loud (not a silent no-match)')
        with tempfile.TemporaryDirectory() as tmp:
            proc = run_paths([os.path.join(tmp, 'does-not-exist')])
            check('E:nonexistent:exit', proc.returncode not in (0, 1),
                  'expected a loud grep error, got exit %d' % proc.returncode)

        ## [K] stdin: scanned in a SINGLE grep pass, so there is no pipe to drain
        ## and no tempfile -- a control-only or NUL-only byte on stdin is caught
        ## exactly as in a file, and a match is labelled "(standard input)".
        print('[K] stdin: full input scanned in one pass, labelled stdin')
        stdin_nonascii = run_stdin('x \u202e y\n'.encode('utf-8'))
        check('K:stdin-nonascii-detected', stdin_nonascii.returncode == 0,
              'exit %d (non-ASCII on stdin must be detected)'
              % stdin_nonascii.returncode)
        check('K:stdin-nonascii-label',
              stdin_nonascii.stdout.strip() == b'(standard input)',
              'expected "(standard input)", got %r' % stdin_nonascii.stdout[:96])
        check('K:stdin-nonascii-safe',
              not output_violations(stdin_nonascii.stdout),
              repr(stdin_nonascii.stdout[:64]))
        ## A control-only byte (no non-ASCII) is caught by the control part of
        ## the byte class; the single pass reads all of stdin, so nothing is lost
        ## to a drained pipe.
        stdin_control = run_stdin(b'x \x07 y\n')
        check('K:stdin-control-detected', stdin_control.returncode == 0,
              'control-only stdin MISSED (exit %d): the stdin false negative '
              'has regressed' % stdin_control.returncode)
        ## NUL is the byte a bash variable cannot carry; --binary-files=text lets
        ## the single grep match it directly on stdin.
        stdin_nul = run_stdin(b'x \x00 y\n')
        check('K:stdin-nul-detected', stdin_nul.returncode == 0,
              'NUL-only stdin MISSED (exit %d)' % stdin_nul.returncode)
        ## Benign ASCII on stdin stays a clean no-match (the scan must not
        ## manufacture a false positive), consistent with the path case.
        stdin_benign = run_stdin(b'hello world\n')
        check('K:stdin-benign-no-match',
              stdin_benign.returncode == 1 and stdin_benign.stdout == b'',
              'exit %d out=%r'
              % (stdin_benign.returncode, stdin_benign.stdout[:80]))

        ## [A] stdin spellings. A '-' operand names stdin (before or after a '--'
        ## end-of-options marker), and a bare '--' with no path reads stdin
        ## because no file operand follows. The single grep pass reads the pipe
        ## directly in each case; a control / NUL byte is caught just as in a
        ## file, and a match is labelled "(standard input)".
        print('[A] stdin via -/-- operands: control/NUL caught, labelled stdin')
        for spelling in (['-'], ['--'], ['--', '-']):
            label = '_'.join(spelling)
            ctl = run_stdin_args(b'x \x07 y\n', spelling)
            check('A:spelling-%s-control' % label, ctl.returncode == 0,
                  'control-only stdin via %r MISSED (exit %d)'
                  % (spelling, ctl.returncode))
            nul = run_stdin_args(b'x \x00 y\n', spelling)
            check('A:spelling-%s-nul' % label, nul.returncode == 0,
                  'NUL-only stdin via %r MISSED (exit %d)'
                  % (spelling, nul.returncode))
            check('A:spelling-%s-label' % label,
                  ctl.stdout.strip() == b'(standard input)',
                  'expected "(standard input)", got %r' % ctl.stdout[:96])

        ## [H] no hang on recursion. BARE '-r' with NO path operand recurses the
        ## WORKING DIRECTORY and (like plain grep) does NOT read stdin, so an open
        ## stdin pipe must not make it block. The case must pass NO path and set
        ## cwd=tmp: a wrapper that sniffed "every arg starts with '-' -> read
        ## stdin" would hang on the held-open pipe until the timeout. ('-r tmp'
        ## with an explicit path never reaches stdin, so it would not catch that.)
        print('[H] bare -r (no path) scans cwd, never blocks on an open stdin pipe')
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, 'dirty.txt'), 'wb') as handle:
                handle.write(b'evil \xe2\x80\xae here\n')
            ## stdin is a pipe kept OPEN (never written, never closed) for the
            ## whole call: a wrapper that reads stdin would block until TIMEOUT.
            read_fd, write_fd = os.pipe()
            try:
                proc = subprocess.run(
                    [tool_path(), '-r'], stdin=read_fd, cwd=tmp,
                    capture_output=True, env=tool_env(), check=False,
                    timeout=TIMEOUT_SECONDS)
                h_rc, h_out = proc.returncode, proc.stdout
            except subprocess.TimeoutExpired as exc:
                h_rc, h_out = 124, (exc.stdout or b'')
            finally:
                os.close(read_fd)
                os.close(write_fd)
            check('H:bare-r-no-hang', h_rc == 0,
                  'exit %d: bare "-r" must scan cwd without blocking on an open '
                  'stdin pipe (124 = it hung reading stdin)' % h_rc)
            check('H:bare-r-finds-file', b'dirty.txt' in h_out,
                  'dirty file under bare -r not listed: %r' % h_out[:120])

        ## [M] stdin operand MIXED with a real file path (e.g. '- clean.txt').
        ## It is the '-' operand that names stdin (a '--' only ends options). The
        ## single grep pass reads stdin AND the sibling path in ONE invocation,
        ## argv passed through unchanged, so both are scanned. Regression guards:
        ## control / NUL on stdin beside a real path stays caught; a stdin match
        ## is labelled '(standard input)'; the real path is still scanned when
        ## stdin is clean; and when BOTH are dirty, BOTH are listed.
        print('[M] stdin mixed with a real path: stdin and the sibling path '
              'both scanned')
        with tempfile.TemporaryDirectory() as tmp:
            clean = os.path.join(tmp, 'clean.txt')
            with open(clean, 'wb') as handle:
                handle.write(b'ok\n')
            for spelling in (['-', clean], [clean, '-'], ['--', '-', clean]):
                label = '_'.join(
                    'dash' if s == '-' else 'ddash' if s == '--' else 'file'
                    for s in spelling)
                ## Non-ASCII stdin is still caught alongside the sibling path.
                na = run_stdin_args('x \u202e y\n'.encode('utf-8'), spelling)
                check('M:mixed-%s-nonascii-detected' % label, na.returncode == 0,
                      'non-ASCII stdin via %r MISSED (exit %d)'
                      % (spelling, na.returncode))
                ## The stdin match must carry grep's own '(standard input)'
                ## label, never the internal tempfile path.
                check('M:mixed-%s-label' % label,
                      b'(standard input)' in na.stdout,
                      'stdin match via %r not labelled (standard input): %r'
                      % (spelling, na.stdout[:96]))
                ## Control / NUL on stdin (no non-ASCII): caught by the control
                ## part of the single byte class, read in the same pass.
                ctl = run_stdin_args(b'x \x07 y\n', spelling)
                check('M:mixed-%s-control-detected' % label, ctl.returncode == 0,
                      'control byte on stdin via %r MISSED (exit %d) -- the single'
                      ' pass must scan stdin and the sibling path together'
                      % (spelling, ctl.returncode))
                nul = run_stdin_args(b'x \x00 y\n', spelling)
                check('M:mixed-%s-nul-detected' % label, nul.returncode == 0,
                      'NUL byte on stdin via %r MISSED (exit %d) -- the single '
                      'pass must scan stdin and the sibling path together'
                      % (spelling, nul.returncode))

            ## A real path beside '-' must STILL be scanned: a fix that drops
            ## sibling operands whenever it sees '-' would silently miss Trojan
            ## bytes in the file while stdin is clean.
            dirty = os.path.join(tmp, 'dirty.txt')
            with open(dirty, 'wb') as handle:
                handle.write(b'evil \xe2\x80\xae here\n')
            for spelling in (['-', dirty], [dirty, '-'], ['--', '-', dirty]):
                label = '_'.join(
                    'dash' if s == '-' else 'ddash' if s == '--' else 'file'
                    for s in spelling)
                proc = run_stdin_args(b'ok\n', spelling)
                check('M:sibling-%s-scanned' % label, proc.returncode == 0,
                      'real path beside "-" via %r NOT scanned (exit %d) -- '
                      'clean stdin must not mask dirty file bytes'
                      % (spelling, proc.returncode))
                check('M:sibling-%s-listed' % label,
                      dirty.encode() in proc.stdout,
                      'dirty path not listed via %r: %r'
                      % (spelling, proc.stdout[:120]))

            ## BOTH dirty: stdin AND the file suspicious -> BOTH listed (two
            ## records). The single pass reports every matching operand.
            for spelling in (['-', dirty], [dirty, '-']):
                label = '_'.join('dash' if s == '-' else 'file' for s in spelling)
                both = run_stdin_args('bad \u202e stdin\n'.encode('utf-8'), spelling)
                check('M:both-%s-exit' % label, both.returncode == 0,
                      'both-dirty via %r exit %d (want 0)'
                      % (spelling, both.returncode))
                check('M:both-%s-stdin-listed' % label,
                      b'(standard input)' in both.stdout,
                      'stdin not listed when both dirty via %r: %r'
                      % (spelling, both.stdout[:120]))
                check('M:both-%s-file-listed' % label,
                      dirty.encode() in both.stdout,
                      'file not listed when both dirty via %r: %r'
                      % (spelling, both.stdout[:120]))

        ## [O] stdin is scanned regardless of the user's grep OPTIONS: filename
        ## filters (--include / --exclude) do not apply to stdin, and a '-' that
        ## is an option's ARGUMENT must not be mistaken for a stdin operand.
        ## Regression guards: an argv-rewriting stdin fix reintroduces these.
        print('[O] stdin scanned despite grep options '
              '(--include / --exclude / --label)')
        inc = run_stdin_args(b'x \xc3\xa9 y\n', ['--include=*.py'])
        check('O:include-nonascii', inc.returncode == 0,
              '--include + default stdin MISSED (exit %d) -- a filename filter '
              'must not apply to stdin' % inc.returncode)
        exc = run_stdin_args(b'x \x00 y\n', ['--exclude=tmp.*', '-'])
        check('O:exclude-nul', exc.returncode == 0,
              '--exclude + "-" stdin NUL MISSED (exit %d)' % exc.returncode)
        lbl = run_stdin_args(b'x \x07 y\n', ['--label', '-'])
        check('O:label-dash-control', lbl.returncode == 0,
              '"--label -" control byte MISSED (exit %d) -- the "-" is the '
              'label argument, not a stdin operand' % lbl.returncode)

        ## [L] locale / env hostility. The wrapper forces 'export LC_ALL=C', so a
        ## caller's UTF-8 locale and a hostile GREP_OPTIONS must not change
        ## detection. This GUARDS that export: under a UTF-8 parent locale raw
        ## 'grep -P' stops matching a lone / overlong continuation byte (verified:
        ## C matches, C.UTF-8 / en_US.UTF-8 do not), so a wrapper that dropped the
        ## export would MISS them -- while [X] / [I] stay green (the test env is C).
        print('[L] locale/env: detection holds under a UTF-8 locale + GREP_OPTIONS')
        with tempfile.TemporaryDirectory() as tmp:
            cases = {
                'lone_cont': b'a\x80b\n',
                'overlong_nul': b'a\xc0\x80b\n',
                'trunc_3byte': b'a\xe2\x80\n',
                'rlo': 'x \u202e y\n'.encode('utf-8'),
                'del': b'a\x7fb\n',
            }
            hostile_env = (
                ('LC_ALL=C.UTF-8', {'LC_ALL': 'C.UTF-8'}),
                ('LC_ALL=en_US.UTF-8', {'LC_ALL': 'en_US.UTF-8'}),
                ('LANG=en_US.UTF-8', {'LC_ALL': '', 'LANG': 'en_US.UTF-8'}),
                ('GREP_OPTIONS=-v', {'GREP_OPTIONS': '-v'}),
            )
            for cname, data in cases.items():
                path = os.path.join(tmp, 'L_' + cname)
                with open(path, 'wb') as handle:
                    handle.write(data)
                for tag, env_extra in hostile_env:
                    proc = _invoke([tool_path(), path], env_extra=env_extra)
                    check('L:%s[%s]' % (cname, tag), proc.returncode == 0,
                          '%s not flagged under %s (exit %d) -- export LC_ALL=C '
                          'must pin byte semantics'
                          % (cname, tag, proc.returncode))

        ## [DD] leading-dash filenames after '--'. The EXACT point the old
        ## stdin-sniffing wrapper regressed: a file named '-n' or '--include=zzz'
        ## holding a control byte, reached via the end-of-options '--', must be
        ## scanned as a FILE. A future "every arg starts with '-' -> read stdin"
        ## would pass every other test but this one.
        print('[DD] dash-named files after -- are scanned, not treated as options')
        with tempfile.TemporaryDirectory() as tmp:
            for fname in ('-n', '--include=zzz'):
                with open(os.path.join(tmp, fname), 'wb') as handle:
                    handle.write(b'x \x01 y\n')
                ## cwd=tmp so the operand is exactly the dash-name.
                proc = _invoke([tool_path(), '--', fname], cwd=tmp)
                check('DD:%s-scanned' % fname, proc.returncode == 0,
                      'dash-named file %r after -- not scanned (exit %d) -- '
                      'stdin-sniffing has regressed' % (fname, proc.returncode))
                check('DD:%s-listed' % fname, fname.encode() in proc.stdout,
                      'dash-named file %r not listed: %r'
                      % (fname, proc.stdout[:120]))

        ## [G] large input: a single bad byte at the very end of a multi-megabyte
        ## file, and a single line over 1 MiB, must still be flagged (no size or
        ## line-length cutoff hides a trojan byte).
        print('[G] large file / long line: a trailing bad byte is still flagged')
        with tempfile.TemporaryDirectory() as tmp:
            big = os.path.join(tmp, 'big.txt')
            with open(big, 'wb') as handle:
                handle.write(b'A' * (5 * 1024 * 1024))
                handle.write(b'\x7f\n')
            check('G:trailing-byte-5MiB', run_paths([big]).returncode == 0,
                  'trailing DEL in a 5 MiB file not flagged')
            longline = os.path.join(tmp, 'longline.txt')
            with open(longline, 'wb') as handle:
                handle.write(b'A' * (2 * 1024 * 1024))
                handle.write(b'\xe2\x80\xae\n')
            check('G:long-line', run_paths([longline]).returncode == 0,
                  'bidi byte in a >1 MiB single line not flagged')

        ## [S] special files under '-r' must not hang or crash the scan: a FIFO
        ## (grep must not block forever reading it), a symlink to a clean file,
        ## and a dangling symlink. The scan completes within the timeout and still
        ## flags the real dirty file in the tree.
        print('[S] FIFO / symlink / dangling link under -r do not hang or crash')
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, 'real-dirty.txt'), 'wb') as handle:
                handle.write(b'bad \xe2\x80\xae here\n')
            os.mkfifo(os.path.join(tmp, 'a.fifo'))
            with open(os.path.join(tmp, 'target.txt'), 'wb') as handle:
                handle.write(b'clean\n')
            os.symlink('target.txt', os.path.join(tmp, 'good.link'))
            os.symlink('does-not-exist', os.path.join(tmp, 'dangling.link'))
            sp = _invoke([tool_path(), '-r', tmp])
            check('S:no-hang-no-crash', sp.returncode in (0, 1, 2),
                  'special files under -r gave exit %d (124 = hung)'
                  % sp.returncode)
            check('S:finds-real-dirty', b'real-dirty.txt' in sp.stdout,
                  'real dirty file under -r not listed with special files '
                  'present: %r' % sp.stdout[:160])

        ## [V] option pass-through exit contract: --help / -V reach grep and exit
        ## 0; an unknown option is a grep usage error (exit 2) surfaced, not
        ## swallowed. Pins the grep-faithful exit codes so a refactor cannot
        ## quietly change them.
        print('[V] --help / -V exit 0; an unknown option exits 2 (grep-faithful)')
        for opt in ('--help', '-V'):
            vrc = _invoke([tool_path(), opt]).returncode
            check('V:%s-exit0' % opt, vrc == 0,
                  '%s exit %d (want 0, grep pass-through)' % (opt, vrc))
        bogus = _invoke([tool_path(), '--no-such-grep-option']).returncode
        check('V:unknown-option-exit2', bogus == 2,
              'unknown option exit %d (want 2, grep usage error surfaced)' % bogus)

    ## [F] fuzz: random byte files vs an independent byte-level oracle. The exit
    ## code must agree exactly (0 iff a non-clean byte is present), and the
    ## output must stay pure ASCII.
    import random
    rng = random.Random(args.seed)
    ## Bias toward the exact clean/dirty boundary bytes plus clean ASCII.
    byte_pool = (list(b'abcABC 0123\t\n') +
                 [0x00, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x1B, 0x1F,
                  0x20, 0x7E, 0x7F, 0x80, 0x85, 0x9B, 0xC2, 0xE2, 0xF0, 0xFF])
    print('[F] fuzz: %d iterations vs byte-level oracle (seed %d)'
          % (args.iterations, args.seed))
    ## The stdin path buffers to a tempfile and then scans it with the SAME grep
    ## code as a file operand, so stdin-vs-path divergence is a property of the
    ## (small, deterministic) buffering, not of the random bytes. Sample it on a
    ## bounded subset so the heavy path fuzz keeps its full iteration count
    ## without a second wrapper spawn every iteration (which doubled the run).
    stdin_stride = max(1, args.iterations // 400)
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, 'fuzz.bin')
        for i in range(args.iterations):
            data = bytes(rng.choice(byte_pool) for _ in range(rng.randint(0, 48)))
            with open(path, 'wb') as handle:
                handle.write(data)
            proc = run_paths([path])
            want = should_match(data)
            got = proc.returncode == 0
            ok = (got == want) and proc.returncode in (0, 1) \
                and not output_violations(proc.stdout)
            check('F:#%d' % i, ok,
                  'want match=%s got exit=%d in=%r out=%r'
                  % (want, proc.returncode, data[:48], proc.stdout[:48]))
            ## stdin must agree with the path result (slurp-to-tempfile), so the
            ## same random bytes -- including NUL and control -- match the same.
            ## Sampled on stdin_stride to bound the second spawn per iteration.
            if i % stdin_stride == 0:
                sproc = run_stdin(data)
                sok = sproc.returncode in (0, 1) \
                    and sproc.returncode == proc.returncode \
                    and not output_violations(sproc.stdout)
                check('Fstdin:#%d' % i, sok,
                      'stdin disagrees: want match=%s path-exit=%d stdin-exit=%d '
                      'in=%r out=%r'
                      % (want, proc.returncode, sproc.returncode, data[:48],
                         sproc.stdout[:48]))

    print()
    print('%d passed, %d failed' % (passed, failed))
    if fail_samples:
        print('failures (sample):')
        for sample in fail_samples:
            print('  - ' + sample)
    if failed:
        print('RESULT: FAIL')
        return 1
    print('RESULT: PASS (grep-find-unicode-wrapper flags exactly the suspicious '
          'byte classes and never leaks a filename to the terminal)')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
