#!/usr/bin/python3 -Bsu
"""
Comprehensive test + fuzz for grep-find-unicode-wrapper: the helper-scripts bash
wrapper around grep that scans FILES for suspicious content and lists the files
that contain any. It is grep-like: exit 0 if a match was found, exit 1 if not,
and it fails loud (grep's error code, e.g. 2) on a grep error such as an
unreadable path. Matching files are printed one path per line, sorted -u and
streamed through stcat (the stdin counterpart of stecho) so a filename that
itself contains Unicode or a control byte cannot smuggle anything to the
terminal. The exit status comes from grep's own status, never from whether any
path was printed.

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
  [P] self-safety: a filename that itself contains suspicious Unicode OR a raw
      ESC/BEL control byte is sanitized by stcat and still listed -- the
      wrapper's stdout stays pure ASCII.
  [E] errors: an unscannable path -- nonexistent, unreadable (EACCES), or a
      directory without -r -- fails loud with grep's exit 2, even beside a real
      match, never a silent "no match" or false "clean".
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
      --label (a filename filter does not apply to stdin); and --include /
      --exclude DO filter FILES under -r (the option reaches grep), with --label
      relabelling the stdin match.
  [L] locale/env: detection AND sort order hold under a UTF-8 parent locale --
      guards the wrapper's own 'export LC_ALL=C' (an ineffective GREP_OPTIONS=-v
      arm, which grep >= 3.8 ignores, is deliberately not used).
  [DD] leading-dash filenames ('-n', '--include=zzz') after '--' are scanned as
      FILES, not options -- the exact point the old stdin-sniffing wrapper broke.
  [G] large input: a trailing bad byte in a multi-MiB file and a >1 MiB single
      line are still flagged (no size / line-length cutoff).
  [H] recursion also DESCENDS: a dirty file nested in a subdirectory (none at
      top level) is found via -r / --recursive / -R.
  [S] FIFO / symlink / dangling link under '-r' neither hang nor crash (exit 0,
      real match listed); a direct symlink operand to a dirty file exits 0, a
      dangling one exits 2.
  [V] option pass-through: --help / -V exit 0 AND actually ran grep; an unknown
      option exits 2 with grep's usage error on stderr.
  [R] regressions pinned: exit tracks grep's status not output emptiness
      (-q / --quiet / --silent / empty --label= on dirty input exit 0); the byte
      class is a '--regexp=' option (POSIXLY_CORRECT safe); '"$@"' is quoted
      (filenames with spaces / glob metacharacters are not split or expanded);
      a large match list does not E2BIG; large stdin is scanned in full.
  [Z] output-pipeline failure fails closed: when 'sort' or 'stcat' is missing or
      exits non-zero, the matched-path list is incomplete / corrupt, so the
      wrapper exits 2 (error) -- never a silent exit 0 (dropped path) or 1
      (false "clean") on a genuinely dirty file.
  [F] fuzz: random byte files checked against an independent byte-level oracle
      (matches iff any non-clean byte) -- exit code must agree exactly, and the
      output must stay pure ASCII.

No root, no network. The wrapper is resolved from GREP_FIND_UNICODE_WRAPPER_REPO
(a helper-scripts checkout, whose usr/bin is put on PATH so its stcat is used)
else the installed /usr/bin/grep-find-unicode-wrapper.

This file is ASCII-only: every suspicious character is written as a Python escape
and encoded to real UTF-8 bytes at runtime.

Usage: grep_find_unicode_wrapper_test.py [--iterations N] [--seed N] [--fuzz-only]
"""

import argparse
import os
import shutil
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
        ## The wrapper calls stcat / sort from PATH; put the checkout's usr/bin
        ## first so its stcat is used, and set PYTHONPATH so that stcat (a thin
        ## python entry point) can import its stdisplay module from the checkout.
        env['PATH'] = os.path.join(REPO, 'usr/bin') + os.pathsep + env.get('PATH', '')
        env['PYTHONPATH'] = os.path.join(REPO, 'usr/lib/python3/dist-packages')
    return env


def _invoke(argv, data=None, env_extra=None, cwd=None):
    env = tool_env()
    if env_extra:
        env.update(env_extra)
    kwargs = dict(capture_output=True, env=env, check=False,
                  timeout=TIMEOUT_SECONDS, cwd=cwd)
    if data is None:
        ## No stdin payload for this case -> give the child /dev/null, never the
        ## test runner's own inherited stdin. Otherwise running the suite with a
        ## pipe on stdin (e.g. 'printf "\x07" | ...-tests') could feed dirty bytes
        ## to a file-operand case ([DD], [X], [V], ...) and flip its result, or an
        ## open pipe could stall a wrapper that mistakenly read stdin.
        kwargs['stdin'] = subprocess.DEVNULL
    else:
        kwargs['input'] = data
    try:
        return subprocess.run(argv, **kwargs)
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
    r"""The wrapper's stdout (a list of file paths via stcat) must be pure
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
                'overlong_A': b'xx\xc1\x81yy\n',  # overlong 'A' (C0 81); 0xC1 >= 0x80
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
            listed = proc.stdout.decode('ascii', 'replace').splitlines()
            check('M:exit', proc.returncode == 0, 'exit %d' % proc.returncode)
            check('M:only-dirty',
                  set(os.path.basename(x) for x in listed)
                  == {'c_dirty.txt', 'd_dirty.txt'},
                  'listed=%r' % proc.stdout[:160])
            check('M:sorted',
                  listed == sorted(listed),
                  'not sorted: %r' % proc.stdout[:160])

            ## Actually EXERCISE 'sort --unique': feed the SAME dirty path twice
            ## and an out-of-order pair, so a wrapper that dropped 'sort --unique'
            ## (emitting duplicates / unsorted) is caught. The current operands
            ## above are already distinct and pre-sorted, so they would not.
            dup = run_paths([dirty2, dirty1, dirty2])
            dup_listed = dup.stdout.decode('ascii', 'replace').splitlines()
            check('M:dedup-exit', dup.returncode == 0, 'exit %d' % dup.returncode)
            check('M:dedup-unique-sorted',
                  dup_listed == sorted(set(dup_listed))
                  and len(dup_listed) == 2,
                  'sort --unique not applied (dup/unsorted): %r' % dup.stdout[:160])

            ## REGRESSION (whitespace in a path): the wrapper lists one path per
            ## line, so the suite must parse its output with splitlines(), never a
            ## whitespace split(). A dirty file whose own NAME contains spaces must
            ## come back as exactly ONE record; a split-on-whitespace parse shatters
            ## it. Guards the one-path-per-line contract AND the suite's own newline
            ## parsing against a splitlines()->split() regression.
            spaced = os.path.join(tmp, 'a b dirty.txt')
            with open(spaced, 'wb') as handle:
                handle.write(b'evil \x07 byte\n')
            sp = run_paths([spaced])
            sp_lines = sp.stdout.decode('ascii', 'replace').splitlines()
            check('M:whitespace-name-exit', sp.returncode == 0,
                  'exit %d on a space-containing filename' % sp.returncode)
            check('M:whitespace-name-one-record',
                  [os.path.basename(x) for x in sp_lines] == ['a b dirty.txt'],
                  'a space-named path must stay one record, got %r'
                  % sp.stdout[:160])

        ## [P] self-safety: a hostile FILENAME must be sanitized in the output AND
        ## still listed. Two fixtures exercise BOTH sanitizer branches: a name with
        ## non-ASCII bytes (>= 0x80) and a name with raw C0 control bytes (ESC/BEL)
        ## -- the terminal-escape-smuggling vector. The 'listed' check is the point
        ## a broken sanitizer that DROPS the name (printing nothing, exit 0) would
        ## otherwise slip past a safe-but-empty output.
        print('[P] self-safety: hostile filename sanitized AND still listed')
        with tempfile.TemporaryDirectory() as tmp:
            uni_name = 'ev\u202eil\U0001f600.txt'
            path = os.path.join(tmp, uni_name)
            with open(path, 'wb') as handle:
                handle.write(b'content \x07 here\n')
            proc = run_paths([path])
            check('P:exit', proc.returncode == 0, 'exit %d' % proc.returncode)
            check('P:listed', proc.stdout.strip() != b'',
                  'hostile-named match not listed (sanitizer dropped it?): %r'
                  % proc.stdout[:96])
            check('P:safe', not output_violations(proc.stdout),
                  'filename leaked into output: ' + repr(proc.stdout[:96]))
            ## Raw ESC (0x1B) + BEL (0x07) IN THE FILENAME: the exact bytes a
            ## malicious name would use to drive a terminal. output_violations'
            ## ESC / control branches are otherwise never hit by a filename (the
            ## case above is all >= 0x80).
            ctrl_name = 'ev\x1bil\x07.txt'
            cpath = os.path.join(tmp, ctrl_name)
            with open(cpath, 'wb') as handle:
                handle.write(b'content \xe2\x80\xae here\n')
            ## cwd=tmp so the operand is exactly the control-byte basename.
            cproc = _invoke([tool_path(), '--', ctrl_name], cwd=tmp)
            check('P:ctrl-name-exit', cproc.returncode == 0,
                  'exit %d' % cproc.returncode)
            check('P:ctrl-name-listed', cproc.stdout.strip() != b'',
                  'control-named match not listed: %r' % cproc.stdout[:96])
            check('P:ctrl-name-safe', not output_violations(cproc.stdout),
                  'raw ESC/BEL in a filename leaked to stdout: %r'
                  % cproc.stdout[:96])

            ## A real CSI/SGR sequence in a filename, under a COLOR terminal.
            ## stdisplay PRESERVES SGR escapes when a color terminal is in effect
            ## (NO_COLOR unset + COLORTERM / a color TERM), so a wrapper piping the
            ## name through a BARE 'stcat' leaks the raw ESC: '\x1b[8m' (conceal)
            ## then hides the name and every following path on the operator's
            ## screen. The wrapper must force 'NO_COLOR=1 stcat'. Simulate a colour
            ## terminal (NO_COLOR='' neutralises any inherited NO_COLOR=1); this
            ## fixture discriminates only while SGR would otherwise be preserved.
            color_env = {'NO_COLOR': '', 'COLORTERM': 'truecolor',
                         'TERM': 'xterm-256color'}
            sgr_name = 'ev\x1b[8mil\x1b[0m.txt'
            with open(os.path.join(tmp, sgr_name), 'wb') as handle:
                handle.write(b'content \x07 here\n')
            sproc = _invoke([tool_path(), '--', sgr_name], cwd=tmp,
                            env_extra=color_env)
            check('P:sgr-name-exit', sproc.returncode == 0,
                  'exit %d' % sproc.returncode)
            check('P:sgr-name-listed', sproc.stdout.strip() != b'',
                  'SGR-named match not listed (a wrapper that DROPS the whole '
                  'record would pass -safe on empty stdout): %r'
                  % sproc.stdout[:96])
            check('P:sgr-name-safe', not output_violations(sproc.stdout),
                  'SGR escape in a filename leaked to stdout under a colour '
                  'terminal (bare stcat?): %r' % sproc.stdout[:96])

            ## grep's OWN stderr must be sanitized too: a diagnostic such as
            ## 'grep: <name>: No such file' otherwise prints the raw operand name.
            ## A NONEXISTENT SGR-named operand makes grep error (exit 2) with the
            ## name on stderr; assert the stderr is present and ESC/control-free.
            missing_sgr = 'no\x1b[31mpe'
            eproc = _invoke([tool_path(), '--', missing_sgr], cwd=tmp,
                            env_extra=color_env)
            check('P:stderr-sgr-exit2', eproc.returncode == 2,
                  'nonexistent SGR-named operand: want exit 2, got %d'
                  % eproc.returncode)
            ## Prove grep's OWN diagnostic (which names the operand) SURVIVED,
            ## sanitized -- not merely that stderr is non-empty (the wrapper also
            ## emits its own fixed ASCII error, which would satisfy a non-empty
            ## check even if grep's hostile diagnostic were dropped or leaked raw
            ## to stdout). The ESC (0x1b) of 'no\x1b[31mpe' must become '_', i.e.
            ## the sanitized name 'no_[31mpe' appears and no raw ESC/control does.
            check('P:stderr-sgr-safe',
                  b'no_[31mpe' in eproc.stderr
                  and not output_violations(eproc.stderr),
                  'grep stderr must carry the SANITIZED hostile operand name '
                  '(no_[31mpe) and no raw ESC/control: %r' % eproc.stderr[:160])

            ## A filename with an EMBEDDED NEWLINE: detection (exit 0) must still
            ## hold. Its printed path necessarily splits across output lines -- an
            ## inherent line-oriented 'grep -l' limitation documented in the man
            ## page -- so pin the security-relevant property (the dirty file is
            ## still FOUND) and that no control/ESC byte leaks, not a single record.
            nl_name = 'ok\nplanted.txt'
            with open(os.path.join(tmp, nl_name), 'wb') as handle:
                handle.write(b'content \x07 here\n')
            nproc = _invoke([tool_path(), '--', nl_name], cwd=tmp)
            check('P:newline-name-detected', nproc.returncode == 0,
                  'dirty file whose name contains a newline must still be '
                  'detected (exit 0), got %d' % nproc.returncode)
            check('P:newline-name-listed',
                  b'ok' in nproc.stdout and b'planted.txt' in nproc.stdout,
                  'BOTH newline-split name parts (ok / planted.txt) must be '
                  'listed -- not merely non-empty output, so a wrapper that '
                  'emits only the pre-newline part (or drops the record and '
                  'passes -safe vacuously) is caught: %r' % nproc.stdout[:96])
            check('P:newline-name-safe', not output_violations(nproc.stdout),
                  'newline-named output leaked a control/ESC byte: %r'
                  % nproc.stdout[:96])

        ## [E] errors: a path grep cannot scan must fail loud with grep's exit 2 --
        ## NOT a silent "no match" (exit 1) and NOT a false "clean" (exit 0). This
        ## is the security-critical contract: a file that could not be read must
        ## never be reported safe. Covered: a NONEXISTENT path (ENOENT), an
        ## UNREADABLE file (EACCES), a DIRECTORY operand without -r (EISDIR), and
        ## -- the subtle one -- an error path ALONGSIDE a real match, where grep
        ## prints the match AND exits 2; the wrapper must surface the 2, so its
        ## exit is read from grep's own status, never from "did any path print".
        print('[E] errors: unscannable path (missing / unreadable / dir) exits 2, '
              'even beside a real match')
        with tempfile.TemporaryDirectory() as tmp:
            proc = run_paths([os.path.join(tmp, 'does-not-exist')])
            check('E:nonexistent:exit', proc.returncode == 2,
                  'nonexistent path: want grep exit 2, got %d' % proc.returncode)

            ## EACCES is only observable as non-root: root bypasses file perms, so
            ## a chmod-0 file is still readable and the precondition cannot exist.
            ## The suite is a non-root suite (docstring), but guard it so a root CI
            ## does not turn an unobservable contract into a spurious failure.
            if os.geteuid() != 0:
                unreadable = os.path.join(tmp, 'unreadable.txt')
                with open(unreadable, 'wb') as handle:
                    handle.write(b'secret \xe2\x80\xae content\n')
                os.chmod(unreadable, 0)
                ur = run_paths([unreadable])
                check('E:unreadable:exit', ur.returncode == 2,
                      'unreadable (chmod 0) file: want exit 2, got %d -- an '
                      'unreadable file must never be reported clean'
                      % ur.returncode)
                os.chmod(unreadable, 0o600)

                ## EACCES encountered DURING -r traversal (not a direct operand):
                ## a chmod-0 file beside a readable dirty one. grep -r lists the
                ## readable match AND exits 2 on the unreadable file -- the
                ## traversal permission error must not be swallowed into a clean
                ## exit, and the sibling must still be reported.
                rtree = os.path.join(tmp, 'rtree')
                os.makedirs(rtree)
                with open(os.path.join(rtree, 'seen.txt'), 'wb') as handle:
                    handle.write(b'dirty \x07 seen\n')
                noread = os.path.join(rtree, 'noread.txt')
                with open(noread, 'wb') as handle:
                    handle.write(b'secret \xe2\x80\xae here\n')
                os.chmod(noread, 0)
                rr = _invoke([tool_path(), '-r', rtree])
                check('E:unreadable-under-r:exit2', rr.returncode == 2,
                      'chmod-0 file during -r traversal: want exit 2, got %d -- '
                      'a traversal permission error must not read as clean'
                      % rr.returncode)
                check('E:unreadable-under-r:sibling-listed',
                      b'seen.txt' in rr.stdout,
                      'the readable dirty sibling must still be listed beside '
                      'the EACCES file, got %r' % rr.stdout[:120])
                os.chmod(noread, 0o600)

            ## A directory operand WITHOUT -r: GNU grep reports "Is a directory"
            ## and exits 2 (it is not a silent no-match).
            d_rc = run_paths([tmp]).returncode
            check('E:directory-no-r:exit', d_rc == 2,
                  'directory operand without -r: want exit 2, got %d' % d_rc)

            ## Error path BESIDE a real match. grep lists the dirty file AND exits
            ## 2 for the missing one; a wrapper that decided its exit from "some
            ## path was printed" would return 0 and SILENTLY MASK the unscanned
            ## operand. Both operand orders.
            dirty = os.path.join(tmp, 'dirty.txt')
            with open(dirty, 'wb') as handle:
                handle.write(b'evil \xe2\x80\xae here\n')
            missing = os.path.join(tmp, 'gone')
            for operands in ([dirty, missing], [missing, dirty]):
                mix = run_paths(operands)
                tag = 'dirty-first' if operands[0] == dirty else 'missing-first'
                check('E:match-plus-error:%s:exit' % tag, mix.returncode == 2,
                      'match + unscannable %r: want exit 2 (grep error surfaced), '
                      'got %d -- a printed match must not mask the error'
                      % (operands, mix.returncode))
                check('E:match-plus-error:%s:listed' % tag,
                      b'dirty.txt' in mix.stdout,
                      'the real match should still be listed: %r'
                      % mix.stdout[:120])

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
        ## The label must be grep's own '(standard input)', never an internal
        ## tempfile path -- an exit-code-only check could not tell them apart.
        check('K:stdin-control-label',
              stdin_control.stdout.strip() == b'(standard input)',
              'expected "(standard input)", got %r' % stdin_control.stdout[:96])
        ## NUL is the byte a bash variable cannot carry; --binary-files=text lets
        ## the single grep match it directly on stdin.
        stdin_nul = run_stdin(b'x \x00 y\n')
        check('K:stdin-nul-detected', stdin_nul.returncode == 0,
              'NUL-only stdin MISSED (exit %d)' % stdin_nul.returncode)
        check('K:stdin-nul-label',
              stdin_nul.stdout.strip() == b'(standard input)',
              'expected "(standard input)", got %r' % stdin_nul.stdout[:96])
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

        ## Recursion must DESCEND into subdirectories, not merely list depth 0.
        ## The dirty file is nested with NO top-level dirty file, so a shallow
        ## 'for f in dir/*' regression would miss it. Checked for every recursive
        ## spelling the wrapper forwards verbatim: -r, --recursive, -R.
        print('[H] recursion descends into subdirs (-r / --recursive / -R)')
        with tempfile.TemporaryDirectory() as tmp:
            nested = os.path.join(tmp, 'sub', 'deeper')
            os.makedirs(nested)
            with open(os.path.join(nested, 'deep.txt'), 'wb') as handle:
                handle.write(b'buried \xe2\x80\xae byte\n')
            for flag in ('-r', '--recursive', '-R'):
                rp = _invoke([tool_path(), flag, tmp])
                check('H:descend-%s-exit' % flag, rp.returncode == 0,
                      '%s did not find the nested dirty file (exit %d)'
                      % (flag, rp.returncode))
                check('H:descend-%s-listed' % flag, b'deep.txt' in rp.stdout,
                      '%s did not descend into subdirs: %r'
                      % (flag, rp.stdout[:120]))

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
                ## The CLEAN sibling path must NOT be listed: only the dirty
                ## operand (here stdin) is a match. A substring-only label check
                ## would pass even if the clean file were falsely printed too.
                check('M:mixed-%s-clean-absent' % label,
                      os.path.basename(clean).encode() not in na.stdout,
                      'clean sibling falsely listed via %r: %r'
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
                ## stdin was CLEAN here, so it must NOT be listed: only the dirty
                ## file is a match.
                check('M:sibling-%s-stdin-absent' % label,
                      b'(standard input)' not in proc.stdout,
                      'clean stdin falsely listed via %r: %r'
                      % (spelling, proc.stdout[:120]))

            ## BOTH operands clean -> no match: exit 1, nothing printed. Guards a
            ## regression that always lists stdin (or the sibling) regardless.
            for spelling in (['-', clean], [clean, '-']):
                label = '_'.join('dash' if s == '-' else 'file' for s in spelling)
                bc = run_stdin_args(b'ok\n', spelling)
                check('M:both-clean-%s-no-match' % label,
                      bc.returncode == 1 and bc.stdout == b'',
                      'both-clean via %r: want exit 1 empty, got exit %d out=%r'
                      % (spelling, bc.returncode, bc.stdout[:96]))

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
                ## EXACTLY two records (stdin + the file), no spurious third line:
                ## a substring check alone would miss an extra false listing.
                check('M:both-%s-two-records' % label,
                      len(both.stdout.splitlines()) == 2,
                      'want exactly 2 output records via %r, got %r'
                      % (spelling, both.stdout[:160]))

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
        excl = run_stdin_args(b'x \x00 y\n', ['--exclude=tmp.*', '-'])
        check('O:exclude-nul', excl.returncode == 0,
              '--exclude + "-" stdin NUL MISSED (exit %d)' % excl.returncode)
        lbl = run_stdin_args(b'x \x07 y\n', ['--label', '-'])
        check('O:label-dash-control', lbl.returncode == 0,
              '"--label -" control byte MISSED (exit %d) -- the "-" is the '
              'label argument, not a stdin operand' % lbl.returncode)
        ## The '-' here is --label's ARGUMENT, so the stdin match is reported with
        ## label '-', not '(standard input)'. Asserting the stdout proves the
        ## option (and its argument) reached grep: a wrapper that dropped '--label'
        ## would print '(standard input)' and still pass an exit-only check.
        check('O:label-dash-stdout', lbl.stdout.strip() == b'-',
              '"--label -" should relabel the stdin match to "-", got %r'
              % lbl.stdout[:96])

        ## --include / --exclude applied to FILES under -r (not just stdin, where
        ## a filename filter is a no-op): a wrapper that stripped these filter
        ## options would scan the wrong files and go undetected.
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, 'a.py'), 'wb') as handle:
                handle.write(b'dirty \x07 py\n')
            with open(os.path.join(tmp, 'a.txt'), 'wb') as handle:
                handle.write(b'dirty \x07 txt\n')
            incf = _invoke([tool_path(), '-r', '--include=*.py', tmp])
            check('O:include-file-exit', incf.returncode == 0,
                  '-r --include=*.py: exit %d (want 0)' % incf.returncode)
            ## Compare LISTED BASENAMES, not a substring of the whole output: the
            ## output carries the absolute temp path, so 'b"a.txt" not in stdout'
            ## false-rejects a correct result whenever the temp path itself contains
            ## 'a.txt' (e.g. TMPDIR=/tmp/a.txt-parent).
            inc_names = {os.path.basename(x) for x
                         in incf.stdout.decode('ascii', 'replace').splitlines()}
            check('O:include-file-only-py',
                  inc_names == {'a.py'},
                  '--include=*.py must list a.py only (by basename), got %r'
                  % incf.stdout[:120])
            ## Two dirty files, one matched by --exclude and one not: the excluded
            ## file must be skipped and the sibling still found (so a regression
            ## that DROPS the filter -- listing both -- or skips ALL files, or
            ## always exits 1, is caught, not just a bare exit-code check).
            with tempfile.TemporaryDirectory() as tmp2:
                with open(os.path.join(tmp2, 'bad.skip'), 'wb') as handle:
                    handle.write(b'dirty \x07 skip\n')
                with open(os.path.join(tmp2, 'bad.keep'), 'wb') as handle:
                    handle.write(b'dirty \x07 keep\n')
                excf = _invoke([tool_path(), '-r', '--exclude=*.skip', tmp2])
                check('O:exclude-file-keeps-sibling',
                      excf.returncode == 0
                      and b'bad.keep' in excf.stdout
                      and b'bad.skip' not in excf.stdout,
                      '-r --exclude=*.skip: want exit 0 listing bad.keep only '
                      '(filter honored, sibling still scanned), got exit %d %r'
                      % (excf.returncode, excf.stdout[:120]))
                ## All-excluded tree -> exit 1 AND empty stdout (the filter really
                ## reached grep, not a vacuous pass that scanned nothing).
                os.remove(os.path.join(tmp2, 'bad.keep'))
                excn = _invoke([tool_path(), '-r', '--exclude=*.skip', tmp2])
                check('O:exclude-file-no-match',
                      excn.returncode == 1 and excn.stdout == b'',
                      '-r --exclude=*.skip over an all-excluded tree: want exit 1 '
                      'with empty stdout, got exit %d %r'
                      % (excn.returncode, excn.stdout[:120]))

        ## [L] locale / env hostility. The wrapper forces 'export LC_ALL=C', so a
        ## caller's UTF-8 locale must not change detection OR output ordering. This
        ## GUARDS that export two ways:
        ##   (detection) under a UTF-8 parent locale raw 'grep -P' stops matching a
        ##     lone / overlong continuation byte (verified: C matches, C.UTF-8 /
        ##     en_US.UTF-8 do not), so dropping the export would MISS them while
        ##     [X] / [I] stay green (the test env is C);
        ##   (ordering) 'sort --unique' collates by LC_ALL, so dropping the export
        ##     under en_US.UTF-8 would reorder the listed paths.
        ## A hostile 'GREP_OPTIONS=-v' is deliberately NOT tested: GNU grep >= 3.8
        ## ignores GREP_OPTIONS entirely, so such a case passes whether or not the
        ## export is present -- a vacuous guard giving false confidence.
        print('[L] locale: detection AND sort order hold under a UTF-8 parent '
              'locale (guards export LC_ALL=C)')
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

            ## Sort-order guard: two dirty files whose basenames collate
            ## DIFFERENTLY in C ('B' 0x42 < 'a' 0x61) vs a UTF-8 locale (which
            ## case-folds so 'a' precedes 'B'). Run under en_US.UTF-8; the wrapper's
            ## export LC_ALL=C must yield C order (B before a). Dropping the export
            ## would list them in UTF-8 order, flipping this.
            ## Non-vacuous precondition: this guard discriminates only if
            ## en_US.UTF-8 is actually installed and collates case-insensitively
            ## (a before B), i.e. DIFFERENTLY from C. If the locale is absent,
            ## glibc silently falls back to C, so a wrapper that DROPPED
            ## 'export LC_ALL=C' would still give C order and the guard would pass
            ## vacuously. Prove the locale is live with a DIRECT 'sort' (not the
            ## wrapper); a required locale that is missing is an environment bug
            ## -> FATAL (exit 1), never a silent skip.
            probe = subprocess.run(
                ['sort'], input=b'a_dirty\nB_dirty\n', capture_output=True,
                env=dict(os.environ, LC_ALL='en_US.UTF-8'), check=False)
            probe_order = probe.stdout.decode('ascii', 'replace').split()
            if probe_order != ['a_dirty', 'B_dirty']:
                raise SystemExit(
                    'FATAL: en_US.UTF-8 is not active (direct sort gave %r, want '
                    'UTF-8 order [a_dirty, B_dirty]); the [L] sort-order guard '
                    'would be vacuous. Install the en_US.UTF-8 locale -- an '
                    'environment bug, not a skippable condition.' % probe_order)
            upper_b = os.path.join(tmp, 'B_dirty')
            lower_a = os.path.join(tmp, 'a_dirty')
            for p in (upper_b, lower_a):
                with open(p, 'wb') as handle:
                    handle.write(b'dirty \x07 here\n')
            so = _invoke([tool_path(), lower_a, upper_b],
                         env_extra={'LC_ALL': 'en_US.UTF-8'})
            so_names = [os.path.basename(x)
                        for x in so.stdout.decode('ascii', 'replace').splitlines()]
            check('L:sort-order-C-collation',
                  so.returncode == 0 and so_names == ['B_dirty', 'a_dirty'],
                  'export LC_ALL=C must force C sort order [B_dirty, a_dirty], '
                  'got exit %d names=%r' % (so.returncode, so_names))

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

        ## Large MATCH LIST: a '-r' scan whose matched paths exceed Linux's
        ## MAX_ARG_STRLEN (128 KiB for a single argv element). A wrapper that
        ## passed the whole list as one 'stecho "$msg"' argument aborts with E2BIG
        ## ("Argument list too long", exit 126) and -- in the documented
        ## 'if grep-find-unicode-wrapper -r ...; then' idiom -- FAILS OPEN (126 is
        ## falsy, so a dir full of trojans reads as clean). Streaming the paths to
        ## 'stcat' on stdin has no argv limit, so this must exit 0 with every file
        ## listed.
        print('[G] large match list (> MAX_ARG_STRLEN) must not E2BIG / fail open')
        with tempfile.TemporaryDirectory() as tmp:
            sub = os.path.join(tmp, 'many')
            os.makedirs(sub)
            pad = 'x' * 48  # long-ish names so total path bytes climb fast
            ## MAX_ARG_STRLEN is PAGE_SIZE * 32, so a fixed 160 KiB target is only
            ## over the cap on a 4 KiB-page kernel; on a 16/64 KiB-page kernel
            ## (some ARM64) the cap is 512 KiB / 2 MiB and the old stecho-"$msg"
            ## bug would NOT abort -- a vacuous guard. Derive the target from the
            ## live page size (+ 32 KiB margin) so it always exceeds the cap.
            try:
                arg_strlen_cap = os.sysconf('SC_PAGE_SIZE') * 32
            except (ValueError, OSError):
                arg_strlen_cap = 128 * 1024
            target_bytes = arg_strlen_cap + 32 * 1024
            total = 0
            count = 0
            while total < target_bytes:
                name = 'dirty_%05d_%s.txt' % (count, pad)
                fp = os.path.join(sub, name)
                with open(fp, 'wb') as handle:
                    handle.write(b'x \x07 y\n')
                total += len(fp.encode()) + 1  # +1 for the newline joiner
                count += 1
            mlproc = _invoke([tool_path(), '-r', sub])
            listed = mlproc.stdout.decode('ascii', 'replace').splitlines()
            check('G:large-match-list-exit0', mlproc.returncode == 0,
                  'exit %d scanning %d dirty files (~%d KiB of paths) -- 126 = '
                  'E2BIG fail-open on the match list; stderr=%r'
                  % (mlproc.returncode, count, total // 1024, mlproc.stderr[:120]))
            check('G:large-match-list-all-listed', len(listed) == count,
                  'listed %d of %d dirty paths (truncated match list?)'
                  % (len(listed), count))

        ## Large STDIN: the full stream must be scanned, so a trailing bad byte
        ## after >1 MiB is still caught (a wrapper that read only the first 64 KiB
        ## / 1 MiB of stdin would miss it), and a large CLEAN stream stays a clean
        ## no-match.
        print('[G] large stdin: trailing bad byte past 1 MiB still caught')
        big_dirty = run_stdin(b'A' * (2 * 1024 * 1024) + b'\x7f\n')
        check('G:large-stdin-dirty', big_dirty.returncode == 0,
              'trailing DEL after 2 MiB of stdin MISSED (exit %d) -- stdin was '
              'truncated?' % big_dirty.returncode)
        big_clean = run_stdin(b'A' * (2 * 1024 * 1024) + b'\n')
        check('G:large-stdin-clean',
              big_clean.returncode == 1 and big_clean.stdout == b'',
              '2 MiB clean stdin: want exit 1 empty, got exit %d out=%r'
              % (big_clean.returncode, big_clean.stdout[:80]))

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
            ## A correct wrapper exits 0 here: GNU grep -r skips the FIFO and the
            ## in-tree symlinks and finds real-dirty.txt. Accepting exit 1 or 2
            ## would let a regression that errors out or misses the match pass with
            ## the file still named on a stray line.
            check('S:no-hang-finds-dirty',
                  sp.returncode == 0 and b'real-dirty.txt' in sp.stdout,
                  'special files under -r: want exit 0 with real-dirty.txt listed, '
                  'got exit %d out=%r (124 = hung)'
                  % (sp.returncode, sp.stdout[:160]))

            ## Direct symlink OPERANDS (grep follows a symlink named on the command
            ## line): a link to a dirty file must be scanned (exit 0), a dangling
            ## link must fail loud (exit 2), never a silent no-match.
            os.symlink('real-dirty.txt', os.path.join(tmp, 'dirty.link'))
            dl = _invoke([tool_path(), '--', 'dirty.link'], cwd=tmp)
            check('S:symlink-to-dirty-exit0', dl.returncode == 0,
                  'direct symlink to a dirty file: want exit 0, got %d'
                  % dl.returncode)
            dang = _invoke([tool_path(), '--', 'dangling.link'], cwd=tmp)
            check('S:dangling-symlink-exit2', dang.returncode == 2,
                  'direct dangling symlink operand: want grep exit 2, got %d'
                  % dang.returncode)

        ## [V] option pass-through exit contract: --help / -V reach grep and exit
        ## 0; an unknown option is a grep usage error (exit 2) surfaced, not
        ## swallowed. Pins the grep-faithful exit codes so a refactor cannot
        ## quietly change them.
        print('[V] --help / -V exit 0; an unknown option exits 2 (grep-faithful)')
        for opt in ('--help', '-V'):
            vproc = _invoke([tool_path(), opt])
            check('V:%s-exit0' % opt, vproc.returncode == 0,
                  '%s exit %d (want 0, grep pass-through)'
                  % (opt, vproc.returncode))
            ## grep MUST actually have run: a stub that prints arbitrary text and
            ## exits 0 passes the exit check, and a bare 'grep' substring is too weak --
            ## it matches 'not grep'. Both grep --help and grep -V emit the literal
            ## 'GNU grep' (the -V banner 'grep (GNU grep) X.Y' and the --help 'GNU grep
            ## home page' line), which a trivial non-grep stub cannot fake and which
            ## survives the wrapper's sort + stcat (an ASCII within-line substring).
            ## Non-empty stdout alone is not proof.
            check('V:%s-ran' % opt, b'GNU grep' in vproc.stdout,
                  "%s output lacks the 'GNU grep' banner -- did grep run? %r"
                  % (opt, vproc.stdout[:96]))
        bogus = _invoke([tool_path(), '--no-such-grep-option'])
        check('V:unknown-option-exit2', bogus.returncode == 2,
              'unknown option exit %d (want 2, grep usage error surfaced)'
              % bogus.returncode)
        ## Exit 2 alone is also ENOENT ("No such file"); require grep's OWN
        ## unrecognized-option wording. A bare 'option' substring is NOT proof: the
        ## ENOENT message merely ECHOES the option name, so a wrapper that passed
        ## '--no-such-grep-option' as a FILE operand would exit 2 and contain
        ## 'option' yet never have reported a usage error. 'unrecognized option' is
        ## emitted only on the real option-parsing error.
        check('V:unknown-option-stderr',
              b'unrecognized option' in bogus.stderr,
              'unknown option: expected grep unrecognized-option wording on '
              'stderr, got %r' % bogus.stderr[:120])

        ## [R] exit-contract + argv regression guards. These pin the bugs fixed in
        ## the single-pass rewrite so they cannot silently return:
        ##   - the exit status MUST come from grep's own status, not from whether
        ##     any path was printed. '-q'/'--quiet'/'--silent' make grep match
        ##     (exit 0) with NO stdout; an empty '--label=' makes a stdin match
        ##     print only a blank line. An output-emptiness test would call all of
        ##     these "no match" (exit 1) -- a FALSE CLEAN on genuinely dirty input.
        ##   - the byte class is passed as an OPTION ('--regexp='), never a
        ##     positional pattern, so 'POSIXLY_CORRECT=1' (which stops option
        ##     parsing at the first non-option operand) cannot turn the user's
        ##     flags / '--' into filenames and break the scan.
        ##   - '"$@"' is quoted, so a filename with spaces is one operand and a
        ##     filename with a glob metacharacter is not expanded against the cwd.
        print('[R] exit-from-grep-status, --regexp option, and "$@" quoting')
        with tempfile.TemporaryDirectory() as tmp:
            dpath = os.path.join(tmp, 'dirty.txt')
            with open(dpath, 'wb') as handle:
                handle.write(b'evil \xe2\x80\xae here\n')
            with open(os.path.join(tmp, 'clean.txt'), 'wb') as handle:
                handle.write(b'plain ascii here\n')
            dirty_stdin = 'x \u202e y\n'.encode('utf-8')

            ## grep suppresses output but still exits 0 on a match -- must be 0.
            ## The clean-input companion pins the OTHER side: -q on a clean file
            ## must exit 1, so a wrapper hardcoding exit 0 whenever -q is present
            ## (which would pass every dirty-side check) is still caught.
            for q in ('-q', '--quiet', '--silent'):
                qf = _invoke([tool_path(), q, '--', 'dirty.txt'], cwd=tmp)
                check('R:%s-file-exit0' % q, qf.returncode == 0,
                      '%s on a dirty file: want exit 0 (match), got %d -- exit '
                      'must track grep status, not output emptiness'
                      % (q, qf.returncode))
                qc = _invoke([tool_path(), q, '--', 'clean.txt'], cwd=tmp)
                check('R:%s-clean-exit1' % q, qc.returncode == 1,
                      '%s on a clean file: want exit 1 (no match), got %d'
                      % (q, qc.returncode))
                qs = run_stdin_args(dirty_stdin, [q])
                check('R:%s-stdin-exit0' % q, qs.returncode == 0,
                      '%s on dirty stdin: want exit 0, got %d' % (q, qs.returncode))

            ## Empty --label=: grep matches stdin and prints only an (empty) label
            ## line; command substitution would strip it to "" and misreport clean.
            el = run_stdin_args(dirty_stdin, ['--label='])
            check('R:empty-label-stdin-exit0', el.returncode == 0,
                  'empty --label= on dirty stdin: want exit 0 (match), got %d'
                  % el.returncode)

            ## POSIXLY_CORRECT must not break '--' or '-r' handling.
            pc = _invoke([tool_path(), '--', 'dirty.txt'], cwd=tmp,
                         env_extra={'POSIXLY_CORRECT': '1'})
            check('R:posixly-correct-file-exit0', pc.returncode == 0,
                  'POSIXLY_CORRECT=1 -- dirty.txt: want exit 0, got %d (pattern '
                  'must be an option, not a positional operand)' % pc.returncode)
            pcr = _invoke([tool_path(), '-r', '--', '.'], cwd=tmp,
                          env_extra={'POSIXLY_CORRECT': '1'})
            check('R:posixly-correct-r-exit0', pcr.returncode == 0,
                  'POSIXLY_CORRECT=1 -r -- .: want exit 0, got %d' % pcr.returncode)

        ## '"$@"' quoting: a space in a name must not word-split into two operands,
        ## and a glob metacharacter must not expand against the cwd. All three
        ## files are dirty; only the two NAMED operands may be listed -- never the
        ## glob-sibling 'glob1.txt'. Unquoting '$@' would split 'my dirty.txt'
        ## (-> a grep error) or glob 'glob*.txt' to also scan 'glob1.txt'.
        with tempfile.TemporaryDirectory() as tmp:
            for name in ('my dirty.txt', 'glob*.txt', 'glob1.txt'):
                with open(os.path.join(tmp, name), 'wb') as handle:
                    handle.write(b'dirty \x07 here\n')
            qt = _invoke([tool_path(), '--', 'my dirty.txt', 'glob*.txt'], cwd=tmp)
            qt_lines = [ln for ln in qt.stdout.decode('ascii', 'replace').splitlines()
                        if ln]
            check('R:quoting-exit0', qt.returncode == 0,
                  'quoted "$@": want exit 0, got %d stderr=%r'
                  % (qt.returncode, qt.stderr[:120]))
            check('R:quoting-exact-operands',
                  sorted(qt_lines) == sorted(['my dirty.txt', 'glob*.txt']),
                  'quoted "$@" must list exactly the two named operands (no '
                  'word-split, no glob to glob1.txt), got %r' % qt_lines)

        ## [Z] output-pipeline fail-closed. The wrapper streams grep's matches
        ## through 'sort --unique | stcat'. Reading only grep's own status would
        ## MASK a sort / stcat failure: a dirty file (grep exit 0) whose stcat
        ## crashed or whose stcat binary is absent would still exit 0 with NO
        ## path printed (silent loss), and a missing dependency would read as a
        ## plain "clean". The wrapper instead captures the WHOLE PIPESTATUS and
        ## exits 2 when sort or stcat fails. Force each element to fail via a
        ## PATH holding only the needed binaries (a fake that exits non-zero, or
        ## an absent one), on a genuinely dirty file.
        print('[Z] output-pipeline (sort/stcat) failure fails closed -- exit 2, '
              'not a silent clean')
        real_grep = shutil.which('grep')
        real_sort = shutil.which('sort')
        real_cat = shutil.which('cat')
        real_stcat = os.path.join(REPO, 'usr/bin/stcat') if REPO \
            else shutil.which('stcat')
        check('Z:deps-present',
              bool(real_grep and real_sort and real_cat
                   and real_stcat and os.path.exists(real_stcat)),
              'need real grep/sort/cat/stcat to build the crippled-PATH cases '
              '(grep=%r sort=%r cat=%r stcat=%r)'
              % (real_grep, real_sort, real_cat, real_stcat))
        if real_grep and real_sort and real_cat \
                and real_stcat and os.path.exists(real_stcat):
            def _fake_bin(path, code):
                ## A drain-stdin-then-exit<code> stand-in for sort / stcat. It
                ## MUST drain stdin, or its upstream (grep) dies of SIGPIPE (141)
                ## before the wrapper can read the pipe status -- hence 'cat' is
                ## symlinked into the crippled PATH below just for this.
                with open(path, 'w', encoding='ascii') as handle:
                    handle.write('#!/bin/sh\ncat >/dev/null\nexit %d\n' % code)
                ## 0o700 (owner-only): the fake runs as the test user; no need for
                ## a world-exec bit (bandit B103).
                os.chmod(path, 0o700)

            def _run_crippled(include_stcat=True, stcat_code=None,
                              sort_code=None, include_sort=True, many=False):
                ## PATH holds grep + cat (+ sort unless include_sort=False)
                ## (+ optionally stcat). A *_code of None symlinks the real
                ## binary; an int installs a fake exiting that code;
                ## include_stcat / include_sort=False omits that binary entirely
                ## (absent -> command-not-found 127 in the pipe). 'cat' is present
                ## solely so a fake can drain its stdin. many=False scans a single
                ## one-byte-dirty file; many=True scans a match list sized to exceed
                ## the live pipe buffer via -r (needed to make an ABSENT sort
                ## SIGPIPE-kill grep). PYTHONPATH (from tool_env) still
                ## lets a real stcat import stdisplay. Returns the wrapper proc.
                tmp = tempfile.mkdtemp()
                try:
                    bindir = os.path.join(tmp, 'bin')
                    os.mkdir(bindir)
                    os.symlink(real_grep, os.path.join(bindir, 'grep'))
                    os.symlink(real_cat, os.path.join(bindir, 'cat'))
                    if include_sort:
                        if sort_code is None:
                            os.symlink(real_sort, os.path.join(bindir, 'sort'))
                        else:
                            _fake_bin(os.path.join(bindir, 'sort'), sort_code)
                    if include_stcat:
                        if stcat_code is None:
                            os.symlink(real_stcat, os.path.join(bindir, 'stcat'))
                        else:
                            _fake_bin(os.path.join(bindir, 'stcat'), stcat_code)
                    if many:
                        corpus = os.path.join(tmp, 'corpus')
                        os.makedirs(corpus)
                        pad = 'y' * 48
                        ## grep SIGPIPE-dies (sort absent -> stdout closed) only once
                        ## its OUTPUT (the matched path list) exceeds the pipe buffer,
                        ## which is 16 * PAGE_SIZE: 64 KiB on 4 KiB pages but up to 1
                        ## MiB on a 64 KiB-page ARM64 kernel. A fixed 160 KiB corpus
                        ## fits that buffer there, so grep finishes, exits 0, and the
                        ## SIGPIPE path is never taken (vacuous). Size from the live
                        ## page size (+ margin) so it always overflows the buffer.
                        try:
                            pipe_cap = os.sysconf('SC_PAGE_SIZE') * 16
                        except (ValueError, OSError):
                            pipe_cap = 64 * 1024
                        corpus_target = pipe_cap + 64 * 1024
                        total = 0
                        n = 0
                        while total < corpus_target:
                            fp = os.path.join(corpus,
                                              'd_%05d_%s.txt' % (n, pad))
                            with open(fp, 'wb') as handle:
                                handle.write(b'x \x80 y\n')
                            total += len(fp.encode()) + 1
                            n += 1
                        argv = [tool_path(), '-r', corpus]
                    else:
                        with open(os.path.join(tmp, 'dirty.txt'), 'wb') as handle:
                            handle.write(b'bad \x80 byte\n')
                        argv = [tool_path(), '--', 'dirty.txt']
                    return _invoke(argv, cwd=tmp, env_extra={'PATH': bindir})
                finally:
                    shutil.rmtree(tmp, ignore_errors=True)

            ## (a) stcat absent -> command-not-found (127) in the pipe.
            za = _run_crippled(include_stcat=False, stcat_code=None,
                               sort_code=None)
            check('Z:stcat-missing-exit2', za.returncode == 2,
                  'dirty file, stcat absent from PATH: want exit 2 (fail '
                  'closed), got %d -- a missing sanitizer must never read as '
                  'clean' % za.returncode)
            ## (b) stcat present but exits non-zero (crash on a crafted name, OOM).
            zb = _run_crippled(include_stcat=True, stcat_code=3, sort_code=None)
            check('Z:stcat-fail-exit2', zb.returncode == 2,
                  'dirty file, stcat exiting 3: want exit 2 (fail closed), '
                  'got %d' % zb.returncode)
            ## (c) sort fails (spill / merge write error) with a working stcat.
            zc = _run_crippled(include_stcat=True, stcat_code=None, sort_code=4)
            check('Z:sort-fail-exit2', zc.returncode == 2,
                  'dirty file, sort exiting 4: want exit 2 (fail closed), '
                  'got %d' % zc.returncode)
            ## Positive control: all three real -> the SAME dirty file is a
            ## normal match (exit 0), proving the exit-2s above come from the
            ## crippled element, not the restricted PATH itself.
            zok = _run_crippled(include_stcat=True, stcat_code=None,
                                sort_code=None)
            check('Z:all-real-exit0', zok.returncode == 0,
                  'dirty file, all real deps on a bare PATH: want exit 0 '
                  '(match), got %d stderr=%r'
                  % (zok.returncode, zok.stderr[:160]))
            ## (d) sort ABSENT entirely, with a match list over the pipe buffer: the
            ## sort closes grep's stdout, SIGPIPE-killing grep (status 141). The
            ## fail-closed check must run BEFORE check_grep_status (which would
            ## 'exit 141' on grep's status), normalising it to exit 2. A single
            ## small match fits the pipe buffer (grep exits 0, no SIGPIPE) and
            ## would pass even the buggy order, so force the large corpus.
            zd = _run_crippled(include_sort=False, many=True)
            check('Z:sort-absent-sigpipe-exit2', zd.returncode == 2,
                  'large -r scan, sort absent (grep SIGPIPE 141): want exit 2 '
                  '(the fail-closed check must precede check_grep_status), got '
                  '%d' % zd.returncode)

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
    ## stdin and a file operand go through the SAME single grep pass (grep reads
    ## the pipe directly; there is no tempfile and no second scan), so a
    ## stdin-vs-path divergence would be a wrapper bug, not a property of the
    ## random bytes. Sample it on a bounded subset so the heavy path fuzz keeps its
    ## full iteration count without a second wrapper spawn every iteration (which
    ## doubled the run).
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
            ## stdin must agree with the path result (same single grep pass), so
            ## the same random bytes -- including NUL and control -- match the same.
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
