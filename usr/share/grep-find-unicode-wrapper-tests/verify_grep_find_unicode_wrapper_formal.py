#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Formal verification of grep-find-unicode-wrapper -- the helper-scripts bash
wrapper around 'grep' that scans FILES for suspicious bytes and lists the files
that contain any. Its ENTIRE detection semantics reduce to a single grep -P byte
class 'LC_ALL=C grep -P --regexp='[^\\x09\\x0A\\x20-\\x7E]'': a file matches iff it
holds any byte that is NOT printable ASCII (0x20..0x7E) and NOT tab/newline.

Two complementary methods, mirroring verify_unicode_show_formal.py and
verify_curl_prgrs_formal.py:
  - Z3 (SMT): PARSE the literal byte class out of the REAL wrapper source and
    prove, over the whole BitVec(8) byte domain, that its positive (clean) set is
    EXACTLY {tab, newline} u [0x20..0x7E] -- i.e. the regex string denotes the
    intended contract. This has teeth: widen or narrow the class in the wrapper
    (drop '\\x09', add '\\x7F', ...) and the parsed predicate diverges from the
    spec -> the proof fails.
  - ENUMERATION against the REAL wrapper: run the ACTUAL grep-find-unicode-wrapper
    (resolved exactly as grep_find_unicode_wrapper_test does, from a checkout or
    the installed path) over EVERY one of the 256 byte values and confirm its
    match/no-match exit agrees with the spec and its stdout stays pure ASCII. This
    anchors the symbolic class-denotation to real grep behaviour on this platform:
    T1 proves "the regex string means the spec", T2 proves "grep on this platform
    behaves as the regex string means".
  - CANARIES: every method is also run against a deliberately BROKEN model and
    must catch it, so a green run has teeth.

Theorems:
  T1  byte-class denotation -- the parsed negated class [^...] flags a byte iff
      that byte is NOT in {tab, newline} u [0x20..0x7E]. Proved by Z3 over all 256
      bytes, structured from the parsed singletons/ranges, and anchored by a pure
      enumeration of the parsed set against the spec.
  T2  real-wrapper behaviour -- over all 256 single-byte inputs, run under a UTF-8
      locale so it is the wrapper's OWN 'export LC_ALL=C' (not an inherited C) that
      classifies bytes, the REAL wrapper exits 0 (match) iff the byte is suspicious
      and 1 (no-match) iff it is clean, and a match actually LISTS the file while a
      no-match emits nothing (so a silent 'grep -q'-style wrapper cannot pass on exit
      code alone); stdout is pure printable ASCII; a filename that itself carries
      suspicious bytes is sanitised AND still listed, with NEITHER stdout nor stderr
      leaking the raw name, so the wrapper never leaks one to the terminal.

SCOPE -- honest. The class parser honours ONLY the simple shape the wrapper uses
('^' followed by '\\xHH' singletons and '\\xHH-\\xHH' ranges); any other shape is a
HARD FAILURE, not a guess (we do not reimplement a PCRE grammar). The byte domain
is single-byte because the wrapper runs 'grep -P' under 'LC_ALL=C' (byte-oriented).
Multi-byte / stdin / error-path / sort-dedup / colour-stripping control flow is
proved by grep-find-unicode-wrapper-tests, not modelled here.

Exit 0 on a fully discharged proof, 1 on any counterexample, unmet assumption, or
model/real-code divergence. A missing z3, an unparseable class, or an absent
wrapper subject is a hard FAILURE (exit 1), never a silent skip -- a verification
suite must not disable itself. (The -verify runner handles the one authorised
skip: the helper-scripts subject being absent in a source-tree/partial run.)
"""

import os
import re
import subprocess
import sys
import tempfile

try:
    import z3
except (ImportError, OSError) as exc:  # any z3 load failure (module or native lib) must FAIL clean
    sys.stderr.write(
        "grep-find-unicode-wrapper-tests(verify_grep_find_unicode_wrapper_formal): "
        "FAIL missing dependency (z3 / python3-z3): %s\n" % exc
    )
    sys.exit(1)

## Reuse the REAL-wrapper driver + oracle from the sibling functional suite rather
## than re-deriving subject resolution, invocation and the clean-byte set (no
## duplication: a copy would drift from the tool it claims to verify).
HERE = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, HERE)
try:
    # pylint: disable=wrong-import-position
    import grep_find_unicode_wrapper_test as subj  # noqa: E402
except ImportError as exc:  # pragma: no cover - environment error
    sys.stderr.write(
        "grep-find-unicode-wrapper-tests(verify_grep_find_unicode_wrapper_formal): "
        "FAIL cannot import grep_find_unicode_wrapper_test (%s)\n" % exc
    )
    sys.exit(1)


TAB = 0x09
NL = 0x0A
SP = 0x20
TILDE = 0x7E
DEL = 0x7F

## Run the subject under a UTF-8 locale -- NOT an externally imposed LC_ALL=C -- for the T2
## behaviour sweep, so it is the wrapper's OWN 'export LC_ALL=C' that makes a lone high byte
## flagged, not the harness's inherited C (the -verify runner exports LC_ALL=C for its own
## shell determinism). A wrapper that dropped its self-pin would, under UTF-8, miss every
## lone high byte 0x80..0xFF (grep -P treats them as invalid UTF-8) and T2 would catch it.
## C.UTF-8 (NOT en_US.UTF-8): it is built into glibc/libc-bin so it is ALWAYS present -- no
## dependency on the optional 'locales' package or a generated en_US.UTF-8, whose absence
## would silently fall back to C and FALSE-FAIL a correct wrapper. A UTF-8 LC_CTYPE is all
## this harness needs; unlike the sibling functional suite's [L] case it checks no 'sort'
## collation, so it needs no dictionary locale.
SUBJECT_LOCALE_ENV = {"LC_ALL": "C.UTF-8"}


FAIL = 0
CANARIES_VERIFIED = [0]


def fail(msg):
    global FAIL
    FAIL += 1
    sys.stderr.write("FAIL: " + msg + "\n")


def _expect_caught(label, caught):
    if caught:
        CANARIES_VERIFIED[0] += 1
    else:
        fail("canary %s: a broken model was NOT caught" % label)


def _clean_spec(b):
    """The intended contract: a byte is CLEAN iff it is tab, newline, or printable
    ASCII 0x20..0x7E. Defined independently of the wrapper source so proving the
    parsed class equal to it is a real obligation, not a tautology."""
    return b in (TAB, NL) or SP <= b <= TILDE


def z3_prove(name, claim, assumptions=(), report=True):
    solver = z3.Solver()
    for assumption in assumptions:
        solver.add(assumption)
    solver.add(z3.Not(claim))
    result = solver.check()
    if result == z3.unsat:
        return True
    if not report:
        return False
    if result == z3.sat:
        fail("Z3 %s: COUNTEREXAMPLE %s" % (name, solver.model()))
    else:
        fail("Z3 %s: proof INCOMPLETE (solver returned %s)" % (name, result))
    return False


## ======================= parse the REAL byte class ==========================

## The wrapper supplies its byte class via a single-quoted --regexp= option. Match
## that one token; anything else about the command line is irrelevant here.
_CLASS_RE = re.compile(r"--regexp='(\[\^[^']*\])'")
## One class item: a \xHH byte, optionally the low end of a \xHH-\xHH range. The
## WHOLE inner class must be a concatenation of these and nothing else.
_ITEM_RE = re.compile(r"\\x([0-9A-Fa-f]{2})(?:-\\x([0-9A-Fa-f]{2}))?")


def _read_subject_source():
    path = subj.tool_path()
    if not os.path.isfile(path):
        fail("wrapper subject not found at %r (set GREP_FIND_UNICODE_WRAPPER_REPO "
             "or install helper-scripts)" % path)
        return None
    with open(path, "r", encoding="utf-8") as handle:
        return handle.read()


def _strip_full_line_comments(source_text):
    """Drop whole-line '#' comments so a byte class DOCUMENTED in a comment is not
    mistaken for the EXECUTED one (a legitimate wrapper may cite its class in a
    comment, and the shebang line starts with '#'). The executed class lives on a
    code line. Inline trailing comments and heredocs are out of this simple
    matcher's scope -- we do NOT parse bash; a class hidden there is not a form any
    accident produces, and a decoy is adversarial, not in scope."""
    return "\n".join(
        line for line in source_text.splitlines() if not line.lstrip().startswith("#")
    )


def parse_clean_set(source_text):
    """Return the set of bytes in the positive (clean) set of the wrapper's single
    negated byte class [^...], or None on any shape this simple matcher does not
    recognise. We deliberately do NOT implement a general PCRE class grammar: we
    accept only '^' + '\\xHH' / '\\xHH-\\xHH' items and FAIL on anything else, so a
    rewrite the matcher cannot read is caught loudly, never mis-parsed."""
    classes = _CLASS_RE.findall(_strip_full_line_comments(source_text))
    if len(classes) != 1:
        fail("expected exactly one --regexp='[^...]' byte class in the wrapper, "
             "found %d (the single-pass design changed?)" % len(classes))
        return None
    inner = classes[0][2:-1]  # strip leading '[^' and trailing ']'

    clean: set[int] = set()
    pos = 0
    for match in _ITEM_RE.finditer(inner):
        if match.start() != pos:
            fail("unrecognised byte-class syntax at offset %d of %r (refusing to "
                 "guess a PCRE grammar)" % (pos, inner))
            return None
        lo = int(match.group(1), 16)
        hi = lo if match.group(2) is None else int(match.group(2), 16)
        if hi < lo:
            fail("inverted range \\x%02X-\\x%02X in byte class" % (lo, hi))
            return None
        clean.update(range(lo, hi + 1))
        pos = match.end()
    if pos != len(inner):
        fail("trailing unparsed byte-class syntax %r (refusing to guess)"
             % inner[pos:])
        return None
    return clean


## ======================= T1: byte-class denotation ==========================

def _coalesce(byte_set):
    """The byte set as canonical sorted (lo, hi) ranges. Representation-independent:
    a class written '\\x09\\x0A' and one written '\\x09-\\x0A' yield the SAME ranges,
    so the Z3 model does not depend on how the source happened to spell the class."""
    ranges: list[tuple[int, int]] = []
    for b in sorted(byte_set):
        if ranges and b == ranges[-1][1] + 1:
            ranges[-1] = (ranges[-1][0], b)
        else:
            ranges.append((b, b))
    return ranges


def _member_z3(byte, byte_set):
    """Z3 predicate: is `byte` in `byte_set`, built from its canonical ranges
    (singleton -> equality, range -> unsigned bounds)."""
    terms = []
    for lo, hi in _coalesce(byte_set):
        terms.append(byte == lo if lo == hi
                     else z3.And(z3.UGE(byte, lo), z3.ULE(byte, hi)))
    return z3.Or(*terms) if terms else z3.BoolVal(False)


def _spec_member_z3(byte):
    """Z3 predicate for the intended clean set {tab, newline} u [0x20..0x7E]."""
    return z3.Or(byte == TAB, byte == NL,
                 z3.And(z3.UGE(byte, SP), z3.ULE(byte, TILDE)))


def _t1_z3(clean_set, broken=False):
    byte = z3.BitVec("b", 8)
    ## broken: drop tab from the parsed clean set (the wrapper-equivalent of
    ## forgetting '\\x09', flagging every tab as suspicious). Done on the SET, so it
    ## bites whether tab was a singleton or part of a range in the source.
    model_set = (clean_set - {TAB}) if broken else clean_set
    claim = _member_z3(byte, model_set) == _spec_member_z3(byte)
    return z3_prove("T1-class-denotes-spec", claim, report=not broken)


def _t1_enumerate(clean_set):
    """Pure anchor: the parsed clean set equals the spec at every one of the 256
    bytes (independent of Z3, and of the real wrapper)."""
    for b in range(256):
        if (b in clean_set) != _clean_spec(b):
            fail("T1 enumerate: parsed clean(0x%02X)=%s spec=%s"
                 % (b, b in clean_set, _clean_spec(b)))
            return


def _t1_canaries(clean_set):
    ## Dropping tab from the parsed clean set must break the Z3 equivalence
    ## (whatever syntax the class used -- singleton or range).
    _expect_caught("T1/z3-drop-tab", not _t1_z3(clean_set, broken=True))
    ## Non-vacuous DEL check that CONSULTS the real parsed set: the real wrapper
    ## flags DEL (DEL not in clean_set), so it diverges from a broken spec that
    ## calls DEL clean. If the parsed set itself wrongly contained DEL, this stops
    ## being caught -- which correctly flags that the parse lost its grip on DEL.
    real_del_suspicious = DEL not in clean_set
    broken_spec_del_suspicious = False  # buggy spec: DEL "clean" -> not flagged
    _expect_caught("T1/model-del-clean",
                   real_del_suspicious != broken_spec_del_suspicious)


## ======================= T2: real-wrapper behaviour =========================

def _run_byte(tmpdir, b):
    """Write a one-byte file and run the REAL wrapper on it under a UTF-8 locale
    (SUBJECT_LOCALE_ENV), so the sweep exercises the wrapper's own 'export LC_ALL=C'
    rather than an inherited C. Return (returncode, stdout-bytes)."""
    path = os.path.join(tmpdir, "byte")
    with open(path, "wb") as handle:
        handle.write(bytes([b]))
    proc = subj._invoke([subj.tool_path(), path], env_extra=SUBJECT_LOCALE_ENV)
    return proc.returncode, proc.stdout


def _t2_enumerate(tmpdir):
    """Over all 256 byte values the real wrapper (run under a UTF-8 locale, so its own
    'export LC_ALL=C' -- not an inherited C -- is what makes a lone high byte
    suspicious) must exit 0 iff the byte is suspicious, 1 iff clean, with pure-ASCII
    stdout. Also confirm the sibling suite's oracle agrees with this harness's
    independent spec at every byte."""
    for b in range(256):
        suspicious_spec = not _clean_spec(b)
        if subj.should_match(bytes([b])) != suspicious_spec:
            fail("T2 oracle: should_match(0x%02X)=%s spec-suspicious=%s"
                 % (b, subj.should_match(bytes([b])), suspicious_spec))
            return
        rc, out = _run_byte(tmpdir, b)
        want_rc = 0 if suspicious_spec else 1
        if rc != want_rc:
            fail("T2 enumerate: wrapper on byte 0x%02X exit %s, want %s (%s)"
                 % (b, rc, want_rc, "match" if suspicious_spec else "no-match"))
            return
        viol = subj.output_violations(out)
        if viol:
            fail("T2 enumerate: wrapper stdout on byte 0x%02X not pure ASCII: %s"
                 % (b, viol))
            return
        ## Non-vacuity of the exit contract: a MATCH must actually LIST the file
        ## (non-empty stdout) and a NO-MATCH must emit nothing. Without this a
        ## silent wrapper ('grep -q', or one whose output stage drops every path)
        ## would pass on exit code alone.
        if suspicious_spec:
            if not out.strip():
                fail("T2 enumerate: byte 0x%02X matched (exit 0) but NO path was "
                     "listed -- a silent wrapper would pass on exit code alone" % b)
                return
        elif out:
            fail("T2 enumerate: byte 0x%02X did not match (exit 1) yet emitted "
                 "stdout %r" % (b, out))
            return


def _t2_self_safety(tmpdir):
    """A matched file whose NAME carries hostile bytes must be LISTED yet sanitised:
    the wrapper routes matched paths through 'NO_COLOR=1 stcat'. Under a COLOUR
    terminal stdisplay PRESERVES SGR escapes, so a regression to a bare 'stcat'
    would leak the raw conceal/reset ESC to the terminal. Force a colour env and use
    a real SGR sequence (not a lone ESC, which bare stcat strips regardless) so this
    witness actually discriminates that regression. The functional suite's colour
    case is the comprehensive guard; this is the formal harness's end-to-end witness."""
    name = "pre" + chr(0x202E) + chr(0x1B) + "[8mhid" + chr(0x1B) + "[0mpost.txt"
    path = os.path.join(tmpdir, name)
    try:
        with open(path, "wb") as handle:
            handle.write(chr(0xE9).encode("utf-8"))  # suspicious content -> match
    except OSError as exc:  # pragma: no cover - exotic filesystem
        fail("T2 self-safety: cannot create crafted filename: %r" % exc)
        return
    ## NO_COLOR='' neutralises any inherited NO_COLOR=1 (stdisplay then treats the
    ## terminal as colour-capable), so only the wrapper's OWN 'NO_COLOR=1 stcat'
    ## can strip the SGR -- a bare 'stcat' would leak it. The UTF-8 locale
    ## (SUBJECT_LOCALE_ENV) is carried in too, so the witness runs under the subject's
    ## own locale discipline rather than an imposed C, matching the T2 byte sweep.
    color_env = dict(SUBJECT_LOCALE_ENV)
    color_env.update({"NO_COLOR": "", "COLORTERM": "truecolor", "TERM": "xterm-256color"})
    proc = subj._invoke([subj.tool_path(), path], env_extra=color_env)
    if proc.returncode != 0:
        fail("T2 self-safety: crafted file did not match (exit %s)" % proc.returncode)
        return
    ## The path must actually be LISTED (sanitised), not dropped: its printable
    ## ASCII parts survive stcat while U+202E / ESC are stripped. Assert they are
    ## present, so "no leak" cannot be met vacuously by emitting nothing.
    if b"pre" not in proc.stdout or b"post.txt" not in proc.stdout:
        fail("T2 self-safety: matched path was not listed (stdout=%r)" % proc.stdout)
        return
    ## NEITHER terminal sink may carry the raw name. On the success path (readable match)
    ## stdout lists the sanitised path and stderr is normally empty -- check BOTH, so a
    ## wrapper that leaks ONLY on a successful match (e.g. 'printf %s "$@" >&2' gated on a
    ## match) is caught, not just one leaking on the error path below.
    for stream, buf in (("stdout", proc.stdout), ("stderr", proc.stderr)):
        viol = subj.output_violations(buf)
        if viol:
            fail("T2 self-safety: suspicious filename leaked to %s: %s" % (stream, viol))
    ## The success path cannot exercise stderr SANITISATION: a match on a readable file is
    ## silent on stderr (checking its empty stderr is non-vacuous for a success-path leak but
    ## proves nothing about sanitising a grep diagnostic). grep writes a diagnostic to stderr
    ## only on an ERROR operand, so drive that explicitly: a NONEXISTENT path whose basename
    ## carries the hostile bytes makes grep emit 'grep: <name>: No such file or directory'
    ## NAMING it. The wrapper routes grep's OWN stderr through the same NO_COLOR stcat; assert
    ## exit 2, that the sanitised ASCII fragments actually appear (so the stderr check is
    ## NON-vacuous), and that NEITHER stream carries the raw U+202E / ESC.
    missing_name = "err" + chr(0x202E) + chr(0x1B) + "[8mX" + chr(0x1B) + "[0m-missing.txt"
    missing = os.path.join(tmpdir, missing_name)  # deliberately NOT created
    err_proc = subj._invoke([subj.tool_path(), missing], env_extra=color_env)
    if err_proc.returncode != 2:
        fail("T2 self-safety: error operand did not exit 2 (exit %s) -- stderr witness "
             "cannot run" % err_proc.returncode)
        return
    if b"err" not in err_proc.stderr or b"missing.txt" not in err_proc.stderr:
        fail("T2 self-safety: grep diagnostic did not name the sanitised operand on stderr "
             "(stderr=%r) -- the stderr leak check would be vacuous" % err_proc.stderr)
        return
    for stream, buf in (("stdout", err_proc.stdout), ("stderr", err_proc.stderr)):
        viol = subj.output_violations(buf)
        if viol:
            fail("T2 self-safety: suspicious filename leaked to %s on error operand: %s"
                 % (stream, viol))


def _t2_canaries(tmpdir):
    ## Non-vacuity: the real wrapper must actually distinguish a clean byte from a
    ## suspicious one, so a broken oracle that called DEL clean diverges from it.
    rc_del, _ = _run_byte(tmpdir, DEL)
    real_matches_del = rc_del == 0
    broken_oracle_predicts_match = False  # buggy: treats DEL as clean -> no match
    _expect_caught("T2/oracle-del", real_matches_del != broken_oracle_predicts_match)
    ## And the real wrapper genuinely separates the two: DEL matches (0), 'A' does
    ## not (1) -- so the 256-byte sweep is exercising a live discriminator.
    rc_a, _ = _run_byte(tmpdir, ord("A"))
    _expect_caught("T2/real-distinguishes", (rc_del == 0) and (rc_a == 1))
    ## Non-vacuity of running the sweep under a UTF-8 locale: it must be the subject's OWN
    ## LC_ALL=C pin -- not an inherited C -- that flags a lone high byte. Prove the locale
    ## distinction is real by modelling a wrapper that did NOT pin C: a bare 'grep -P' of the
    ## class under the SAME UTF-8 env does NOT cleanly flag 0x80 (grep -P treats a lone high
    ## byte as invalid UTF-8 -> no match / error), while the REAL subject, run under that same
    ## UTF-8 env, DOES (rc 0) because it pins C itself. If this stopped discriminating, the
    ## UTF-8 sweep would prove nothing. (Not a parser: a fixed model of the contract class;
    ## T1 independently guards the class the subject actually uses.)
    hi_path = os.path.join(tmpdir, "hibyte")
    with open(hi_path, "wb") as handle:
        handle.write(bytes([0x80]))
    unpinned_env = dict(os.environ)
    unpinned_env.update(SUBJECT_LOCALE_ENV)
    unpinned = subprocess.run(
        ["grep", "--binary-files=text", "--perl-regexp",
         "--regexp=[^\\x09\\x0A\\x20-\\x7E]", "--", hi_path],
        capture_output=True, env=unpinned_env, check=False, stdin=subprocess.DEVNULL)
    real_hi, _ = _run_byte(tmpdir, 0x80)
    _expect_caught("T2/utf8-pin-matters",
                   unpinned.returncode != 0 and real_hi == 0)


def main():
    sys.stdout.write(
        "grep-find-unicode-wrapper formal verification (Z3 %s)\n"
        % z3.get_version_string()
    )
    sys.stdout.write("  subject: %s\n"
                     % (("checkout " + subj.REPO) if subj.REPO else "installed /usr/bin"))

    source = _read_subject_source()
    if source is None:
        ## A hard failure (not a skip): the -verify runner already skipped 77 when
        ## the subject was genuinely absent, so reaching here with no source is a
        ## real environment fault.
        return 1

    clean_set = parse_clean_set(source)
    if clean_set is None:
        return 1

    sys.stdout.write("  T1  byte-class denotation -- Z3 parsed-class == spec + 256-byte parse anchor\n")
    _t1_enumerate(clean_set)
    _t1_z3(clean_set)
    _t1_canaries(clean_set)

    sys.stdout.write("  T2  real-wrapper behaviour -- exhaustive 256-byte run + self-safety\n")
    with tempfile.TemporaryDirectory() as tmpdir:
        _t2_enumerate(tmpdir)
        _t2_self_safety(tmpdir)
        _t2_canaries(tmpdir)

    sys.stdout.write(
        "verify_grep_find_unicode_wrapper_formal: %d canaries verified, %d obligations failed\n"
        % (CANARIES_VERIFIED[0], FAIL)
    )
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
