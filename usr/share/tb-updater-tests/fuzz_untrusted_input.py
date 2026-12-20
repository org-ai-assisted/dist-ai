#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Randomized adversarial fuzz of tb-updater's untrusted-input parsers.

The update server's RecommendedTBBVersions JSON is fully attacker-controlled, and
version-parser.py is the hardened CLI that turns it into a version string. The
unit tests (test_version_parser.py) pin named reject branches; this harness hunts
for the input a hand-written case would miss -- one that crashes the parser, makes
it exit outside its contract, or slips a bad version past it.

Subject: usr/libexec/tb-updater/version-parser.py, driven as the REAL CLI
(python3 -I parser --quiet INPUT OUTPUT, both under /tmp as the parser demands).
It is NOT imported: all its hardening (argv parse, /tmp confinement, size cap)
runs at module level against globals, so a subprocess exercises the shipped path
exactly.

Invariants asserted on EVERY input:
  * exit code is one of {0, 2, 3} -- the parser's only sanctioned outcomes with
    two valid /tmp arguments. A 1 (argparse) is impossible here; anything else,
    or a Python traceback on stderr, is an unhandled crash == BUG.
  * on exit 0 the output decodes as UTF-8 and is <= 20 code points (the parser
    only ever writes a version it verified that far).
Strong oracle where the generator KNOWS the verdict:
  * a well-formed {"version": <ascii, 1..20 chars>} MUST be accepted (exit 0,
    output == that string) -- catches a parser that wrongly rejects.
  * a value the contract forbids (non-string version, any version > 20 code
    points, a non-dict top-level, a missing version) MUST be rejected (exit 3) --
    catches a parser that wrongly accepts.
Non-ASCII short strings and raw/garbage bytes carry no strong verdict (their
accept/reject turns on locale and JSON corruption), so they ride the general
invariants only.

--iterations N / --seed N; the seed is printed so any failure reproduces.
"""

import argparse
import json
import os
import random
import shutil
import string
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import tb_updater_testlib as T  # noqa: E402

VALID_EXITS = (0, 2, 3)
MAX_VERSION_LEN = 20

## ASCII alphabet for the strong-accept generator: a version the parser must take.
ASCII_VERSION_CHARS = string.ascii_letters + string.digits + ".-_"


def _ascii_version(rng):
    n = rng.randint(1, MAX_VERSION_LEN)
    return "".join(rng.choice(ASCII_VERSION_CHARS) for _ in range(n))


def _unicode_blob(rng, lo, hi):
    ## Arbitrary code points incl. surrogates (via \uXXXX escapes json emits) and
    ## control chars -- the parser must handle or cleanly reject, never crash.
    n = rng.randint(lo, hi)
    out = []
    for _ in range(n):
        kind = rng.random()
        if kind < 0.4:
            out.append(chr(rng.randint(0x80, 0x10FFFF)))
        elif kind < 0.5:
            out.append(chr(rng.randint(0xD800, 0xDFFF)))  # lone surrogate
        else:
            out.append(chr(rng.randint(0, 0x7F)))
    return "".join(out)


## Each generator returns (input_bytes, verdict) where verdict is:
##   ("accept", expected_output) -> must exit 0 with that exact output
##   ("reject", None)            -> must exit 3
##   ("any", None)               -> general invariants only
def _gen_ascii_good(rng):
    v = _ascii_version(rng)
    obj = {"version": v}
    ## Sometimes bury it among extra keys -- the parser must still find it.
    for _ in range(rng.randint(0, 3)):
        obj["x" + _ascii_version(rng)] = rng.randint(-10, 10)
    return json.dumps(obj).encode("utf-8"), ("accept", v)


def _gen_too_long(rng):
    ## > 20 code points is rejected BEFORE the encode step, so content is
    ## irrelevant -- ascii or unicode, it must be exit 3.
    if rng.random() < 0.5:
        v = "".join(rng.choice(ASCII_VERSION_CHARS)
                    for _ in range(rng.randint(21, 60)))
    else:
        v = _unicode_blob(rng, 21, 60)
    return json.dumps({"version": v}).encode("utf-8"), ("reject", None)


def _gen_wrong_type(rng):
    v = rng.choice([rng.randint(-1000, 1000), rng.random(), True, False, None,
                    [1, 2, 3], {"nested": "x"}])
    return json.dumps({"version": v}).encode("utf-8"), ("reject", None)


def _gen_missing_version(rng):
    obj = {}
    for _ in range(rng.randint(0, 4)):
        obj["k" + _ascii_version(rng)] = _ascii_version(rng)
    return json.dumps(obj).encode("utf-8"), ("reject", None)


def _gen_non_dict(rng):
    v = rng.choice([[1, 2, 3], _ascii_version(rng), rng.randint(0, 9),
                    True, None])
    return json.dumps(v).encode("utf-8"), ("reject", None)


def _gen_unicode_short(rng):
    ## len <= 20 non-ascii: accept-or-reject depends on encodability/locale, so
    ## only the general invariants apply.
    return (json.dumps({"version": _unicode_blob(rng, 0, MAX_VERSION_LEN)})
            .encode("utf-8"), ("any", None))


def _gen_malformed(rng):
    base = json.dumps({"version": _ascii_version(rng)}).encode("utf-8")
    data = bytearray(base)
    for _ in range(rng.randint(1, 8)):
        op = rng.random()
        if op < 0.4 and data:
            del data[rng.randrange(len(data))]
        elif op < 0.7:
            data.insert(rng.randrange(len(data) + 1), rng.randint(0, 255))
        elif data:
            data[rng.randrange(len(data))] = rng.randint(0, 255)
    return bytes(data), ("any", None)


def _gen_random_bytes(rng):
    n = rng.randint(0, 4096)
    return bytes(rng.randint(0, 255) for _ in range(n)), ("any", None)


GENERATORS = [
    _gen_ascii_good,
    _gen_too_long,
    _gen_wrong_type,
    _gen_missing_version,
    _gen_non_dict,
    _gen_unicode_short,
    _gen_malformed,
    _gen_random_bytes,
]


class FuzzFailure(Exception):
    pass


def _run_parser(parser, input_path, output_path):
    ## PYTHONUTF8=1 pins text-mode open() to UTF-8 so the output read is
    ## deterministic regardless of the runner's locale -- the same effective
    ## encoding production gets (LC_ALL=C is coerced to C.UTF-8 by PEP 538).
    env = dict(os.environ)
    env["PYTHONUTF8"] = "1"
    return subprocess.run(
        ["python3", "-I", parser, "--quiet", input_path, output_path],
        capture_output=True, env=env, timeout=30, check=False)


def _check(data, verdict, parser, input_path, output_path):
    with open(input_path, "wb") as handle:
        handle.write(data)
    ## A stale output from a prior iteration would mask a missing write.
    try:
        os.unlink(output_path)
    except FileNotFoundError:
        ## no prior-iteration output to clear -- nothing to do
        pass

    proc = _run_parser(parser, input_path, output_path)
    stderr = proc.stderr.decode("utf-8", "replace")

    if "Traceback (most recent call last)" in stderr:
        raise FuzzFailure(f"parser crashed (traceback):\n{stderr}")
    if proc.returncode not in VALID_EXITS:
        raise FuzzFailure(
            f"exit {proc.returncode} not in {VALID_EXITS}; stderr:\n{stderr}")

    if proc.returncode == 0:
        if not os.path.isfile(output_path):
            raise FuzzFailure("exit 0 but no output file written")
        with open(output_path, "rb") as handle:
            raw = handle.read()
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise FuzzFailure(f"exit 0 output is not UTF-8: {exc}") from exc
        if len(text) > MAX_VERSION_LEN:
            raise FuzzFailure(
                f"exit 0 output exceeds {MAX_VERSION_LEN} code points: {text!r}")

    kind, expected = verdict
    if kind == "accept":
        if proc.returncode != 0:
            raise FuzzFailure(
                f"a valid version was rejected (exit {proc.returncode})")
        with open(output_path, "rb") as handle:
            got = handle.read().decode("utf-8")
        if got != expected:
            raise FuzzFailure(
                f"round-trip mismatch: wrote {expected!r}, read {got!r}")
    elif kind == "reject":
        if proc.returncode != 3:
            raise FuzzFailure(
                f"a forbidden version was not rejected with exit 3 "
                f"(got exit {proc.returncode})")


def main():
    ap = argparse.ArgumentParser(description="tb-updater untrusted-input fuzz")
    ap.add_argument("--iterations", type=int, default=1500)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--fuzz-only", action="store_true",
                    help="accepted for runner parity; this suite is fuzz-only")
    args = ap.parse_args()

    try:
        parser = T.version_parser_script()
    except SystemExit as exc:
        ## 77 = subject genuinely unavailable -> propagate the SKIP contract.
        raise SystemExit(exc.code)

    rng = random.Random(args.seed)
    print(f"[fuzz] version-parser: {args.iterations} iterations "
          f"(seed {args.seed})")

    work = tempfile.mkdtemp(prefix="tbfuzz.", dir="/tmp")  # nosec B108
    input_path = os.path.join(work, "in.json")
    output_path = os.path.join(work, "out")
    try:
        for i in range(args.iterations):
            gen = rng.choice(GENERATORS)
            data, verdict = gen(rng)
            try:
                _check(data, verdict, parser, input_path, output_path)
            except FuzzFailure as exc:
                print(f"[fuzz] FAIL at iteration {i} (seed {args.seed}, "
                      f"generator {gen.__name__}):\n  {exc}\n  input bytes: "
                      f"{data[:256]!r}{'...' if len(data) > 256 else ''}",
                      file=sys.stderr)
                return 1
    finally:
        shutil.rmtree(work, ignore_errors=True)

    print(f"[fuzz] version-parser: {args.iterations} iterations, 0 failures")
    return 0


if __name__ == "__main__":
    sys.exit(main())
