#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Randomized fuzzer for qubes-whonix replace-ips.

Drives the REAL ip_line_fixup / replace_ip from the checkout (via the shared
harness), never a copy. Two phases:

- line_fixup: feed ip_line_fixup adversarial lines (the stored address embedded
  as a sub-token, glued to regex metacharacters, non-UTF-8-ish noise, the
  compressed/expanded network token) built around randomly generated same-family
  IPv4/IPv6 pairs; assert no crash, str return, and the core invariants
  (sub-token safety, whole-token replacement, idempotency, comment-skip,
  network-token-untouched).
- replace_ip_bytes: write arbitrary bytes (including non-UTF-8) containing a
  whole-token occurrence to a file, run replace_ip, assert no crash, no
  truncation, byte round-trip of the noise, and that the occurrence is replaced.

Reproduce a failure with the printed --seed; override the sweep with
--iterations N. The replace-ips script under test is resolved by the shared
harness (QUBES_WHONIX_REPO=<checkout> else the installed package).
"""

import os
import io
import sys
import random
import argparse
import ipaddress
import contextlib
import tempfile

from _replace_ips_harness import resolve_subject, load_module

IPV6_CHARS = "0123456789abcdefABCDEF:"
IPV4_CHARS = "0123456789."
METACHARS = "\\()[]{}.*+?^$|#/ \t"
NOISE_BYTES = bytes(range(0, 256))


def addr_chars(ip: str) -> str:
    return IPV6_CHARS if ":" in ip else IPV4_CHARS


def rand_ipv4(rng: random.Random) -> str:
    return str(ipaddress.IPv4Address(rng.getrandbits(32)))


def rand_ipv6(rng: random.Random) -> str:
    ## str() yields the RFC 5952 compressed form; exercise both spellings.
    addr = ipaddress.IPv6Address(rng.getrandbits(128))
    return addr.exploded if rng.random() < 0.3 else str(addr)


def rand_same_family_pair(rng: random.Random) -> tuple[str, str]:
    if rng.random() < 0.5:
        return rand_ipv4(rng), rand_ipv4(rng)
    return rand_ipv6(rng), rand_ipv6(rng)


def rand_run(rng: random.Random, alphabet: str, lo: int, hi: int) -> str:
    return "".join(rng.choice(alphabet) for _ in range(rng.randint(lo, hi)))


def check_line_fixup(fixup, rng: random.Random) -> list[str]:
    """Return a list of invariant-violation messages (empty == ok)."""
    stored, current = rand_same_family_pair(rng)
    chars = addr_chars(stored)
    problems: list[str] = []

    ## no-crash / type on a deliberately hostile line.
    hostile = (
        rand_run(rng, METACHARS + "abc", 0, 6)
        + stored
        + rand_run(rng, METACHARS + "abc" + chars, 0, 6)
    )
    out = fixup(hostile, stored, current)
    if not isinstance(out, str):
        problems.append(f"non-str return {type(out).__name__} on {hostile!r}")

    if stored != current:
        ## sub-token safety: at least one side extends the token with an
        ## address character, so stored is only part of a LONGER token.
        left = rand_run(rng, chars, 0, 3)
        right = rand_run(rng, chars, 0, 3)
        if left or right:
            line = f"opt {left}{stored}{right} end"
            got = fixup(line, stored, current)
            if got != line:
                problems.append(f"sub-token changed: {line!r} -> {got!r}")

        ## whole-token replacement.
        line = f"bind {stored} now"
        got = fixup(line, stored, current)
        if got != f"bind {current} now":
            problems.append(f"whole token not replaced: {line!r} -> {got!r}")

        ## idempotency (only meaningful when stored is not a substring of current).
        if stored not in current:
            noise = rand_run(rng, "abc .:0123456789", 0, 10)
            line = f"x {stored} {noise}"
            once = fixup(line, stored, current)
            twice = fixup(once, stored, current)
            if twice != once:
                problems.append(f"not idempotent: {once!r} vs {twice!r}")

    ## comment lines untouched.
    cline = f"  # {stored} {rand_run(rng, METACHARS + 'abc', 0, 8)}"
    got = fixup(cline, stored, current)
    if got != cline:
        problems.append(f"comment changed: {cline!r} -> {got!r}")

    ## network token untouched (the <prefix>.0 / <prefix>::0 rewrite is removed).
    ## Only meaningful when stored is NOT itself on the line: if the random stored
    ## address ends in .0 / ::0 the derived token equals stored, and the host
    ## block replacing it then is correct, not the removed network rewrite.
    sep = ":" if ":" in stored else "."
    net = stored.rsplit(sep, 1)[0] + sep + "0"
    nline = f"net {net}/24"
    if stored not in nline:
        got = fixup(nline, stored, current)
        if got != nline:
            problems.append(f"network token changed: {nline!r} -> {got!r}")

    return problems


def _check_replace_ip_after(
    after: bytes, stored: str, current: str, noise: bytes
) -> list[str]:
    ## Oracle for a replace_ip run over `addr=<stored>\n` + noise + b"\xff\n".
    ## Extracted so _selftest() can canary it without the real subject.
    problems: list[str] = []
    if not after:
        problems.append("file truncated to empty")
        return problems
    if b"\xff" not in after:
        problems.append("non-UTF-8 byte did not survive")
    if (b"addr=" + current.encode("ascii") + b"\n") not in after:
        problems.append("whole-token occurrence not replaced")
    ## The tail after the addr line (noise + b"\xff\n") is non-token content that must
    ## survive BYTE-EXACT. The checks above pass a run that TRUNCATES or corrupts it
    ## (drops noise but keeps the replaced token and \xff), so a silent data-loss bug
    ## reads as OK -- false fuzzer confidence. Assert the tail survives, skipping only
    ## when noise could itself hold an IP token replace_ip would legitimately rewrite
    ## (then the tail is expected to change, not a bug).
    token_in_noise = (
        stored.encode("ascii") in noise or current.encode("ascii") in noise
    )
    if not token_in_noise and not after.endswith(noise + b"\xff\n"):
        problems.append(
            "content after the addr line not preserved byte-exact "
            "(truncation/corruption of non-token bytes?)"
        )
    return problems


def check_replace_ip(module, rng: random.Random, target: str, save: str) -> list[str]:
    stored = rand_ipv4(rng)
    current = rand_ipv4(rng)
    if stored == current:
        return []
    noise = bytes(rng.choice(NOISE_BYTES) for _ in range(rng.randint(0, 48)))
    content = b"addr=" + stored.encode("ascii") + b"\n" + noise + b"\xff\n"
    with open(target, "wb") as handle:
        handle.write(content)

    try:
        with contextlib.redirect_stdout(io.StringIO()):
            module.replace_ip("fuzz", [stored], current, [target], save)
    except Exception as exc:  ## pylint: disable=broad-exception-caught
        return [f"replace_ip raised {type(exc).__name__}: {exc}"]

    with open(target, "rb") as handle:
        after = handle.read()
    return _check_replace_ip_after(after, stored, current, noise)


def _selftest() -> None:
    ## Canary the oracle's byte-exact-tail check: a run that drops the noise (keeping
    ## the replaced token AND \xff, so the weaker checks all pass) MUST be flagged --
    ## and nothing else. RED before this check existed; GREEN after.
    noise = b"some-noise-bytes"
    dropped = b"addr=9.9.9.9\n" + b"\xff\n"  ## noise gone; token + \xff kept
    probs = _check_replace_ip_after(dropped, "1.1.1.1", "9.9.9.9", noise)
    assert probs == [
        "content after the addr line not preserved byte-exact "
        "(truncation/corruption of non-token bytes?)"
    ], "oracle must flag dropped noise and nothing else: %r" % probs
    ## A faithful result must NOT be flagged (no false positive).
    faithful = b"addr=9.9.9.9\n" + noise + b"\xff\n"
    assert (
        _check_replace_ip_after(faithful, "1.1.1.1", "9.9.9.9", noise) == []
    ), "oracle must accept a faithful result"


def main() -> int:
    parser = argparse.ArgumentParser(description="fuzz qubes-whonix replace-ips")
    parser.add_argument("--iterations", type=int, default=20000)
    parser.add_argument("--seed", type=int, default=None)
    args = parser.parse_args()

    _selftest()

    subject = resolve_subject()
    if not os.access(subject, os.R_OK):
        print(f"FATAL: replace-ips not found at '{subject}'", file=sys.stderr)
        print("set QUBES_WHONIX_REPO to a qubes-whonix checkout", file=sys.stderr)
        return 1
    module = load_module(subject)
    fixup = module.ip_line_fixup

    seed = args.seed if args.seed is not None else random.randrange(2**63)
    rng = random.Random(seed)
    print(f"fuzz replace-ips: seed={seed} iterations={args.iterations}")

    ## replace_ip touches disk, so it runs fewer, reusing one work file.
    io_iters = max(1, args.iterations // 20)
    workdir = tempfile.mkdtemp(prefix="replace-ips-fuzz.")
    target = os.path.join(workdir, "t.conf")
    save = os.path.join(workdir, "save")

    for i in range(args.iterations):
        problems = check_line_fixup(fixup, rng)
        if problems:
            print(f"FAIL: line_fixup iter={i} seed={seed}")
            for item in problems:
                print(f"  {item}")
            return 1

    for i in range(io_iters):
        problems = check_replace_ip(module, rng, target, save)
        if problems:
            print(f"FAIL: replace_ip_bytes iter={i} seed={seed}")
            for item in problems:
                print(f"  {item}")
            return 1

    print(
        f"fuzz replace-ips: OK ({args.iterations} line_fixup + {io_iters} "
        f"replace_ip iterations, no crash, invariants held)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
