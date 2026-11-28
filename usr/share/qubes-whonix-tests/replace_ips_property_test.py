#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Property-based (hypothesis) unit tests for qubes-whonix replace-ips.

Drives the REAL ip_line_fixup / replace_ip from the checkout (via the shared
harness). Deterministic (derandomize) so the core lane is reproducible; the
randomized counterpart is the qubes-whonix-tests-fuzz lane.

Invariants asserted across generated IPv4 and IPv6 addresses:
- sub-token safety: a stored address surrounded by address characters (so it is
  only part of a LONGER token) is never rewritten (left and right boundary);
- whole-token replacement: a stored address delimited by non-address characters
  IS replaced;
- idempotency: applying the replacement twice equals applying it once;
- comment lines are left untouched;
- replace_ip robustness: arbitrary file bytes, including non-UTF-8, round-trip
  without an exception and without truncating the file, while a whole-token
  occurrence is still replaced.
"""

import os
import io
import sys
import contextlib
import tempfile

from hypothesis import given, settings, strategies as st, assume, HealthCheck

from _replace_ips_harness import resolve_subject, load_module

MODULE = None

IPV6_CHARS = "0123456789abcdefABCDEF:"
IPV4_CHARS = "0123456789."


def addr_chars(ip: str) -> str:
    return IPV6_CHARS if ":" in ip else IPV4_CHARS


ipv4 = st.ip_addresses(v=4).map(str)
ipv6 = st.ip_addresses(v=6).map(str)


@st.composite
def same_family_pair(draw) -> tuple[str, str]:
    """A (stored, current) pair of the SAME family -- the only combination
    main() ever produces (IPv4 last/default with an IPv4 qubesdb value, and
    likewise for IPv6). Mixed families are out of the functions' contract."""
    version = draw(st.sampled_from([4, 6]))
    stored = str(draw(st.ip_addresses(v=version)))
    current = str(draw(st.ip_addresses(v=version)))
    return stored, current

COMMON = settings(
    max_examples=300,
    deadline=None,
    derandomize=True,
    suppress_health_check=[HealthCheck.function_scoped_fixture],
)


@COMMON
@given(pair=same_family_pair(), data=st.data())
def prop_subtoken_untouched(pair: tuple[str, str], data) -> None:
    """stored embedded in a LONGER address-like token must not change."""
    stored, current = pair
    assume(stored != current)
    chars = addr_chars(stored)
    left = data.draw(st.text(alphabet=chars, min_size=0, max_size=3))
    right = data.draw(st.text(alphabet=chars, min_size=0, max_size=3))
    assume(left or right)  ## at least one side extends the token
    line = f"option {left}{stored}{right} end"
    out = MODULE.ip_line_fixup(line, stored, current)
    assert out == line, f"sub-token changed: {line!r} -> {out!r}"


@COMMON
@given(pair=same_family_pair())
def prop_wholetoken_replaced(pair: tuple[str, str]) -> None:
    """stored delimited by non-address characters IS replaced."""
    stored, current = pair
    assume(stored != current)
    line = f"bind {stored} now"
    out = MODULE.ip_line_fixup(line, stored, current)
    assert out == f"bind {current} now", f"whole token not replaced: {out!r}"


@COMMON
@given(pair=same_family_pair(), data=st.data())
def prop_idempotent(pair: tuple[str, str], data) -> None:
    """Applying the replacement twice equals applying it once."""
    stored, current = pair
    assume(stored != current)
    assume(stored not in current)
    filler = data.draw(st.text(alphabet="abc .:0123456789", max_size=12))
    line = f"x {stored} {filler}"
    once = MODULE.ip_line_fixup(line, stored, current)
    twice = MODULE.ip_line_fixup(once, stored, current)
    assert twice == once, f"not idempotent: once={once!r} twice={twice!r}"


@COMMON
@given(pair=same_family_pair(), body=st.text(max_size=20))
def prop_comment_untouched(pair: tuple[str, str], body: str) -> None:
    """A comment line (optional leading whitespace then #) is untouched."""
    stored, current = pair
    line = f"  # {stored} {body}"
    out = MODULE.ip_line_fixup(line, stored, current)
    assert out == line, f"comment line changed: {out!r}"


@COMMON
@given(stored=ipv4, current=ipv4, blob=st.binary(max_size=64))
def prop_replace_ip_roundtrips_bytes(stored: str, current: str, blob: bytes) -> None:
    """Arbitrary bytes (incl. non-UTF-8) round-trip; no crash, no truncation."""
    assume(stored != current)
    workdir = tempfile.mkdtemp(prefix="replace-ips-prop.")
    target = os.path.join(workdir, "t.conf")
    save = os.path.join(workdir, "save")
    ## Guarantee a whole-token occurrence plus a non-UTF-8 byte and some noise.
    content = b"addr=" + stored.encode("ascii") + b"\n" + blob + b"\xff\n"
    with open(target, "wb") as handle:
        handle.write(content)

    ## reworked signature: replace_ip(context, ips, current_ip, files, ip_file);
    ## the script prints progress INFO lines -- suppress across the many runs.
    with contextlib.redirect_stdout(io.StringIO()):
        MODULE.replace_ip("prop", [stored], current, [target], save)  ## must not raise

    with open(target, "rb") as handle:
        after = handle.read()
    assert after, "file was truncated to empty"
    assert b"\xff" in after, "non-UTF-8 byte did not survive"
    assert (b"addr=" + current.encode("ascii") + b"\n") in after, (
        "whole-token occurrence not replaced"
    )


PROPERTIES = [
    prop_subtoken_untouched,
    prop_wholetoken_replaced,
    prop_idempotent,
    prop_comment_untouched,
    prop_replace_ip_roundtrips_bytes,
]


def main() -> int:
    global MODULE
    subject = resolve_subject()
    if not os.access(subject, os.R_OK):
        print(f"FATAL: replace-ips not found at '{subject}'", file=sys.stderr)
        print("set QUBES_WHONIX_REPO to a qubes-whonix checkout", file=sys.stderr)
        return 1
    MODULE = load_module(subject)

    failures = 0
    for prop in PROPERTIES:
        try:
            prop()
            print(f"PASS: {prop.__name__}")
        except Exception as exc:  ## pylint: disable=broad-exception-caught
            failures += 1
            print(f"FAIL: {prop.__name__}: {exc}")
    if failures:
        print(f"replace-ips property: {failures} failing propert(y/ies)")
        return 1
    print("replace-ips property: all properties held")
    return 0


if __name__ == "__main__":
    sys.exit(main())
