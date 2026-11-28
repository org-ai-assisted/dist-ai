#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Regression tests for qubes-whonix 'replace-ips' IP search-and-replace.

Drives the REAL script from the checkout (resolved via QUBES_WHONIX_REPO, else
installed). The script detects gateway/workstation by probing host-only paths
and sys.exit()s otherwise, so one os.path.exists branch is forced true while
the real module body is exec'd -- no copy, no reimplementation.

Covers two shipped bugs:
- ip_line_fixup match boundaries: a stored address must not be rewritten where
  it is only a prefix or suffix of a DIFFERENT address token (IPv6 hex digits
  a-f and ':', IPv4 digits and '.').
- replace_ip read/write encoding symmetry: a target file holding a non-UTF-8
  byte must round-trip, not raise UnicodeEncodeError after open('w') has
  already truncated the file.
"""

import os
import sys
import types
import tempfile


def resolve_subject() -> str:
    repo = os.environ.get("QUBES_WHONIX_REPO", "")
    if repo:
        return os.path.join(repo, "usr/lib/qubes-whonix/replace-ips")
    return "/usr/lib/qubes-whonix/replace-ips"


def load_module(path: str) -> types.ModuleType:
    with open(path, "r", encoding="utf-8") as handle:
        source = handle.read()
    module = types.ModuleType("replace_ips_under_test")
    module.__file__ = path
    real_exists = os.path.exists

    def fake_exists(probe: str) -> bool:
        ## Force the Whonix-Gateway detection branch so the module-level
        ## SEARCH_AND_REPLACE_FILE_LIST is assigned instead of sys.exit(1).
        if probe == "/usr/share/anon-gw-base-files/gateway":
            return True
        return real_exists(probe)

    os.path.exists = fake_exists
    try:
        exec(compile(source, path, "exec"), module.__dict__)  ## pylint: disable=exec-used
    finally:
        os.path.exists = real_exists
    return module


FAILURES: list[str] = []


def expect(condition: bool, message: str) -> None:
    if not condition:
        FAILURES.append(message)


def check_boundaries(module: types.ModuleType) -> None:
    fixup = module.ip_line_fixup

    ## A stored address embedded in a LONGER address token must not change.
    unchanged = [
        ("IPv6 '::11' inside '::11a'",
         "Address fd19:c33d:88bc::11a", "fd19:c33d:88bc::11", "2a01:db8::5"),
        ("IPv6 '::10' inside '::10f'",
         "nameserver fd19:c33d:88bc::10f", "fd19:c33d:88bc::10", "2a01:db8::5"),
        ("IPv4 suffix inside '210.152.152.11'",
         "x 210.152.152.11", "10.152.152.11", "10.137.0.6"),
        ("IPv6 suffix glued 'aa...::10'",
         "x aafd19:c33d:88bc::10", "fd19:c33d:88bc::10", "2a01:db8::5"),
        ("IPv4 '.10' inside '10.152.152.100'",
         "nameserver 10.152.152.100", "10.152.152.10", "10.137.0.6"),
    ]
    for label, line, last, current in unchanged:
        out = fixup(line, last, current)
        expect(out == line, f"{label}: expected unchanged, got '{out}'")

    ## Idempotency: when the new value is a hex-suffix extension of the old,
    ## a second run must NOT keep extending it.
    once = fixup("fd19:c33d:88bc::11", "fd19:c33d:88bc::11", "fd19:c33d:88bc::11a")
    twice = fixup(once, "fd19:c33d:88bc::11", "fd19:c33d:88bc::11a")
    expect(
        once == "fd19:c33d:88bc::11a" and twice == once,
        f"IPv6 idempotency: run1='{once}' run2='{twice}'",
    )

    ## Controls: an EXACT whole-token match MUST still be replaced.
    changed = [
        ("IPv4 exact", "nameserver 10.152.152.10", "10.152.152.10",
         "10.137.0.6", "nameserver 10.137.0.6"),
        ("IPv6 exact", "nameserver fd19:c33d:88bc::10", "fd19:c33d:88bc::10",
         "2a01:db8::5", "nameserver 2a01:db8::5"),
    ]
    for label, line, last, current, want in changed:
        out = fixup(line, last, current)
        expect(out == want, f"{label}: expected '{want}', got '{out}'")


def check_encoding(module: types.ModuleType) -> None:
    workdir = tempfile.mkdtemp(prefix="replace-ips-enc.")
    target = os.path.join(workdir, "victim.conf")
    save = os.path.join(workdir, "save")
    original = b"before=\xff old=10.152.152.10 after\n"
    with open(target, "wb") as handle:
        handle.write(original)

    raised = None
    try:
        module.replace_ip(
            "encoding-regression",
            ["10.152.152.10"],
            "10.137.0.7",
            [target],
            save,
        )
    except Exception as exc:  ## pylint: disable=broad-exception-caught
        raised = exc

    with open(target, "rb") as handle:
        data = handle.read()

    expect(raised is None, f"replace_ip raised {type(raised).__name__ if raised else None}")
    expect(
        data == b"before=\xff old=10.137.0.7 after\n",
        f"non-UTF-8 byte did not round-trip; file now {data!r}",
    )


def main() -> int:
    subject = resolve_subject()
    if not os.access(subject, os.R_OK):
        print(f"FATAL: replace-ips not found at '{subject}'", file=sys.stderr)
        print(
            "set QUBES_WHONIX_REPO to a qubes-whonix checkout, or install the "
            "package",
            file=sys.stderr,
        )
        return 1

    module = load_module(subject)
    check_boundaries(module)
    check_encoding(module)

    if FAILURES:
        for item in FAILURES:
            print(f"FAIL: {item}")
        print(f"replace-ips: {len(FAILURES)} failing check(s)")
        return 1

    print("replace-ips: all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
