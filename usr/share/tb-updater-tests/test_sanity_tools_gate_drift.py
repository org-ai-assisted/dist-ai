#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Drift guard: tb-updater-tests-e2e's required-tool preflight is a HAND-COPY of the `has`
## list in update-torbrowser's tb_sanity_tests. The copy exists so a missing REQUIRED dep
## fails LOUD and NAMED in the gate (R-220) instead of aborting every e2e scenario opaquely
## via tb_sanity_tests' own ERR trap. A hand-copy drifts silently -- a new `has` upstream is
## not mirrored, and the gap it was meant to name slips straight through -- so this test makes
## the divergence FAIL: every token tb_sanity_tests requires MUST be covered by the gate.
##
## sqop is the ONE deliberate non-loop entry: its absence is the e2e's own SKIP (no fixtures
## to sign => no test context), not a provisioning bug, so the gate checks it separately and
## this guard counts a `command -v sqop` there as coverage.
##
## Parsing is a SIMPLE line/regex match, not a bash parse: tb_sanity_tests' `has` lines and
## the gate's `for _tool in ...` lists are plain, and a shape too complex for this to read is
## reported as unparsed (a loud gap), never silently passed.

import os
import re
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import tb_updater_testlib as T  # noqa: E402

try:
    UTB = T.update_torbrowser_script()
except SystemExit as exc:
    ## 77 = target genuinely unavailable -> authorized module skip; any other code is a
    ## FATAL resolution error (broken/partial checkout or install) and must not be masked.
    if exc.code != 77:
        raise
    pytest.skip("update-torbrowser not available", allow_module_level=True)


def _gate_path() -> str:
    """The e2e gate script: ../../bin beside this tests dir in a checkout, else installed."""
    cand = os.path.normpath(os.path.join(HERE, "..", "..", "bin", "tb-updater-tests-e2e"))
    if os.path.isfile(cand):
        return cand
    installed = "/usr/bin/tb-updater-tests-e2e"
    if os.path.isfile(installed):
        return installed
    ## update-torbrowser resolved (above), so its e2e gate must be here too; its absence is a
    ## broken checkout/package, not an unavailable target -> fail, never skip into a false pass.
    raise AssertionError(
        f"tb-updater-tests-e2e not found (looked at {cand!r} and {installed!r})")


def _strip_token(tok: str) -> str:
    return tok.strip().strip('"').strip("'")


def _sanity_has_tokens(src: str) -> list[str]:
    """Every `has <arg>` token inside the tb_sanity_tests() function body."""
    lines = src.splitlines()
    start = None
    for i, line in enumerate(lines):
        if re.match(r"^\s*tb_sanity_tests\s*\(\)", line):
            start = i
            break
    assert start is not None, "update-torbrowser has no tb_sanity_tests() function"
    tokens: list[str] = []
    for line in lines[start + 1:]:
        if re.match(r"^\}", line):  # closing brace at column 0 ends the function
            break
        m = re.match(r"^\s*has\s+(\S.*?)\s*$", line)
        if not m:
            continue
        for tok in m.group(1).split():
            stripped = _strip_token(tok)
            if stripped:
                tokens.append(stripped)
    return tokens


def _gate_covered_tokens(src: str) -> set[str]:
    """Tokens the gate checks: every `for _tool in ... do` list entry, plus any single
    `command -v <literal>` probe (this is how sqop's separate SKIP check counts as coverage)."""
    covered: set[str] = set()
    for block in re.findall(r"for\s+_tool\s+in(.*?)\bdo\b", src, re.DOTALL):
        for tok in block.replace("\\", " ").replace(";", " ").split():
            stripped = _strip_token(tok)
            if stripped:
                covered.add(stripped)
    for probe in re.findall(r"command\s+-v\s+(\S+)", src):
        covered.add(_strip_token(probe))
    return covered


def test_every_sanity_tool_is_named_by_the_gate() -> None:
    required = _sanity_has_tokens(T.read(UTB))
    assert required, "extracted no `has` tokens from tb_sanity_tests (parser/source drift)"
    covered = _gate_covered_tokens(T.read(_gate_path()))
    missing = [tok for tok in required if tok not in covered]
    assert not missing, (
        "tb-updater-tests-e2e's required-tool gate drifted from update-torbrowser's "
        "tb_sanity_tests `has` list; these required tokens are NOT named by the gate, so a "
        "missing one would abort every e2e scenario opaquely instead of failing named: "
        + ", ".join(missing)
    )
