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


## `has` invoked somewhere OTHER than a plain leading `has <tool>` -- a conditional
## (`if ! has X`), a chained call (`cmd && has X`), a mid-line call, OR a quoted literal
## command name (`"has" X` / `'has' X`, which Bash still runs as `has`). These are shapes
## this simple matcher does not track; per no-reinvent-a-parser they are FAILED LOUDLY
## as unparsed, never silently skipped (the drift guard must not let an untracked required
## dep pass). `has` as a bare word (`[^\w./-]` or line start before it, an OPTIONAL wrapping
## quote, then whitespace + an arg) -- not `has_foo`, not `$has`.
_HAS_CALL = re.compile(r"""(?:^|[^\w./-])["']?has["']?\s+\S""")
_SHELL_OPS = frozenset({";", "|", "||", "&", "&&"})


def _sanity_has_tokens(src: str) -> list[str]:
    """Every `has <arg>` token inside the tb_sanity_tests() function body.

    Only the plain `has <args>` line shape is read. A `has` invocation in any other
    shape is FAILED LOUDLY as unparsed (the untracked-dep guarantee), never silently
    skipped -- a silent skip would let a required dep drift past this gate.
    """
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
        if not line.strip() or re.match(r"^\s*#", line):
            continue  # blank or pure-comment line
        m = re.match(r"^\s*has\s+(\S.*?)\s*$", line)
        if m:
            parts = m.group(1).split()
            bad = [p for p in parts if p in _SHELL_OPS]
            assert not bad, (
                "tb_sanity_tests has a COMPOUND `has` line this drift guard cannot track "
                f"simply (shell operator {bad}): {line.strip()!r} -- reduce it to a plain "
                "`has <tool>` line, or extend this matcher")
            for tok in parts:
                stripped = _strip_token(tok)
                if stripped:
                    tokens.append(stripped)
            continue
        ## Not the plain shape, yet it still INVOKES `has` -> an untracked required dep.
        ## FAIL loudly (the guarantee), never silently skip. Probe a fragment-normalized copy
        ## too: bash runs `ha"s"`, `h\as`, `"h"as`, `h'a's`, and the EMPTY ANSI-C / locale
        ## splices `h$''as` / `h$""as` all as `has`, but none holds a literal `has` substring,
        ## so the raw regex misses them and the line would be SILENTLY skipped -- breaking the
        ## never-silently-skipped guarantee (codex / grok / coderabbit). Drop the `$` that
        ## prefixes a `$'...'` / `$"..."` quote FIRST (folds `h$''as` -> `h''as`), then strip
        ## quotes + backslashes. Bounded de-quoting, not a shell parse; it only STRENGTHENS the
        ## loud-fail backstop (tokens are still never extracted from this shape).
        ## SCOPE (honest): this folds the EMPTY-splice forms ONLY. It does NOT expand ANSI-C
        ## ESCAPE sequences -- `$'\x68\x61\x73'`, `$'\150\141\163'`, `$'has'`
        ## all run as `has` yet normalize to `x68...` / `150...` with no `has` substring, so
        ## they would slip past SILENTLY. Left uncovered deliberately (no-reinvent-a-parser):
        ## expanding ANSI-C escapes is a shell-grammar de-quoter, and such an obfuscated `has`
        ## spelling cannot occur in our own authored gate files (the only input). Extend the
        ## matcher if that ever stops holding.
        fragment = re.sub(r"\$(?=[\"'])", "", line).replace('"', "").replace("'", "").replace("\\", "")
        assert not (_HAS_CALL.search(line) or _HAS_CALL.search(fragment)), (
            "tb_sanity_tests invokes `has` in a shape this drift guard does not track "
            f"(only a plain leading `has <tool>` is read): {line.strip()!r} -- reduce it "
            "to a plain `has <tool>` line, or extend this matcher")
    return tokens


## Strip shell `#` comments line by line: cut from the first `#` at a word boundary -- line
## start, after whitespace, OR immediately after a command separator (`;`, `&`, `|`, `(`, `)`),
## since `cmd ;# note` begins a comment at `#` with no space before it. A `#` inside `$#` /
## `${#x}` (preceded by `$`/`{`, not a boundary char) is left intact. Simple by design (the gate
## files carry no `#` inside quoted strings); per no-reinvent-a-parser this handles the plain
## case and does not try to model full shell quoting.
_SHELL_COMMENT = re.compile(r"(^|[\s;&|()])#.*$")


def _strip_shell_comments(src: str) -> str:
    return "\n".join(
        _SHELL_COMMENT.sub(lambda m: m.group(1), line, count=1)
        for line in src.splitlines()
    )


def _gate_covered_tokens(src: str) -> set[str]:
    """Tokens the gate checks: every `for _tool in ... do` list entry, plus any single
    `command -v <literal>` probe (this is how sqop's separate SKIP check counts as coverage).

    Comments are stripped FIRST: a commented-out `# command -v sqop` or `# for _tool in ...`
    must NOT register as coverage, or the drift guard would falsely pass after the gate stops
    enforcing that dependency."""
    covered: set[str] = set()
    src = _strip_shell_comments(src)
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


def test_unsupported_has_shape_fails_loudly() -> None:
    ## The guarantee: a `has` call in a shape this matcher does not track is FAILED, never
    ## silently skipped (a silent skip lets an untracked required dep drift past the gate).
    ## RED on the old `if not m: continue` matcher, which skipped these shapes.
    plain = "tb_sanity_tests() {\n   has id\n   has grep\n}\n"
    assert _sanity_has_tokens(plain) == ["id", "grep"]
    ## A pure comment mentioning the word is not a call -> still just the plain tokens.
    commented = "tb_sanity_tests() {\n   ## the updater has to check these\n   has id\n}\n"
    assert _sanity_has_tokens(commented) == ["id"]
    ## A conditional `if ! has X` is an untracked shape -> loud failure.
    cond = "tb_sanity_tests() {\n   has id\n   if ! has newtool; then :; fi\n}\n"
    with pytest.raises(AssertionError):
        _sanity_has_tokens(cond)
    ## A chained `has X || die` is likewise untracked -> loud failure.
    chained = "tb_sanity_tests() {\n   has id\n   has newtool || die\n}\n"
    with pytest.raises(AssertionError):
        _sanity_has_tokens(chained)
    ## A QUOTED literal command name still runs `has` (Bash drops the quotes) but is not the
    ## plain shape -> untracked -> loud failure. RED on the old `_HAS_CALL` (no optional quote),
    ## which let `"has" newtool` slip through silently, dropping `newtool` from the required set.
    quoted = 'tb_sanity_tests() {\n   has id\n   "has" newtool\n}\n'
    with pytest.raises(AssertionError):
        _sanity_has_tokens(quoted)
    ## FRAGMENT-assembled command names: bash runs `ha"s"`, `h\as`, `"h"as`, `h'a's` all as
    ## `has`, but none holds a literal `has` substring, so the raw regex misses them. The
    ## fragment-normalized backstop (quotes+backslashes stripped) must still FAIL LOUDLY rather
    ## than silently drop `newtool`. RED before the backstop normalization (codex F7 / grok#3).
    for frag in (
        'tb_sanity_tests() {\n   has id\n   ha"s" newtool\n}\n',
        "tb_sanity_tests() {\n   has id\n   h\\as newtool\n}\n",
        'tb_sanity_tests() {\n   has id\n   "h"as newtool\n}\n',
        "tb_sanity_tests() {\n   has id\n   h'a's newtool\n}\n",
    ):
        with pytest.raises(AssertionError):
            _sanity_has_tokens(frag)


def test_gate_coverage_ignores_commented_checks() -> None:
    ## The guarantee: a COMMENTED-OUT gate check is NOT coverage. RED on the old regexes,
    ## which scanned raw source and counted `# command -v sqop` / `# for _tool in curl`.
    src = (
        "# command -v sqop\n"
        "## for _tool in curl gpg; do\n"
        "for _tool in id grep; do\n"
        "command -v sha256sum\n"
        'msg="count is $# with ${#args} items"  # command -v decoy\n'
        ":;# command -v postop\n"
    )
    covered = _gate_covered_tokens(src)
    ## Commented tokens must be absent; the decoy after a real `#` comment too.
    assert "sqop" not in covered
    assert "curl" not in covered
    assert "gpg" not in covered
    assert "decoy" not in covered
    ## A comment opened right after a `;` separator (no space) is still a comment. RED on the
    ## old `_SHELL_COMMENT` ((^|\s)#), which required whitespace/line-start before `#`, so it
    ## left `;# command -v postop` intact and counted `postop` as coverage.
    assert "postop" not in covered
    ## Real (uncommented) checks still register.
    assert {"id", "grep", "sha256sum"} <= covered
