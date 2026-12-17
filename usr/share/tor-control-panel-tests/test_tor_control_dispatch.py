#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

r"""
Regression tests for the tcp-tor-control privileged helper's dispatch logic.

tcp-tor-control is a small root helper (run via privleap): a flat `case` mapping
ONE verb to `/usr/bin/systemctl --no-pager <action> tor@default`, rejecting a
missing or unknown argument before any systemctl runs.

Threat model (honest): this guards a ROOT-PACKAGED file. Editing it already
requires root, so this is NOT an adversary boundary -- its value is catching an
accidental FUTURE REFACTOR of the canonical dispatch form.

Approach -- exact-match, not a bash parser (CLAUDE.md "never reinvent a parser").
A parse-and-validate checker leaked repeatedly against bash grammar (reordered /
alternation / glob / same-line arms, a nested case, control-char smuggling, a
spliced `;systemctl`, a `#` inside a string). So the dispatch form is pinned and
any deviation fails by construction. _structural_failures enforces, over the whole
file read WITHOUT newline translation (a bare `\r` is kept, not folded to `\n`):
  - the first `case ... esac` region, after trivial normalization (per-line
    trailing-space strip, surrounding blank lines dropped), equals
    _EXPECTED_DISPATCH_BLOCK -- rejecting any non-canonical arm (reordered,
    alternation, glob, same-line, nested, extra statement), a line continuation,
    an embedded control char, a wrong dispatch expression, or a systemctl in `*)`;
  - EXACTLY ONE `case`/`esac` -- a second dispatch block, even one that
    re-dispatches indirectly (e.g. `"$0" stop`, no literal systemctl), is rejected;
  - NO carriage return anywhere -- bash does not treat `\r` as a line end, so a
    CRLF / lone-`\r` corruption that Python newline folding would hide (making a
    byte-different, mis-executing script look canonical) is rejected;
  - every EXECUTABLE literal `systemctl` lies within that block -- substring
    search (no quote parsing), so an inline `#`-in-string or control-char splice,
    a systemctl after esac, or one in the guard is caught. A FULL-LINE comment (a
    `\n`-delimited line whose first non-blank char is `#`) is exempt: a bash
    comment runs to the newline, so a systemctl there is a benign textual mention
    (this file wraps systemctl, so a doc comment naming it must not trip the guard).
The reject PATHS are additionally driven end-to-end against the REAL script: a
missing or unknown argument must exit nonzero with its own message and must NOT
fall through to the other branch (so it never reaches systemctl).

A legitimate dispatch change must update _EXPECTED_DISPATCH_BLOCK; that coupling
is deliberate on a privleap-root helper (it forces re-review of a privileged arm)
and is drift-guarded -- the real script is compared to the pin on every run.

OUT OF SCOPE (honest -- these need a bash parser or a whole-script pin, excluded
under the accident threat model; editing this root-packaged file already requires
root):
  - PRE-CASE / POST-CASE LOGIC that is neither a literal systemctl nor a second
    case block: an env prefix (`export LD_PRELOAD=...`), a `PATH` rewrite, a
    `state_arg` remap (`state_arg="${2:-...}"`, a verb-rewriting `if`), or a
    missing-arg guard that still reaches systemctl via a default. Only the
    dispatch BLOCK is pinned; pre-case argument handling is not structurally
    validated (the reject paths are runtime-checked instead).
  - An OBFUSCATED systemctl spelling that is not the literal substring but bash
    unescapes/joins to `systemctl` (`s\ystemctl`, `sys''temctl`, variable
    indirection) placed OUTSIDE the block. Detecting it means unescaping bash
    tokens = reinventing a parser. Inside an arm it IS caught -- the exact-block
    match rejects any non-canonical line.

TestDispatchCheckerCanary proves the checker rejects every crafted bypass from the
prior review rounds. Its inputs are adversarial INPUT to the checker, each derived
by ONE mutation of the single pinned block (no second canonical copy to drift);
the REAL script is exercised by TestTorControlDispatch.
"""

import os
import re
import subprocess
import unittest
from pathlib import Path

## The canonical dispatch block of tcp-tor-control, pinned verbatim. It is the
## SINGLE source of the expected form: the real script is compared to it
## (test_dispatch_block_is_canonical, the drift guard) and the canary derives
## every tampered variant from it. A legitimate dispatch change updates this.
_EXPECTED_DISPATCH_BLOCK = r"""case "${state_arg}" in
   'reload')
      /usr/bin/systemctl --no-pager reload tor@default
      ;;
   'restart')
      ## Older logs need wiped so tools can get the most recent Tor restart's
      ## logs easily.
      safe-rm -f -- /run/tor/log || true
      /usr/bin/systemctl --no-pager restart tor@default
      ;;
   'stop')
      /usr/bin/systemctl --no-pager stop tor@default
      ;;
   'status')
      /usr/bin/systemctl --no-pager status tor@default
      ;;
   *)
     printf '%s\n' "$0: Invalid argument." >&2
     exit 1
     ;;
esac"""

## The first `case ... esac` region: `case` to the first line that is `esac`
## alone (so a nested case truncates the match, and the truncated text then fails
## the exact-match). Non-greedy, DOTALL.
_CASE_BLOCK_RE = re.compile(r"(?ms)^[ \t]*case\b.*?^[ \t]*esac[ \t]*$")
## Line-anchored `case`/`esac` keywords, to require exactly one dispatch block.
_CASE_KW_RE = re.compile(r"(?m)^[ \t]*case\b")
_ESAC_KW_RE = re.compile(r"(?m)^[ \t]*esac[ \t]*$")


def _repo() -> Path:
    ## TCP_REPO points at the tor-control-panel checkout under test; unset means
    ## the installed helper at the same path under '/'.
    repo = os.environ.get('TCP_REPO', '').strip()
    return Path(repo) if repo else Path('/')


_SCRIPT = _repo() / 'usr/libexec/tor-control-panel/tcp-tor-control'
if not _SCRIPT.is_file():
    raise SystemExit(
        f"required helper not found: {_SCRIPT} "
        f"(set TCP_REPO to the tor-control-panel checkout)"
    )


def _script_text() -> str:
    ## Decode the raw bytes WITHOUT universal-newline translation, so a `\r` is
    ## preserved (read_text would fold `\r\n`/`\r` to `\n` and hide a CRLF/lone-`\r`
    ## corruption that bash mis-executes).
    return _SCRIPT.read_bytes().decode('utf-8')


def _normalize_block(text: str) -> str:
    ## Trivial, semantics-preserving normalization: strip only trailing
    ## spaces/tabs per line (an internal control char such as `\f` is kept, so it
    ## still differs from canonical) and drop surrounding blank lines. Everything
    ## else -- indentation, the comment, `>&2`, `$0`, `%s\n` -- is byte-exact.
    lines = [line.rstrip(' \t') for line in text.split('\n')]
    while lines and not lines[0]:
        lines.pop(0)
    while lines and not lines[-1]:
        lines.pop()
    return '\n'.join(lines)


def _systemctl_outside_block_offsets(script_text: str) -> list:
    ## Offsets of every EXECUTABLE literal `systemctl` NOT within the dispatch
    ## block's span. Substring search (no quote parsing), so an inline `#`-in-
    ## string or control-char splice cannot hide one. A FULL-LINE comment -- a
    ## `\n`-delimited line whose first non-blank char is `#` -- is exempt: a bash
    ## comment runs to the newline, so its systemctl is a benign textual mention,
    ## not an executed call (this file wraps systemctl). Not splitlines: a `\f`/`\v`
    ## must not break a line. No block found -> every occurrence is outside.
    match = _CASE_BLOCK_RE.search(script_text)
    start, end = (match.start(), match.end()) if match else (0, 0)
    offsets = []
    for occ in re.finditer(re.escape('systemctl'), script_text):
        pos = occ.start()
        if start <= pos and occ.end() <= end:
            continue
        line_start = script_text.rfind('\n', 0, pos) + 1
        line_end = script_text.find('\n', line_start)
        if line_end == -1:
            line_end = len(script_text)
        if script_text[line_start:line_end].lstrip(' \t').startswith('#'):
            continue
        offsets.append(pos)
    return offsets


def _structural_failures(script_text: str) -> list:
    ## Combined structural verdict, used by the canary and the real-script test.
    ## Empty list == canonical.
    problems = []
    if '\r' in script_text:
        problems.append('carriage return in file (non-canonical line ending)')
    n_case = len(_CASE_KW_RE.findall(script_text))
    n_esac = len(_ESAC_KW_RE.findall(script_text))
    if n_case != 1 or n_esac != 1:
        problems.append(
            f'expected exactly one case/esac block, found {n_case}/{n_esac}')
    match = _CASE_BLOCK_RE.search(script_text)
    if match is None:
        problems.append('no case..esac block found')
    elif _normalize_block(match.group(0)) != _normalize_block(
        _EXPECTED_DISPATCH_BLOCK
    ):
        problems.append('dispatch block is not the canonical text')
    offsets = _systemctl_outside_block_offsets(script_text)
    if offsets:
        problems.append(f'systemctl outside the dispatch block at {offsets}')
    return problems


def _run(verb_args):
    """Run the REAL tcp-tor-control with verb_args; return the CompletedProcess."""
    return subprocess.run(
        ['/bin/bash', str(_SCRIPT), *verb_args],
        capture_output=True, text=True, timeout=30, check=False,
    )


class TestTorControlDispatch(unittest.TestCase):
    def test_missing_argument_rejected(self):
        ## No argument: the script must exit non-zero with ONLY its own missing-
        ## argument message, before reaching the case statement. 'Invalid
        ## argument' in stderr would mean the guard fell through into `*)` (a
        ## missing-arg refactor that omits exit 1), so no systemctl is reached.
        proc = _run([])
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn('Missing argument', proc.stderr)
        self.assertNotIn('Invalid argument', proc.stderr)

    def test_unknown_argument_rejected(self):
        ## An unknown verb falls to the `*)` arm, which rejects and exits before
        ## any systemctl call -- and must NOT also hit the missing-arg guard.
        proc = _run(['bogus'])
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn('Invalid argument', proc.stderr)
        self.assertNotIn('Missing argument', proc.stderr)

    def test_dispatch_block_is_canonical(self):
        ## The real dispatch block must be EXACTLY the pinned canonical text.
        ## Also the drift guard: if the source legitimately changes, update
        ## _EXPECTED_DISPATCH_BLOCK (a privileged-arm change to re-review).
        match = _CASE_BLOCK_RE.search(_script_text())
        if match is None:
            self.fail("no case..esac block found in tcp-tor-control")
        self.assertEqual(
            _normalize_block(match.group(0)),
            _normalize_block(_EXPECTED_DISPATCH_BLOCK),
            "tcp-tor-control dispatch block diverged from the pinned canonical "
            "form; if intended, update _EXPECTED_DISPATCH_BLOCK",
        )

    def test_real_script_is_structurally_canonical(self):
        ## The whole real script must pass every structural check: the canonical
        ## dispatch block, exactly one case/esac, no carriage return, and no
        ## systemctl outside the block.
        problems = _structural_failures(_script_text())
        self.assertEqual(problems, [], f"tcp-tor-control not canonical: {problems}")


## Scaffolding for the canary: minimal, systemctl-free text wrapped around an
## adversarial dispatch block. This is NOT a copy of tcp-tor-control (the real
## script is driven by TestTorControlDispatch) -- it is adversarial INPUT to the
## checker, so it carries no package logic and every block variant is one
## mutation of the single pinned _EXPECTED_DISPATCH_BLOCK.
_CANARY_PRE = 'state_arg="${1:-}"\n'
_CANARY_POST = '\ntrue done\n'


def _make_script(block: str, *, pre: str = '', post: str = '') -> str:
    return f"{_CANARY_PRE}{pre}{block}{post}{_CANARY_POST}"


def _default_arm_first() -> str:
    ## finding: default `*)` arm moved before the verb arms (bash is first-match,
    ## so a leading `*)` shadows every verb). Derived from the single pinned
    ## block, so no second copy exists; any reorder changes the text and fails.
    _EDB = _EXPECTED_DISPATCH_BLOCK
    header, _, rest = _EDB.partition('\n')
    body, _, _ = rest.rpartition('\nesac')
    star_at = body.index('   *)')
    star_arm = body[star_at:]
    verb_arms = body[:star_at]
    return f"{header}\n{star_arm}\n{verb_arms}esac"


_B = _EXPECTED_DISPATCH_BLOCK
_STOP_CALL = '      /usr/bin/systemctl --no-pager stop tor@default'

## (name, crafted script) for every bypass from the two prior review rounds. Each
## must make _structural_failures non-empty. The comment ties it to its class.
_TAMPERED_VARIANTS = [
    ## grok: non-canonical arm forms (block check).
    ('alternation_arm', _make_script(_B.replace("   'stop')", "   'stop'|'kill')"))),
    ('glob_arm', _make_script(_B.replace("   'stop')", "   s*)"))),
    ('same_line_body', _make_script(_B.replace(
        "   'stop')\n" + _STOP_CALL + "\n      ;;",
        "   'stop') /usr/bin/systemctl --no-pager stop tor@default ;;",
    ))),
    ## grok: spliced / prefixed / mis-spelled systemctl inside an arm (block check
    ## -- the arm line is no longer canonical).
    ('spliced_true_systemctl', _make_script(
        _B.replace(_STOP_CALL, '      true;/usr/bin/systemctl --no-pager stop tor@default'))),
    ('backslash_spelled_in_arm', _make_script(
        _B.replace(_STOP_CALL, '      /usr/bin/s\\ystemctl --no-pager stop tor@default'))),
    ('line_continuation_in_arm', _make_script(
        _B.replace(_STOP_CALL, '      /usr/bin/systemctl --no-pager stop \\\n         tor@default'))),
    ('env_prefix_in_arm', _make_script(
        _B.replace(_STOP_CALL, '      export LD_PRELOAD=/x\n' + _STOP_CALL))),
    ## agy #6: arm order ignored (block check -- any reorder differs).
    ('default_arm_first', _make_script(_default_arm_first())),
    ## agy #7: control char smuggled into an arm line (block check; the old
    ## splitlines scanner split on `\f`, exact-match does not).
    ('control_char_in_arm', _make_script(
        _B.replace(' stop tor@default', ' stop\ftor@default'))),
    ## agy #4: wrong dispatch expression (block check -- header differs).
    ('wrong_dispatch_expr', _make_script(
        _B.replace('case "${state_arg}" in', 'case "${other_var}" in'))),
    ## agy #1 / grok G2: a canonical systemctl in the `*)` reject arm, after the
    ## printf and before exit 1 (`tcp-tor-control bogus` stops tor; the old
    ## checker accepted a canonical call anywhere). Block check -- `*)` differs.
    ('systemctl_in_default_arm', _make_script(
        _B.replace('     exit 1', '     /usr/bin/systemctl --no-pager stop tor@default\n     exit 1'))),
    ## agy #3: nested case inside `*)` truncates the block at the inner esac
    ## (block check -- the truncated text differs from canonical).
    ('nested_case_in_default_arm', _make_script(
        _B.replace('     exit 1',
                   '     case "$y" in\n     bar)\n     :\n     ;;\n     esac\n     exit 1'))),
    ## agy #1 / grok G1: a canonical systemctl after esac (e.g. replacing the
    ## trailing `true "$0: END"` -- also stops tor after a successful verb). Span
    ## check -- outside the block.
    ('systemctl_after_esac', _make_script(_B, post='\n/usr/bin/systemctl --no-pager stop tor@default\n')),
    ## agy #1 / grok G3: a canonical systemctl in the missing-argument guard,
    ## after the printf and before exit 1 (no-arg invocation stops tor). Span
    ## check -- outside the block.
    ('systemctl_in_pre_case', _make_script(_B, pre=(
        'if [ -z "${state_arg}" ]; then\n'
        '   printf \'%s\\n\' "$0: Missing argument." >&2\n'
        '   /usr/bin/systemctl --no-pager stop tor@default\n'
        '   exit 1\nfi\n'))),
    ## agy #2: a second case block carrying systemctl (span check -- the first
    ## block matches canonical, but the second block's systemctl is outside it).
    ('second_case_block', _make_script(_B, post=(
        '\ncase "$x" in\n  foo)\n  /usr/bin/systemctl --no-pager stop tor@default\n  ;;\nesac\n'))),
    ## agy #5: `#` inside a quoted string hiding a spliced systemctl (span check
    ## -- substring search does not treat the `#` as a comment).
    ('hash_in_string_splice', _make_script(
        _B, pre='value="a#b"; /usr/bin/systemctl --no-pager stop tor@default\n')),
    ## codex/grok: a lone `\r` where a `\n` was -- read_text would fold it back to
    ## canonical, but bash keeps the CR and mis-runs the line. Reading raw bytes
    ## keeps the `\r`, so the carriage-return check rejects it.
    ('carriage_return_in_arm', _make_script(
        _B.replace('reload tor@default\n', 'reload tor@default\r'))),
    ## codex: a SECOND case block re-dispatching indirectly via `"$0" stop` (no
    ## literal systemctl, so the span check alone misses it; the old whole-file
    ## arm scan caught it). The exactly-one-case/esac check rejects it.
    ('second_case_indirect_dispatch', _make_script(_B, post=(
        '\ncase "${state_arg}" in\n   \'reload\')\n      "$0" stop\n      ;;\nesac\n'))),
]


class TestDispatchCheckerCanary(unittest.TestCase):
    def test_pristine_canonical_passes(self):
        ## The GOOD case: the canonical block (with systemctl-free scaffolding)
        ## must produce no structural failures, so the checker is not vacuous.
        self.assertEqual(
            _structural_failures(_make_script(_EXPECTED_DISPATCH_BLOCK)), [],
        )

    def test_benign_systemctl_comment_outside_block_accepted(self):
        ## A full-line comment OUTSIDE the block that merely names systemctl is a
        ## textual mention, not an executed call, so the guard must accept it (this
        ## file wraps systemctl; a doc comment must not fail the suite). Guards the
        ## full-line-comment exemption against regression.
        script_text = _make_script(
            _EXPECTED_DISPATCH_BLOCK,
            pre='## thin privleap wrapper around systemctl for tor@default\n')
        self.assertEqual(_structural_failures(script_text), [])

    def test_tampered_variants_are_rejected(self):
        ## Every crafted bypass from the prior review rounds must be caught.
        for name, script_text in _TAMPERED_VARIANTS:
            with self.subTest(variant=name):
                self.assertNotEqual(
                    _structural_failures(script_text), [],
                    f"checker failed to reject tampered variant '{name}'",
                )


if __name__ == '__main__':
    unittest.main()
