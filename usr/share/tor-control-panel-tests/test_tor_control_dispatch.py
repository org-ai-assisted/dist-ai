#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

r"""
Regression tests for the tcp-tor-control privileged helper's dispatch logic.

tcp-tor-control is a small, non-source-able root helper (run via privleap): a
flat `case` mapping ONE verb to a systemctl action on tor@default, rejecting a
missing or unknown argument before any systemctl runs. The security-relevant
invariants:
  - an invalid or missing argument NEVER reaches systemctl;
  - each verb runs EXACTLY its own `/usr/bin/systemctl --no-pager <action>
    tor@default` -- the absolute path (not a PATH-resolved `systemctl`), a
    single unit, no extra action, option, prefix, or invocation.

Threat model (honest): this guards a ROOT-PACKAGED file. An attacker who can
edit tcp-tor-control already has root, so this guard is NOT a boundary against
an adversary. Its value is catching an accidental FUTURE REFACTOR that breaks
the canonical dispatch form. So the checks are fail-CLOSED on anything they do
not recognize as canonical, rather than trying to parse and judge arbitrary
bash (CLAUDE.md "never reinvent a parser" -- a check that rejects the unfamiliar
beats a grammar that lies about what it understands).

The rejection paths are driven end-to-end against the REAL script (they exit
before any systemctl, so they need no root / systemd / Tor). The valid-verb ->
systemctl mapping cannot be executed here (it would drive the real tor@default)
and cannot be intercepted with a stub (the script calls `/usr/bin/systemctl` by
ABSOLUTE PATH on purpose -- a privileged script must not resolve systemctl
through a caller-controlled PATH/env, and an env seam for a stub would
reintroduce a root privilege-escalation surface). So the mapping is verified
STRUCTURALLY over the real script text, fail-CLOSED:
  - the case block contains ONLY the canonical `case`/`esac` skeleton and the
    recognized arms -- any line that is not part of a recognized canonical arm
    (an alternation `(a|b)` arm, a glob `s*)` arm, a same-line-body arm, a
    stray statement, a line continuation) survives as residue and FAILS, rather
    than sitting uninspected;
  - each verb arm's body is EXACTLY its canonical token sequence (the systemctl
    call, and for `restart` the documented `safe-rm -f -- /run/tor/log || true`
    cleanup first) -- so a wrong/extra action, an extra unit, a non-absolute or
    prefixed systemctl, an inserted statement, a line continuation, or any extra
    invocation FAILS;
  - every executed line ANYWHERE that contains the literal `systemctl` must be
    one of those canonical calls -- so a `;`/`|`-spliced or whitespace-free
    `true;systemctl` FAILS.
A legitimate change to the dispatch form must update the canonical expectations
below; that coupling is deliberate on a privleap-root helper (it forces an
explicit re-review of any privileged-arm change).

OUT OF SCOPE (honest, no parser, and NOT the accidental-refactor hazard this
guard exists for): a systemctl reachable only after runtime unescaping of a
spelling that is not the literal substring (e.g. `s\ystemctl`) placed OUTSIDE a
verb arm, or hidden inside a quoted string / string literal. Token and substring
matching does not unescape or parse quoting; such deliberate obfuscations are
excluded (editing this root-packaged file already requires root). Inside a verb
arm they are still caught -- the exact-body comparison rejects any line that is
not the canonical call.
"""

import os
import re
import subprocess
import unittest
from pathlib import Path

## verb -> the systemctl action its case arm must run on tor@default.
VALID_VERB_ACTIONS = {
    'reload': 'reload',
    'restart': 'restart',
    'stop': 'stop',
    'status': 'status',
}

_UNIT = 'tor@default'
_SYSTEMCTL_ABS = '/usr/bin/systemctl'


def _canonical_call(action: str) -> list:
    return [_SYSTEMCTL_ABS, '--no-pager', action, _UNIT]


## `restart` wipes the stale Tor log first so a restart's logs are easy to find;
## that cleanup is part of the canonical arm, so it is pinned here. Pinning the
## exact body is deliberate: a legitimate dispatch change must update it, which
## forces re-review of a privileged arm.
_RESTART_CLEANUP = ['safe-rm', '-f', '--', '/run/tor/log', '||', 'true']

## The EXACT executed-command token sequence each verb arm's body must be,
## compared token-wise (whitespace-tolerant within a line, content-exact).
_EXPECTED_ARM_BODY = {
    'reload': [_canonical_call('reload')],
    'restart': [_RESTART_CLEANUP, _canonical_call('restart')],
    'stop': [_canonical_call('stop')],
    'status': [_canonical_call('status')],
}

## Every executed line that contains the literal `systemctl` must be one of
## these canonical calls.
_CANONICAL_CALLS = [_canonical_call(a) for a in VALID_VERB_ACTIONS.values()]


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

## One canonical case arm: a line that is `'<label>')` or `*)` (quoted verb
## label or the default star, ending the line), then its body up to the `;;`.
## An arm in ANY other form is deliberately NOT matched, so it survives as
## residue in test_case_block_contains_only_canonical_lines and fails there.
_ARM_RE = re.compile(
    r"(?ms)^[ \t]*(?:'(?P<label>[a-z]+)'|(?P<default>\*))\)[ \t]*$"
    r"(?P<body>.*?)"
    r"^[ \t]*;;[ \t]*$"
)

## The whole `case ... esac` block.
_CASE_BODY_RE = re.compile(r"(?ms)^[ \t]*case\b.*?^[ \t]*esac\b")
## The `case ... in` header line, excluded from the residue scan.
_CASE_HEADER_RE = re.compile(r"^[ \t]*case\b.*\bin$")


def _executed_command_lines(block: str):
    """Yield token lists for EXECUTED command lines in a text block.

    Drops blank and full-line-comment lines, and strips an inline trailing
    comment (from the first token starting with '#'). Each physical line is one
    command -- the canonical tcp-tor-control form.
    """
    for raw_line in block.splitlines():
        line = raw_line.strip()
        if not line or line.startswith('#'):
            continue
        tokens = []
        for token in line.split():
            if token.startswith('#'):
                break
            tokens.append(token)
        if tokens:
            yield tokens


def _case_arms(script_text: str) -> list:
    """Ordered (label, body) for each CANONICAL case arm; label is the quoted
    verb name or '*'. Order preserved so duplicates stay visible to the caller.
    An arm in a non-canonical form is intentionally absent (see _ARM_RE)."""
    arms = []
    for match in _ARM_RE.finditer(script_text):
        label = match.group('label')
        if label is None:
            label = '*'
        arms.append((label, match.group('body')))
    return arms


def _pre_case(script_text: str) -> str:
    ## Everything before the `case` keyword: where the missing-argument guard
    ## runs. A reject here must also never reach systemctl.
    return re.split(r"(?m)^[ \t]*case\b", script_text, maxsplit=1)[0]


def _run(verb_args):
    """Run the REAL tcp-tor-control with verb_args; return the CompletedProcess."""
    return subprocess.run(
        ['/bin/bash', str(_SCRIPT), *verb_args],
        capture_output=True, text=True, timeout=30, check=False,
    )


class TestTorControlDispatch(unittest.TestCase):
    def test_missing_argument_rejected(self):
        ## No argument: the script must exit non-zero with its own message,
        ## before reaching the case statement (so no systemctl is invoked).
        proc = _run([])
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn('Missing argument', proc.stderr)

    def test_unknown_argument_rejected(self):
        ## An unknown verb falls to the `*)` arm, which rejects and exits before
        ## any systemctl call.
        proc = _run(['bogus'])
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn('Invalid argument', proc.stderr)

    def test_case_arms_are_exactly_the_expected_set(self):
        ## The recognized arms are EXACTLY the known verbs plus the default
        ## reject arm, with no duplicate label (bash is first-match, so a
        ## duplicate is a bug and makes the body lookup ambiguous).
        script_text = _SCRIPT.read_text(encoding='utf-8')
        labels = [label for label, _ in _case_arms(script_text)]
        self.assertEqual(
            len(labels), len(set(labels)),
            f"duplicate case labels: {labels}",
        )
        self.assertEqual(
            set(labels), set(VALID_VERB_ACTIONS) | {'*'},
            f"unexpected case arm set: {sorted(set(labels))}",
        )

    def test_case_block_contains_only_canonical_lines(self):
        ## Fail-CLOSED shape check. After removing every recognized canonical
        ## arm, the case block must hold NOTHING but its `case`/`esac` lines,
        ## blanks, and comments. An arm in a non-canonical form (alternation
        ## `(a|b)`, glob `s*)`, a same-line body `'x') cmd ;;`) or a stray
        ## statement is not removed, so it remains as residue and fails here --
        ## it cannot sit uninspected. A line continuation (trailing backslash),
        ## which would hide a token on the next physical line from the per-line
        ## checks, is rejected too.
        script_text = _SCRIPT.read_text(encoding='utf-8')
        block_match = _CASE_BODY_RE.search(script_text)
        self.assertIsNotNone(block_match, "no case..esac block found")
        block = block_match.group(0)

        self.assertNotIn(
            '\\\n', block,
            "a line continuation in the case block is not the canonical form",
        )

        residue = _ARM_RE.sub('\n', block)
        leftover = []
        for raw_line in residue.splitlines():
            line = raw_line.strip()
            if not line or line.startswith('#'):
                continue
            if _CASE_HEADER_RE.match(line) or line == 'esac':
                continue
            leftover.append(line)
        self.assertEqual(
            leftover, [],
            "non-canonical line(s) in the case block (an unrecognized arm form "
            f"or a stray statement): {leftover}",
        )

    def test_each_verb_arm_body_is_exactly_canonical(self):
        ## Each verb arm's executed body must be EXACTLY its canonical token
        ## sequence. This one comparison rejects a wrong/extra action, an extra
        ## unit (`stop tor@default ssh.service`), a stray option, a bare-PATH or
        ## non-command-first (`env=x systemctl`, `foo || systemctl`) systemctl,
        ## an inserted statement, a line continuation, and any extra invocation.
        arms = dict(_case_arms(_SCRIPT.read_text(encoding='utf-8')))
        for verb, expected_body in _EXPECTED_ARM_BODY.items():
            with self.subTest(verb=verb):
                self.assertIn(verb, arms, f"no case arm for '{verb}'")
                body = list(_executed_command_lines(arms[verb]))
                self.assertEqual(
                    body, expected_body,
                    f"'{verb}' arm body is not canonical; expected "
                    f"{expected_body}, found {body}",
                )

    def test_systemctl_appears_only_in_canonical_calls(self):
        ## Every executed line ANYWHERE that contains the literal `systemctl`
        ## must be one of the canonical calls -- so a `;`/`|`-spliced or
        ## whitespace-free `true;systemctl`, or a systemctl in the guard /
        ## reject path, is caught. (A systemctl behind runtime unescaping like
        ## `s\ystemctl`, or inside a quoted string, outside a verb arm is out of
        ## scope -- see the module docstring; inside an arm the exact-body check
        ## still catches it.)
        script_text = _SCRIPT.read_text(encoding='utf-8')
        for tokens in _executed_command_lines(script_text):
            if any('systemctl' in token for token in tokens):
                self.assertIn(
                    tokens, _CANONICAL_CALLS,
                    f"non-canonical systemctl line: {tokens}",
                )

        ## The reject arm and the missing-argument guard must still exit nonzero.
        arms = dict(_case_arms(script_text))
        self.assertIn('*', arms, "no default '*)' reject arm found")
        self.assertIn('exit 1', arms['*'])
        self.assertIn('exit 1', _pre_case(script_text))


if __name__ == '__main__':
    unittest.main()
