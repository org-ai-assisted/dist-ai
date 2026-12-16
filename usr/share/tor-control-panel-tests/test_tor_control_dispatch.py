#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Regression tests for the tcp-tor-control privileged helper's dispatch logic.

tcp-tor-control is a small, non-source-able root helper (run via privleap): a
flat case statement mapping ONE verb to a systemctl action on tor@default, and
rejecting a missing or unknown argument before any systemctl runs. The
security-relevant invariants are:
  - an invalid or missing argument NEVER reaches systemctl;
  - each verb runs EXACTLY its own `/usr/bin/systemctl ... <action> tor@default`
    -- the absolute path (not a PATH-resolved `systemctl`), a single unit, no
    extra action, no extra invocation.

The rejection paths are driven end-to-end against the REAL script (they exit
before any systemctl, so they need no root / systemd / Tor). The valid-verb ->
systemctl mapping cannot be executed here (it would drive the real tor@default)
and cannot be intercepted with a stub: the script invokes `/usr/bin/systemctl`
by ABSOLUTE PATH on purpose -- a privileged script must not resolve systemctl
through a caller-controlled PATH/env, and adding an env seam to allow a stub
would reintroduce a root privilege-escalation surface. So the mapping is
verified STRUCTURALLY over the real script text.

SCOPE (honest, by policy -- CLAUDE.md "never reinvent a parser"): the checker
handles the ONE canonical form tcp-tor-control uses -- a flat single-level
`case`, quoted verb labels, one simple unquoted command per physical line,
command word first. It deliberately does NOT reinvent bash word-splitting:
a systemctl hidden behind quotes ("/usr/bin/systemctl"), inside a string
literal, or spliced after `&&`/`|`/`;` into a compound command is OUT OF SCOPE
and would not be decomposed. That is acceptable because the script's form is
fixed and reviewed; if it ever grows a compound/quoted invocation, this checker
must be revisited (it is a regression guard for the canonical form, not a
general shell validator). What it DOES enforce catches the realistic
refactor hazards: a wrong/extra action, an extra unit, a non-absolute
`systemctl`, an extra or renamed case arm, and a duplicate label.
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
## Options a verb arm may pass to systemctl. Anything else is a refactor the
## test should notice (e.g. a stray `--root=`), not silently accept.
_ALLOWED_OPTIONS = {'--no-pager'}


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

## One case arm: a line that is `'<label>')` or `*)`, then its body up to the
## terminating `;;`. Quoted verb labels or the default star only (the canonical
## form); see the module docstring's SCOPE note.
_ARM_RE = re.compile(
    r"(?ms)^[ \t]*(?:'(?P<label>[a-z]+)'|(?P<default>\*))\)[ \t]*$"
    r"(?P<body>.*?)"
    r"^[ \t]*;;[ \t]*$"
)

## The whole `case ... esac` block, for a loose cross-check of arm count.
_CASE_BODY_RE = re.compile(r"(?ms)^[ \t]*case\b.*?^[ \t]*esac\b")

## A LOOSE arm introducer: any `<word>)` on its own line -- quoted, double
## quoted, star, or a bare word. Looser than _ARM_RE on purpose: if the loose
## scan sees MORE introducers than the strict parser recognized, an arm is
## present in a form the strict parser (and thus the mapping check) would skip.
_ARM_INTRO_RE = re.compile(
    r"(?m)^[ \t]*(?:'[^']*'|\"[^\"]*\"|\*|[A-Za-z0-9_@.:=+-]+)\)[ \t]*$"
)


def _executed_command_lines(block: str):
    """Yield token lists for EXECUTED command lines in a text block.

    Drops blank and full-line-comment lines, and strips an inline trailing
    comment (from the first token that starts with '#'). Each physical line is
    treated as one simple command with its command word first -- the canonical
    tcp-tor-control form (see the module docstring's SCOPE note).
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


def _systemctl_calls(block: str) -> list:
    """(command, options, positionals) for each systemctl invocation in COMMAND
    position in a text block.

    A line counts as a systemctl invocation when its command word is `systemctl`
    or ends with `/systemctl` -- so a bare PATH-resolved `systemctl` is DETECTED
    here and then fails the absolute-path assertion, rather than being skipped.
    `options` are tokens starting with '-', `positionals` the rest.
    """
    calls = []
    for tokens in _executed_command_lines(block):
        command = tokens[0]
        if command == 'systemctl' or command.endswith('/systemctl'):
            options = [t for t in tokens[1:] if t.startswith('-')]
            positionals = [t for t in tokens[1:] if not t.startswith('-')]
            calls.append((command, options, positionals))
    return calls


def _case_arms(script_text: str) -> list:
    """Ordered list of (label, body) for each recognized case arm; label is the
    quoted verb name or '*'. Order preserved so first-match semantics and
    duplicates stay visible to the caller."""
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


def _post_esac(script_text: str) -> str:
    ## Everything after the `esac` keyword: code here runs for every accepted
    ## verb, so a systemctl spliced in escapes the per-arm mapping.
    parts = re.split(r"(?m)^[ \t]*esac\b", script_text, maxsplit=1)
    return parts[1] if len(parts) > 1 else ''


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
        ## The arms are EXACTLY the known verbs plus the default reject arm --
        ## no extra/renamed arm sitting uninspected, no duplicate label.
        script_text = _SCRIPT.read_text(encoding='utf-8')
        arms = _case_arms(script_text)
        labels = [label for label, _ in arms]

        ## Reject duplicate labels: bash is first-match, so a duplicate arm is a
        ## bug and would also make the body lookup ambiguous.
        self.assertEqual(
            len(labels), len(set(labels)),
            f"duplicate case labels: {labels}",
        )
        ## Exactly the expected verbs plus the default arm.
        self.assertEqual(
            set(labels), set(VALID_VERB_ACTIONS) | {'*'},
            f"unexpected case arm set: {sorted(set(labels))}",
        )
        ## Cross-check: every loose arm introducer the scan sees was recognized
        ## by the strict parser, so an arm in an unrecognized form (e.g. an
        ## unquoted `start)`) cannot sit uninspected.
        case_body = _CASE_BODY_RE.search(script_text)
        self.assertIsNotNone(case_body, "no case..esac block found")
        introducers = _ARM_INTRO_RE.findall(case_body.group(0))
        self.assertEqual(
            len(introducers), len(arms),
            "a case arm is present in a form the dispatch check does not "
            f"recognize ({len(introducers)} introducers vs {len(arms)} parsed)",
        )

    def test_each_verb_runs_exactly_its_own_systemctl_action(self):
        ## Each verb's arm runs EXACTLY one invocation: `/usr/bin/systemctl`
        ## (absolute path), its action, the single unit tor@default, and only
        ## whitelisted options. Rejects a wrong/extra action, an extra unit
        ## (e.g. `stop tor@default ssh.service`), a stray option, a bare-PATH
        ## `systemctl`, and any extra invocation.
        arms = dict(_case_arms(_SCRIPT.read_text(encoding='utf-8')))
        for verb, action in VALID_VERB_ACTIONS.items():
            with self.subTest(verb=verb):
                self.assertIn(verb, arms, f"no case arm for '{verb}'")
                calls = _systemctl_calls(arms[verb])
                self.assertEqual(
                    len(calls), 1,
                    f"'{verb}' arm must run exactly one systemctl; found {calls}",
                )
                command, options, positionals = calls[0]
                self.assertEqual(
                    command, _SYSTEMCTL_ABS,
                    f"'{verb}' arm must call {_SYSTEMCTL_ABS} by absolute path, "
                    f"not {command!r}",
                )
                self.assertEqual(
                    positionals, [action, _UNIT],
                    f"'{verb}' arm must run exactly `{action} {_UNIT}`; "
                    f"found positionals {positionals}",
                )
                self.assertLessEqual(
                    set(options), _ALLOWED_OPTIONS,
                    f"'{verb}' arm passes unexpected systemctl options: "
                    f"{sorted(set(options) - _ALLOWED_OPTIONS)}",
                )

    def test_systemctl_only_inside_verb_arms(self):
        ## No systemctl anywhere a verb arm does not own it: not in the
        ## missing-argument guard, not in the `*)` reject arm, and not after
        ## `esac` (which would run for every accepted verb).
        script_text = _SCRIPT.read_text(encoding='utf-8')
        arms = dict(_case_arms(script_text))

        self.assertIn('*', arms, "no default '*)' reject arm found")
        self.assertEqual(
            _systemctl_calls(arms['*']), [],
            "default '*)' reject arm must not invoke systemctl",
        )
        self.assertIn('exit 1', arms['*'])

        pre_case = _pre_case(script_text)
        self.assertEqual(
            _systemctl_calls(pre_case), [],
            "missing-argument guard must not invoke systemctl",
        )
        self.assertIn('exit 1', pre_case)

        self.assertEqual(
            _systemctl_calls(_post_esac(script_text)), [],
            "no systemctl may run after esac",
        )


if __name__ == '__main__':
    unittest.main()
