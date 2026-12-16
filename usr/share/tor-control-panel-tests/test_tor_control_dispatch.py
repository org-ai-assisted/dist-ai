#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Regression tests for the tcp-tor-control privileged helper's dispatch logic.

tcp-tor-control is a small, non-source-able root helper (run via privleap): a
flat case statement mapping ONE verb to a systemctl action on tor@default, and
rejecting a missing or unknown argument before any systemctl runs. The
security-relevant invariant is that an invalid or missing argument NEVER reaches
systemctl, and that each verb runs ONLY its own systemctl action on tor@default.

The rejection paths are driven end-to-end against the REAL script (they exit
before any systemctl, so they need no root / systemd / Tor). The valid-verb ->
systemctl mapping cannot be executed here (it would drive the real tor@default)
and cannot be intercepted with a stub: the script invokes `/usr/bin/systemctl`
by ABSOLUTE PATH on purpose -- a privileged script must not resolve systemctl
through a caller-controlled PATH/env, and adding an env seam to allow a stub
would reintroduce a root privilege-escalation surface.

So the mapping is verified STRUCTURALLY, over the real script text, by
enumerating the ACTUAL executed systemctl invocations as (action, unit) tuples
-- not by matching action substrings, which a commented-out line, a wrong unit,
an extra invocation, or a command after `esac` would all satisfy. The script is
the flat single-level case statement tcp-tor-control uses; the extractor is
honest about that scope: a nested/compound case or a systemctl call spliced into
a compound command would need a real parser and is out of scope (revisit then).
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
## terminating `;;`. Flat single-level case only (see module docstring).
_ARM_RE = re.compile(
    r"(?ms)^[ \t]*(?:'(?P<label>[a-z]+)'|(?P<default>\*))\)[ \t]*$"
    r"(?P<body>.*?)"
    r"^[ \t]*;;[ \t]*$"
)


def _executed_systemctl_calls(block: str) -> list:
    """(action, unit) for each EXECUTED systemctl invocation in a text block.

    Skips blank and full-line-comment lines (a commented-out command never
    counts as executed). For each remaining line that runs systemctl, the first
    non-option token after `systemctl` is the action and the next is the unit
    (None if absent). Honest scope: one simple invocation per line, as the flat
    tcp-tor-control uses -- not a general shell parser.
    """
    calls = []
    for raw_line in block.splitlines():
        line = raw_line.strip()
        if not line or line.startswith('#'):
            continue
        tokens = line.split()
        index = None
        for position, token in enumerate(tokens):
            if token == 'systemctl' or token.endswith('/systemctl'):
                index = position
                break
        if index is None:
            continue
        positional = [t for t in tokens[index + 1:] if not t.startswith('-')]
        action = positional[0] if positional else None
        unit = positional[1] if len(positional) > 1 else None
        calls.append((action, unit))
    return calls


def _case_arms(script_text: str) -> dict:
    arms = {}
    for match in _ARM_RE.finditer(script_text):
        label = match.group('label')
        if label is None:
            label = '*'
        arms[label] = match.group('body')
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

    def test_each_verb_runs_exactly_its_own_systemctl_action(self):
        ## Each verb's OWN arm must run EXACTLY one systemctl invocation: its
        ## action on tor@default, nothing else. Enumerating the actual executed
        ## (action, unit) tuples rejects a commented-out action (0 calls), a
        ## wrong action, a wrong unit (e.g. `stop ssh`), and an extra invocation
        ## (e.g. an added `start tor@default`).
        arms = _case_arms(_SCRIPT.read_text(encoding='utf-8'))
        for verb, action in VALID_VERB_ACTIONS.items():
            with self.subTest(verb=verb):
                self.assertIn(verb, arms, f"no case arm for '{verb}'")
                calls = _executed_systemctl_calls(arms[verb])
                self.assertEqual(
                    calls,
                    [(action, _UNIT)],
                    f"'{verb}' arm must run exactly systemctl {action} "
                    f"{_UNIT}; found {calls}",
                )

    def test_systemctl_only_inside_verb_arms(self):
        ## No systemctl anywhere a verb arm does not own it: not in the
        ## missing-argument guard, not in the `*)` reject arm, and not after
        ## `esac` (which would run for every accepted verb). Covers both reject
        ## paths and the fall-through region.
        script_text = _SCRIPT.read_text(encoding='utf-8')
        arms = _case_arms(script_text)

        self.assertIn('*', arms, "no default '*)' reject arm found")
        self.assertEqual(
            _executed_systemctl_calls(arms['*']), [],
            "default '*)' reject arm must not invoke systemctl",
        )
        self.assertIn('exit 1', arms['*'])

        pre_case = _pre_case(script_text)
        self.assertEqual(
            _executed_systemctl_calls(pre_case), [],
            "missing-argument guard must not invoke systemctl",
        )
        self.assertIn('exit 1', pre_case)

        self.assertEqual(
            _executed_systemctl_calls(_post_esac(script_text)), [],
            "no systemctl may run after esac",
        )


if __name__ == '__main__':
    unittest.main()
