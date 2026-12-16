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
systemctl, and that each verb runs ONLY its own action.

The rejection paths are driven end-to-end against the REAL script (they exit
before any systemctl, so they need no root / systemd / Tor). The valid-verb ->
systemctl mapping cannot be executed here (it would drive the real tor@default)
and cannot be intercepted with a stub: the script invokes `/usr/bin/systemctl`
by ABSOLUTE PATH on purpose -- a privileged script must not resolve systemctl
through a caller-controlled PATH/env, and adding an env seam to allow a stub
would reintroduce a root privilege-escalation surface. So the mapping and the
no-systemctl-on-reject invariant are verified STRUCTURALLY, per case arm, over
the real script text. This is a simple match on the flat single-level case
statement tcp-tor-control uses, honest about that scope: a nested or compound
case would need a real parser and is out of scope (revisit the extractor then).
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


def _systemctl_action_re(action: str) -> re.Pattern:
    ## A systemctl invocation carrying <action> as a word and tor@default.
    return re.compile(
        r"systemctl\b[^\n]*\b" + re.escape(action) + r"\b[^\n]*\btor@default\b"
    )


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

    def test_each_verb_maps_to_its_own_systemctl_action(self):
        ## Per-arm, not a loose whole-file match: each verb's OWN case arm must
        ## carry its systemctl action on tor@default, and must NOT carry any
        ## other verb's action -- so a dispatch whose arms all ran the same
        ## action (e.g. every arm `systemctl stop`) fails here.
        arms = _case_arms(_SCRIPT.read_text(encoding='utf-8'))
        for verb, action in VALID_VERB_ACTIONS.items():
            with self.subTest(verb=verb):
                self.assertIn(verb, arms, f"no case arm for '{verb}'")
                body = arms[verb]
                self.assertRegex(
                    body,
                    _systemctl_action_re(action),
                    f"'{verb}' arm lacks its systemctl {action} tor@default",
                )
                for other_action in set(VALID_VERB_ACTIONS.values()):
                    if other_action == action:
                        continue
                    self.assertNotRegex(
                        body,
                        _systemctl_action_re(other_action),
                        f"'{verb}' arm also runs systemctl {other_action} "
                        f"tor@default",
                    )

    def test_reject_paths_never_invoke_systemctl(self):
        ## The two reject paths -- the missing-argument guard before the case,
        ## and the `*)` default arm -- must each exit without ever calling
        ## systemctl, so a `systemctl ...; printf error; exit 1` reject cannot
        ## slip through.
        script_text = _SCRIPT.read_text(encoding='utf-8')
        arms = _case_arms(script_text)
        self.assertIn('*', arms, "no default '*)' reject arm found")
        self.assertNotIn('systemctl', arms['*'])
        self.assertIn('exit 1', arms['*'])

        pre_case = _pre_case(script_text)
        self.assertNotIn('systemctl', pre_case)
        self.assertIn('exit 1', pre_case)


if __name__ == '__main__':
    unittest.main()
