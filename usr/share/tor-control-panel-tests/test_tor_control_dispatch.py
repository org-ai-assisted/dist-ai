#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Regression tests for the tcp-tor-control privileged helper's dispatch logic.

tcp-tor-control is a small non-source-able script: a case statement that maps a
single verb to a systemctl action on tor@default, rejecting a missing or unknown
argument before any systemctl runs. The security-relevant invariant is that an
invalid or missing argument NEVER reaches systemctl.

The rejection paths are driven end-to-end against the REAL script (they exit
before any systemctl call, so they need no root / systemd / Tor). The valid-verb
-> systemctl mapping cannot be executed here (it would hit the real
tor@default), so it is checked by a literal match on the script's case arms (a
simple presence check, not a parse).
"""

import os
import re
import subprocess
import unittest
from pathlib import Path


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

    def test_each_verb_maps_to_systemctl_action(self):
        ## The valid verbs would drive the real tor@default if executed, so the
        ## mapping is verified by a literal match on the script text: each verb's
        ## case arm must carry the exact systemctl action on tor@default.
        script_text = _SCRIPT.read_text(encoding='utf-8')
        for verb in ('reload', 'restart', 'stop', 'status'):
            with self.subTest(verb=verb):
                self.assertRegex(
                    script_text,
                    re.compile(
                        r'systemctl\b.*\b'
                        + re.escape(verb)
                        + r'\b\s+tor@default\b'
                    ),
                    f"no systemctl {verb} tor@default mapping found",
                )


if __name__ == '__main__':
    unittest.main()
