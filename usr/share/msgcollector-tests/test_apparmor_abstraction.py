#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
The msgcollector package must ship abstractions/msgcollector-spool granting the
client spool at its per-user location /run/user/<uid>/msgcollector.

The spool is created on demand by the msgcollector client (folder_init) under
the user-owned per-uid /run/user/<uid>. An AppArmor-confined consumer that execs
the msgcollector client (e.g. systemcheck, rix) writes the spool under its OWN
profile, so the grant is a single shared fragment the consumers include -- not a
per-profile copy that drifts. This asserts the shipped fragment grants WRITE
(rwk) on both the spool directory and its contents -- a read-only / append-only
rule leaves the client EACCES.

Scope: static text-scan (no live AppArmor kernel), the suite's model for
profile checks. It asserts the granting rules are PRESENT and well-formed; it
does NOT model AppArmor rule precedence (a later same-priority deny, an include
nested in a deny{} block or a ^hat/preamble that re-targets the rules). Modeling
that is reinventing the parser; apparmor_parser rejects or neutralizes those at
build/load, so they cannot ship silently.
"""

import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

# pylint: disable=wrong-import-position
from msgcollector_testlib import abstraction_file, read  # noqa: E402


def _rule_lines() -> list:
    """Non-comment, non-blank rule lines of the shipped abstraction."""
    return [ln.strip()
            for ln in read(abstraction_file('msgcollector-spool')).splitlines()
            if ln.strip() and not ln.strip().startswith('#')]


## Require the exact rwk grant (anchored): path-only would pass a read-only
## 'r,' or append-only 'a,' rule that cannot create/write the spool, and an
## unanchored match would pass a malformed 'rwk, GARBAGE' trailing the perms.
def test_spool_dir_granted() -> None:
    rules = _rule_lines()
    assert any(re.match(r'owner\s+/run/user/\[0-9\]\*/msgcollector/\s+rwk,\s*$', r)
               for r in rules), \
        ('abstraction does not grant rwk on the spool directory '
         '/run/user/<uid>/msgcollector/:\n%r' % (rules,))


def test_spool_contents_granted() -> None:
    rules = _rule_lines()
    assert any(re.match(r'owner\s+/run/user/\[0-9\]\*/msgcollector/\*\*\s+rwk,\s*$', r)
               for r in rules), \
        ('abstraction does not grant rwk on the spool contents '
         '/run/user/<uid>/msgcollector/**:\n%r' % (rules,))
