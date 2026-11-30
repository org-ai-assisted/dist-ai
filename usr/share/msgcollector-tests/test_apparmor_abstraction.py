#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
The msgcollector package must ship abstractions/msgcollector-spool granting the
client spool at its root-owned location /run/msgcollector/<uid>.

msgcollector moved the client spool off /run/user/<uid>/msgcollector to the
root-owned /run/msgcollector/<uid> (per-uid 0700 tmpfs). An AppArmor-confined
consumer that execs the msgcollector client (e.g. systemcheck, rix) writes the
spool under its OWN profile, so the grant is a single shared fragment the
consumers include -- not a per-profile copy that drifts. This asserts the
shipped fragment grants both the spool directory and its contents. Static
text-scan (no live AppArmor kernel), the suite's model for profile checks.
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


def test_spool_dir_granted() -> None:
    rules = _rule_lines()
    assert any(re.match(r'owner\s+/run/msgcollector/\[0-9\]\*/\s', r)
               for r in rules), \
        ('abstraction does not grant the spool directory '
         '/run/msgcollector/<uid>/:\n%r' % (rules,))


def test_spool_contents_granted() -> None:
    rules = _rule_lines()
    assert any(re.match(r'owner\s+/run/msgcollector/\[0-9\]\*/\*\*\s', r)
               for r in rules), \
        ('abstraction does not grant the spool contents '
         '/run/msgcollector/<uid>/**:\n%r' % (rules,))
