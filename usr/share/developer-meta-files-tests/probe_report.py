#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""The result reporter of the *_probe.py files in this directory: one line per check, then
the '<probe>: N pass, N fail, 0 skip' summary."""

import os
import sys

_counts = {"pass": 0, "fail": 0}


def check(name, passed, detail=""):
    """Record one check. DETAIL (got / want) is appended to its line."""
    _counts["pass" if passed else "fail"] += 1
    print("%s: %s%s" % ("PASS" if passed else "FAIL", name, " -- " + detail if detail else ""))


def finish():
    """Print the summary and return the exit status. A probe that ran no check fails."""
    print("")
    print("%s: %d pass, %d fail, 0 skip" % (
        os.path.basename(sys.argv[0]), _counts["pass"], _counts["fail"]))
    return 1 if _counts["fail"] or not _counts["pass"] else 0
