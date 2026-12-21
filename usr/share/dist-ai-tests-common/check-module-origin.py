#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Fail closed: assert each module RESOLVES FROM the given checkout, not the
installed/ambient copy.

Uses importlib.util.find_spec -- python's OWN resolver over the live sys.path /
PYTHONPATH -- so it is immune to the path-shape tricks a bash `-d` test must each
special-case and still misses one at a time: a trailing slash collapsing `/` to
the system dist-packages, a symlink, a PEP 420 namespace fallthrough when a
checkout dir lacks __init__.py (a regular installed package later on sys.path then
wins), or a ':' in the path splitting PYTHONPATH. It checks the REALIZED
resolution, never the path text.

Usage: check-module-origin.py <checkout_root> <module> [<module> ...]

  Every <module> must resolve to a file under
  <checkout_root>/usr/lib/python3/dist-packages. Exit 1 (FATAL) on any mismatch,
  and also if that directory IS the system dist-packages (e.g. <checkout_root> is
  '/'): a checkout root pointing at the install tree means the suite would silently
  test the installed copy, the exact false-green this guards. Run it AFTER the
  runner has exported the final PYTHONPATH.
"""

import importlib.util
import os
import sys

SYSTEM_DIST_PACKAGES = os.path.realpath("/usr/lib/python3/dist-packages")


def main():
    root = sys.argv[1]
    modules = sys.argv[2:]
    want = os.path.realpath(
        os.path.join(root, "usr", "lib", "python3", "dist-packages"))

    if want == SYSTEM_DIST_PACKAGES:
        sys.stderr.write(
            "FATAL: checkout root %r resolves to the system dist-packages %r; "
            "pass a real checkout, not '/' or the install tree\n"
            % (root, SYSTEM_DIST_PACKAGES))
        sys.exit(1)

    rc = 0
    for module in modules:
        try:
            spec = importlib.util.find_spec(module)
        except (ImportError, ValueError):
            spec = None
        origin = spec.origin if spec and spec.origin else None
        resolved = os.path.realpath(origin) if origin else None
        if resolved is None or not resolved.startswith(want + os.sep):
            sys.stderr.write(
                "FATAL: module %r resolves to %r, not the checkout %r -- a "
                "wrong/partial checkout, or it fell through to the installed "
                "copy\n" % (module, origin, want))
            rc = 1
    sys.exit(rc)


if __name__ == "__main__":
    main()
