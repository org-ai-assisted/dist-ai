#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Fail closed: assert each module RESOLVES FROM the given checkout, not the
installed/ambient copy.

Uses importlib.util.find_spec -- python's OWN resolver over the live sys.path /
PYTHONPATH -- so it is immune to the path-shape tricks a bash `-d` test must each
special-case and still misses one at a time (a trailing slash, a symlink, a PEP
420 namespace fallthrough on a missing __init__.py). It checks the REALIZED
resolution, never the path text, via two realpath'd bounds:

  * the module must NOT resolve under the system /usr/lib/python3/dist-packages
    (it then fell through to the installed copy -- the false-green this guards;
    this also rejects a root of '/' and a checkout dist-packages symlinked into
    the install tree), and
  * it MUST resolve under <checkout_root>/usr/lib/python3/dist-packages.

has_location rejects a built-in / frozen / namespace spec (origin is a sentinel
or None, not a file).

Usage: check-module-origin.py <checkout_root> <module> [<module> ...]

MUST run under the SAME path hygiene as the pytest it guards (the runners export
PYTHONSAFEPATH=1 and invoke `python3 -s -m pytest`), so the sys.path this inspects
is the one the tests import from -- no CWD prepend, no user site. Checks the
top-level package (find_spec is side-effect-free for it); a single submodule FILE
deliberately symlinked into the install tree is out of scope. Exit 1 (FATAL) on
any mismatch.
"""

import importlib.util
import os
import sys

SYSTEM_DIST_PACKAGES = os.path.realpath("/usr/lib/python3/dist-packages")


def main():
    ## Fail closed on misuse -- never fall through to a vacuous pass:
    ##   - no module args: the per-module loop runs zero times and rc stays 0, so
    ##     the gate passes having checked NOTHING (the silent fail-open this guards);
    ##   - no args at all: sys.argv[1] would IndexError;
    ##   - empty / relative root: os.path.join resolves it against CWD, binding the
    ##     check to wherever the suite runs instead of the checkout.
    if len(sys.argv) < 3:
        sys.stderr.write(
            "FATAL: usage: check-module-origin.py <checkout_root> <module> "
            "[<module> ...] -- need an absolute root and at least one module\n")
        sys.exit(2)
    root = sys.argv[1]
    modules = sys.argv[2:]
    if not os.path.isabs(root):
        sys.stderr.write(
            "FATAL: <checkout_root> must be a non-empty absolute path, got %r\n"
            % (root,))
        sys.exit(2)
    want = os.path.realpath(
        os.path.join(root, "usr", "lib", "python3", "dist-packages"))

    rc = 0
    for module in modules:
        try:
            spec = importlib.util.find_spec(module)
        except (ImportError, ValueError):
            spec = None
        origin = spec.origin if (spec and spec.has_location and spec.origin) \
            else None
        resolved = os.path.realpath(origin) if origin else None
        if resolved is None:
            sys.stderr.write(
                "FATAL: module %r has no file location (missing, namespace, or "
                "built-in) -- not resolvable from the checkout\n" % (module,))
            rc = 1
            continue
        if resolved == SYSTEM_DIST_PACKAGES \
                or resolved.startswith(SYSTEM_DIST_PACKAGES + os.sep):
            sys.stderr.write(
                "FATAL: module %r resolves to the installed copy %r, not the "
                "checkout -- the suite would silently test the install tree\n"
                % (module, origin))
            rc = 1
            continue
        if not resolved.startswith(want + os.sep):
            sys.stderr.write(
                "FATAL: module %r resolves to %r, not under the checkout %r\n"
                % (module, origin, want))
            rc = 1
    sys.exit(rc)


if __name__ == "__main__":
    main()
