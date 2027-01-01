#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Shared by the onion-grater suites: locate and import the onion-grater under test.
"""

import importlib.machinery
import importlib.util
import os
import sys

INSTALLED_ROOT = "/"
CHECKOUT_ROOT = "/home/user/derivative-maker/packages/whonix/onion-grater"


def resolve_onion_grater():
    """Return the onion-grater script and the example profile folder:
    ONION_GRATER_REPO override, else the installed package, else a checkout."""
    root = os.environ.get("ONION_GRATER_REPO")
    if not root:
        root = INSTALLED_ROOT
        if not os.path.exists(os.path.join(root, "usr/lib/onion-grater")):
            root = CHECKOUT_ROOT
    return (os.path.join(root, "usr/lib/onion-grater"),
            os.path.join(root, "usr/share/doc/onion-grater-merger/examples"))


def load_onion_grater():
    """Import onion-grater, which has no .py suffix."""
    return load_script("onion_grater", resolve_onion_grater()[0])


def load_merger():
    """Import onion-grater-merger of the same tree."""
    return load_script("onion_grater_merger",
                       resolve_onion_grater()[0] + "-merger")


def load_script(name, path):
    """Import a Python script that has no .py suffix."""
    # Without its merger, onion-grater is broken, not absent: no skip.
    module_path = resolve_onion_grater()[0]
    if not os.path.isfile(module_path):
        if os.environ.get("ONION_GRATER_REPO"):
            sys.exit(f"FATAL: ONION_GRATER_REPO is set, but {module_path} is missing")
        # Exit 77 -> "skipped" in the automake/TAP convention the runner uses.
        print("SKIP: onion-grater module not found at " + module_path)
        print("      set ONION_GRATER_REPO to an onion-grater checkout.")
        ## style-ok: allow-skip: onion-grater is optional without ONION_GRATER_REPO
        sys.exit(77)
    loader = importlib.machinery.SourceFileLoader(name, path)
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module
