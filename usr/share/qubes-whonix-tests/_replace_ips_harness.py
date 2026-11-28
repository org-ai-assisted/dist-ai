#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Shared loader for the qubes-whonix replace-ips tests.

Loads the REAL script from the checkout (resolved via QUBES_WHONIX_REPO, else
installed) as a module. The script detects gateway/workstation by probing
host-only paths and sys.exit()s otherwise, so one os.path.exists branch is
forced true while the real module body is exec'd -- no copy, no reimplementation.
"""

import os
import types
import importlib.util
from importlib.machinery import SourceFileLoader


def resolve_subject() -> str:
    repo = os.environ.get("QUBES_WHONIX_REPO", "")
    if repo:
        return os.path.join(repo, "usr/lib/qubes-whonix/replace-ips")
    return "/usr/lib/qubes-whonix/replace-ips"


def load_module(path: str) -> types.ModuleType:
    ## SourceFileLoader (not exec()) loads the real extensionless script as a
    ## module -- an approved loader, so no bandit B102 suppression is needed.
    loader = SourceFileLoader("replace_ips_under_test", path)
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    real_exists = os.path.exists

    def fake_exists(probe: str) -> bool:
        ## Force the Whonix-Gateway detection branch so the module-level
        ## SEARCH_AND_REPLACE_FILE_LIST is assigned instead of sys.exit(1).
        if probe == "/usr/share/anon-gw-base-files/gateway":
            return True
        return real_exists(probe)

    os.path.exists = fake_exists
    try:
        loader.exec_module(module)
    finally:
        os.path.exists = real_exists
    return module
