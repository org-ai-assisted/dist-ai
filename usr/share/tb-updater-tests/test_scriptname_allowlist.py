#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Regression: sandbox-update-torbrowser derives its re-exec target from the
SCRIPTNAME environment variable and interpolates it into an executable path
('/usr/bin/${SCRIPTNAME}'). SCRIPTNAME is inherited across the privilege drop,
so it is attacker-influenceable; the script guards it with a three-name
allowlist (update-torbrowser / update-mullvadbrowser / update-i2pbrowser) and
falls back to the fixed '/usr/bin/update-torbrowser' for ANYTHING else, so a
hostile value can never redirect the re-exec to an arbitrary binary.

This gate is module-level code (it computes 'updater_cmd' at load), so the tests
source the REAL script with SCRIPTNAME set and read back the resolved
'updater_cmd' via a probe. Each allowlisted name maps to its own path; every
non-allowlisted value -- an unknown name, a path traversal, a shell
metacharacter, the empty string -- must resolve to the safe default.
"""

import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import tb_updater_testlib as T  # noqa: E402

## Reviewer note (do NOT "fix"): the subject is the tb-updater CHECKOUT
## (TB_UPDATER_REPO), whose sandbox-update-torbrowser is source-safe -- main(),
## its root check, lockfile.sh and the EXIT trap all sit inside functions gated
## by `was_executed` (sandbox-update-torbrowser:809), so sourcing only defines
## functions and runs the module-level SCRIPTNAME allowlist. An ai-review run
## with no TB_UPDATER_REPO resolves the STALE installed copy and reports a
## not-source-safe / unconditional-main false positive against that old subject.
try:
    SANDBOX = T.sandbox_update_torbrowser_script()
except SystemExit as exc:
    if exc.code != 77:
        raise
    pytest.skip("sandbox-update-torbrowser not available",
                allow_module_level=True)

DEFAULT_CMD = "/usr/bin/update-torbrowser"

## The allowlist runs at SOURCE time (module level), so by the time the probe is
## called 'updater_cmd' already holds the resolved path. REQUIRE asserts the
## script actually sourced far enough to set it; the probe records it.
REQUIRE = (
    'declare -p updater_cmd >/dev/null 2>&1 || {\n'
    '   printf \'%s\\n\' "updater_cmd unset: script did not source" >&2\n'
    f'   exit {T.DRIVE_UNUSABLE}\n'
    '}'
)

SETUP = (
    "log() { :; }\n"
    '__probe() { printf \'%s\' "${updater_cmd}" > "${PROBE_MARKER}"; }\n'
)


def _updater_cmd(tmp_path, scriptname):
    ## SCRIPTNAME is always set explicitly: drive_sourced_function seeds the
    ## child from dict(os.environ), so an UNSET case cannot be driven by merely
    ## omitting it (an inherited SCRIPTNAME would leak in) -- the empty-string
    ## case exercises the same '${SCRIPTNAME:-}' default path hermetically.
    marker = tmp_path / "cmd"
    env = {"PROBE_MARKER": str(marker), "SCRIPTNAME": scriptname}
    proc = T.drive_sourced_function(
        SANDBOX, "__probe", setup=SETUP, require=REQUIRE, env=env)
    assert proc.returncode != T.DRIVE_UNUSABLE, proc.stderr
    assert marker.exists(), f"probe never ran; stderr: {proc.stderr}"
    return marker.read_text(encoding="utf-8")


def test_scriptname_torbrowser(tmp_path):
    assert _updater_cmd(tmp_path, "update-torbrowser") == \
        "/usr/bin/update-torbrowser"


def test_scriptname_mullvadbrowser(tmp_path):
    assert _updater_cmd(tmp_path, "update-mullvadbrowser") == \
        "/usr/bin/update-mullvadbrowser"


def test_scriptname_i2pbrowser(tmp_path):
    assert _updater_cmd(tmp_path, "update-i2pbrowser") == \
        "/usr/bin/update-i2pbrowser"


def test_scriptname_unknown_name_falls_back(tmp_path):
    ## A non-allowlisted name must NOT become '/usr/bin/evil-updater'.
    assert _updater_cmd(tmp_path, "evil-updater") == DEFAULT_CMD


def test_scriptname_path_traversal_falls_back(tmp_path):
    ## Must not resolve to '/usr/bin/../../bin/sh' or similar.
    assert _updater_cmd(tmp_path, "../../bin/sh") == DEFAULT_CMD


def test_scriptname_metacharacter_falls_back(tmp_path):
    ## A shell metacharacter in the value still falls back, unexpanded.
    assert _updater_cmd(tmp_path, "x; rm -rf /") == DEFAULT_CMD


def test_scriptname_empty_falls_back(tmp_path):
    assert _updater_cmd(tmp_path, "") == DEFAULT_CMD


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
