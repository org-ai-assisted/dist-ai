#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Regression: sandbox-update-torbrowser pre-scans argv in is_gui_enabled and
is_resume_enabled -- deciding root GUI setup and stash-resume -- BEFORE
update-torbrowser ever parses options. Those scanners must know that
--install-policy consumes a following value; otherwise the value is mis-scanned
as a top-level option: '--install-policy --input gui' would trigger
root-privileged GUI setup, and '--install-policy --resume' a stash restore, each
on a value that was never meant as that flag.

These drive the REAL scanners (source-able via the was_executed guard) with
crafted argv and assert the echoed decision. A scanner that skips
--install-policy + its value returns 'false' for the mis-scan cases and still
honors a genuine --input alongside the policy.
"""

import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import tb_updater_testlib as T  # noqa: E402

try:
    SANDBOX = T.sandbox_update_torbrowser_script()
except SystemExit as exc:
    if exc.code != 77:
        raise
    pytest.skip("sandbox-update-torbrowser not available",
                allow_module_level=True)


def _scan(func, args):
    ## Drive the REAL scanner `func` with `args` (a shell word list) and return
    ## its echoed 'true'/'false'. log -> sink; nothing else is stubbed (the
    ## scanners are pure argv walkers).
    require = (
        f'declare -f {func} >/dev/null || {{\n'
        f'   printf \'%s\\n\' "{func} not defined" >&2\n'
        f'   exit {T.DRIVE_UNUSABLE}\n'
        '}'
    )
    setup = (
        "log() { :; }\n"
        f'__run() {{ {func} {args}; }}\n'
    )
    ## Delete TB_INPUT from the child env: is_gui_enabled only assigns TB_INPUT
    ## when it sees --input, so an inherited TB_INPUT=gui would make it return
    ## 'true' with no --input at all, corrupting the GUI-decision assertions
    ## (same reason the policy tests unset anon_shared_inst_tb).
    proc = T.drive_sourced_function(
        SANDBOX, "__run", setup=setup, require=require,
        env={"TB_INPUT": None})
    assert proc.returncode != T.DRIVE_UNUSABLE, proc.stderr
    return proc.stdout.strip()


def test_policy_value_not_scanned_as_input():
    ## The token after --install-policy is its VALUE, not --input -> no GUI.
    assert _scan("is_gui_enabled", "--install-policy --input gui") == "false"


def test_policy_value_not_scanned_as_resume():
    ## Likewise the value is not scanned as --resume -> no stash restore.
    assert _scan("is_resume_enabled", "--install-policy --resume") == "false"


def test_real_input_still_honored_alongside_policy():
    ## A genuine --input after a well-formed --install-policy still enables GUI.
    assert _scan("is_gui_enabled",
                 "--install-policy closed --input gui") == "true"


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
