#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
sandbox-update-torbrowser pre-scans argv in is_gui_enabled and
is_resume_enabled -- deciding root GUI setup and stash-resume -- BEFORE
update-torbrowser parses options. A well-formed --fail-mode must not change
either decision. A malformed one is rejected by update-torbrowser's parser
(test_install_policy.py), not by these scanners.

These drive the REAL scanners (source-able via the was_executed guard) with
crafted argv and assert the echoed decision.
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


@pytest.mark.parametrize("mode", ["closed", "open"])
@pytest.mark.parametrize("func", ["is_gui_enabled", "is_resume_enabled"])
def test_fail_mode_alone_enables_nothing(func, mode):
    assert _scan(func, f"--postinst --fail-mode {mode}") == "false"


def test_real_resume_still_honored_alongside_policy():
    assert _scan("is_resume_enabled", "--fail-mode closed --resume") == "true"


def test_real_input_still_honored_alongside_policy():
    ## A genuine --input after a well-formed --fail-mode still enables GUI.
    assert _scan("is_gui_enabled",
                 "--fail-mode closed --input gui") == "true"


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
