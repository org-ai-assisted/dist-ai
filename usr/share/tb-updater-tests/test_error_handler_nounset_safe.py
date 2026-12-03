#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Regression: update-torbrowser's ERR trap handler tb_error_handler references
tb_documentation_base_url_clearnet, tb_wiki and TITLE, but those are assigned
only inside tb_preparation(), which runs AFTER several early functions
(sysmaint_check, tb_sanity_tests, tb_config_folder_parser, tb_parse_cmd_options).
An error raised by any of those fires the trap while the three vars are still
unset, so under `set -u` the handler aborts on the first one -- masking the real
error and taking down every invocation (the tb-updater e2e suite saw all 15
scenarios die this way).

The script pre-initializes the other handler-referenced globals (output_opts,
progressbaridx) at module level for exactly this reason; these three were
missed. They are now pre-initialized with the `${VAR:-}` form so a wrapper's
exported value (update-mullvadbrowser / update-i2pbrowser) survives.

This sources the REAL script and invokes tb_error_handler directly under
nounset, WITHOUT assigning the three vars (mirroring an early trap fire). On the
pre-fix script the vars are unset after sourcing and the handler aborts with
"unbound variable"; with the pre-init present the handler runs to completion.

tb_error_handler also calls the REAL output_gui, whose gui branch expands
${IDENTIFIER} -- likewise assigned only in tb_preparation. The first two tests
stub output_gui, so they do NOT cover that reference; the third drives the real
output_gui (msgcollector binary stubbed) to catch an unbound IDENTIFIER there.
"""

import os
import shutil
import sys
import tempfile

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import tb_updater_testlib as T  # noqa: E402

## Handler-referenced globals the script pre-initializes (the fix). A child that
## INHERITS any of these from the runner would bind it by inheritance, so the
## nounset / IDENTIFIER assertions below would pass VACUOUSLY -- proving nothing
## about the script's own pre-init. Deleting them from the child env (None sentinel)
## forces the sourced script to be the ONLY thing that can bind them.
_HANDLER_GLOBALS = (
    "TITLE", "tb_wiki", "tb_documentation_base_url_clearnet",
    "IDENTIFIER", "output_opts", "progressbaridx",
)
_CLEAR_HANDLER_GLOBALS = {_name: None for _name in _HANDLER_GLOBALS}

try:
    SCRIPT = T.update_torbrowser_script()
except SystemExit as exc:
    if exc.code != 77:
        raise
    pytest.skip("update-torbrowser not available", allow_module_level=True)

## Stub the externals the handler calls (filesystem append, GUI/CLI output, the
## exit wrapper) so it stays in-process and silent on stdout except the echoed
## message, then re-enable nounset so an unset handler reference aborts loudly.
## The three vars are deliberately NOT assigned here: sourcing alone must leave
## them bound (the fix) for the handler to survive.
SETUP = (
    'append() { :; }\n'
    'output_gui() { printf \'%s\\n\' "$*"; }\n'
    'tb_exit_function() { return 0; }\n'
    'tb_user_home="$(mktemp -d)"\n'
    'set -o nounset\n'
)


def test_error_handler_nounset_safe():
    proc = T.drive_sourced_function(
        SCRIPT, "tb_error_handler", setup=SETUP, env=_CLEAR_HANDLER_GLOBALS)
    combined = proc.stdout + proc.stderr
    assert "unbound variable" not in combined, (
        "tb_error_handler hit an unbound variable under nounset "
        "(a handler-referenced global is not pre-initialized):\n" + combined
    )
    ## Positive signal: the handler built and emitted its bug-report message,
    ## proving it ran past the previously-aborting MSG assignment.
    assert "script bug" in combined, (
        "tb_error_handler produced no bug-report message:\n" + combined
    )


## The pre-init uses the ${VAR:-} form, not VAR="", specifically so a WRAPPER
## (update-mullvadbrowser / update-i2pbrowser) that exports these before sourcing
## keeps its values. A plain VAR="" pre-init would satisfy the nounset test above
## while silently wiping the wrapper's export, so the handler would emit an empty
## title and a bare /wiki/ URL. These are exported into the child env BEFORE the
## source runs, mirroring how a wrapper sets them.
WRAPPER_ENV = {
    "TITLE": "Mullvad Browser Downloader",
    "tb_wiki": "Mullvad_Browser",
    "tb_documentation_base_url_clearnet": "https://www.example.test",
}


def test_error_handler_preserves_wrapper_exports():
    proc = T.drive_sourced_function(
        SCRIPT, "tb_error_handler", setup=SETUP, env=WRAPPER_ENV)
    combined = proc.stdout + proc.stderr
    ## The ${VAR:-} pre-init must have kept the wrapper's values, so the handler's
    ## title and the wiki URL it builds carry them (a VAR="" pre-init would blank
    ## both while still passing test_error_handler_nounset_safe).
    assert "Mullvad Browser Downloader" in combined, (
        "wrapper-exported TITLE did not survive the ${VAR:-} pre-init:\n"
        + combined
    )
    assert "https://www.example.test/wiki/Mullvad_Browser" in combined, (
        "wrapper-exported tb_wiki / tb_documentation_base_url_clearnet did not "
        "survive the ${VAR:-} pre-init:\n" + combined
    )


## The gui branch of output_gui runs `msgcollector --identifier "${IDENTIFIER}"`;
## IDENTIFIER is assigned only in tb_preparation, so an early trap fire reaches it
## unset. The two tests above STUB output_gui, so only this one -- driving the REAL
## output_gui with the msgcollector binary stubbed via MSGCOLLECTOR_PATH -- covers
## that reference. SETUP deliberately leaves IDENTIFIER unset and does NOT stub
## output_gui; sourcing alone must leave IDENTIFIER bound (the fix).
REAL_GUI_SETUP = (
    'append() { :; }\n'
    'tb_exit_function() { return 0; }\n'
    'tb_user_home="$(mktemp -d)"\n'
    'set -o nounset\n'
)

## Refuse an output_gui that no longer reaches the msgcollector --identifier call
## via MSGCOLLECTOR_PATH: the stub tree below only isolates msgcollector if the real
## output_gui routes through it, and the IDENTIFIER-unbound canary only bites on that
## exact branch. A changed/older output_gui would otherwise drive the REAL binary (or
## skip --identifier) and the test would pass vacuously -> DRIVE_UNUSABLE instead.
REQUIRE_OUTPUT_GUI = (
    'declare -f output_gui | grep --quiet --fixed-strings MSGCOLLECTOR_PATH || {\n'
    '   printf \'%s\\n\' "output_gui no longer routes via MSGCOLLECTOR_PATH" >&2\n'
    f'   exit {T.DRIVE_UNUSABLE}\n'
    '}\n'
    'declare -f output_gui | grep --quiet --fixed-strings -- --identifier || {\n'
    '   printf \'%s\\n\' "output_gui no longer passes --identifier" >&2\n'
    f'   exit {T.DRIVE_UNUSABLE}\n'
    '}'
)


def _msgcollector_stub_dir():
    base = tempfile.mkdtemp()
    libexec = os.path.join(base, "usr", "libexec", "msgcollector")
    os.makedirs(libexec)
    stub = os.path.join(libexec, "msgcollector")
    with open(stub, "w", encoding="ascii") as handle:
        handle.write("#!/bin/bash\nprintf '%s\\n' \"$*\"\nexit 0\n")
    ## 0o700: the stub is exec'd by the SAME user that drives the handler; owner-exec
    ## suffices and avoids a world-exec bit (Bandit/CodeQL B103) on a test artifact.
    os.chmod(stub, 0o700)
    return base


def test_error_handler_real_output_gui_identifier_bound():
    stub_dir = _msgcollector_stub_dir()
    try:
        ## TB_USE_MSGCOLLECTOR=None deletes any inherited value: output_gui takes the
        ## CLI branch (which never references IDENTIFIER) when it is "false", so an
        ## ambient "false" would route around the very reference under test and the
        ## canary would pass vacuously. Cleared, output_gui defaults it to "" and
        ## reaches the msgcollector --identifier branch deterministically.
        proc = T.drive_sourced_function(
            SCRIPT, "tb_error_handler", setup=REAL_GUI_SETUP,
            require=REQUIRE_OUTPUT_GUI,
            env={**_CLEAR_HANDLER_GLOBALS,
                 "TB_USE_MSGCOLLECTOR": None,
                 "MSGCOLLECTOR_PATH": stub_dir})
        assert proc.returncode != T.DRIVE_UNUSABLE, (
            "output_gui no longer routes msgcollector --identifier via "
            "MSGCOLLECTOR_PATH:\n" + proc.stderr
        )
        combined = proc.stdout + proc.stderr
        assert "unbound variable" not in combined, (
            "the REAL output_gui hit an unbound variable under nounset "
            "(IDENTIFIER or another output_gui global is not pre-initialized):\n"
            + combined
        )
        ## Positive signal: the stubbed msgcollector ran with the handler's
        ## --identifier flag, proving output_gui expanded ${IDENTIFIER} and
        ## reached the external call rather than aborting before it.
        assert "--identifier" in combined, (
            "output_gui did not reach the msgcollector --identifier call:\n"
            + combined
        )
    finally:
        shutil.rmtree(stub_dir, ignore_errors=True)
