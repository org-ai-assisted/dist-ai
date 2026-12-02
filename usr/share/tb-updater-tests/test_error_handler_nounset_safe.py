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
"""

import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import tb_updater_testlib as T  # noqa: E402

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
    proc = T.drive_sourced_function(SCRIPT, "tb_error_handler", setup=SETUP)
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
