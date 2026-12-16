#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
update-torbrowser's --install-policy option carries the Tor Browser install
policy (closed|open|none) as an ARGUMENT rather than via the environment.

Why it must be an argument: update-torbrowser --postinst drops privileges by
re-executing itself under 'setpriv --reset-env' (via sandbox-update-torbrowser).
--reset-env strips the environment -- so anon_shared_inst_tb passed only via the
env vanishes in the privilege-dropped download, the policy defaults to 'open',
and 'closed' silently FAILS OPEN (a failed download does not abort the build).
argv survives setpriv, so the policy carried as --install-policy reaches the
inner process and 'closed' fails closed as intended. (That setpriv keeps argv
while clearing the env is asserted in test_setpriv_tb_updater.py.)

These drive the REAL update-torbrowser (source-able via its was_executed guard):
tb_parse_cmd_options parses the flag and tb_exit_function enforces the policy.
The parse runs after tb_config_folder_parser and before the fail-open default,
so an explicit flag wins over conf.d and over the env.
"""

import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import tb_updater_testlib as T  # noqa: E402

try:
    UPDATE_TB = T.update_torbrowser_script()
except SystemExit as exc:
    if exc.code != 77:
        raise
    pytest.skip("update-torbrowser not available", allow_module_level=True)

## Fail DRIVE_UNUSABLE (not a wrong-path run) on an older script lacking either
## hook the tests depend on.
REQUIRE = (
    'declare -f tb_parse_cmd_options >/dev/null '
    '&& declare -f tb_exit_function >/dev/null || {\n'
    '   printf \'%s\\n\' "parse/exit hooks missing" >&2\n'
    f'   exit {T.DRIVE_UNUSABLE}\n'
    '}'
)

## log -> sink; tb_print_help -> sink so --help paths cannot spew. The real
## tb_parse_cmd_options / tb_exit_function are exercised unchanged.
SETUP_COMMON = (
    "log() { :; }\n"
    "tb_print_help() { :; }\n"
)


def _drive(run_body, env=None):
    setup = SETUP_COMMON + "__run() { " + run_body + "; }\n"
    return T.drive_sourced_function(
        UPDATE_TB, "__run", setup=setup, require=REQUIRE, env=env)


def test_flag_sets_policy():
    ## The flag sets anon_shared_inst_tb; canary -- an older script without the
    ## option errors out ("Unknown option") and never prints POLICY=closed.
    proc = _drive(
        'tb_parse_cmd_options --install-policy closed; '
        'printf "POLICY=%s\\n" "${anon_shared_inst_tb:-UNSET}"',
        env={"anon_shared_inst_tb": None})
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "POLICY=closed" in proc.stdout, proc.stdout + proc.stderr


def test_flag_overrides_env():
    ## Parsed after the env is read, so an explicit flag wins. (In the real
    ## privilege-dropped run the env is already gone; this pins the precedence.)
    proc = _drive(
        'tb_parse_cmd_options --install-policy closed; '
        'printf "POLICY=%s\\n" "${anon_shared_inst_tb:-UNSET}"',
        env={"anon_shared_inst_tb": "open"})
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "POLICY=closed" in proc.stdout, proc.stdout + proc.stderr


def test_closed_fails_closed():
    ## closed + a failure (exit_code 1) must abort: non-zero exit. With the env
    ## cleared, the policy can ONLY have come from the flag.
    proc = _drive(
        'tb_parse_cmd_options --postinst --install-policy closed; '
        'tb_exit_function 1',
        env={"anon_shared_inst_tb": None})
    assert proc.returncode != 0, (
        "closed did not fail closed:\n" + proc.stdout + proc.stderr)


def test_open_fails_open():
    ## open + a failure must fail OPEN: exit 0. Canary -- an older script errors
    ## on the unknown option (non-zero) instead.
    proc = _drive(
        'tb_parse_cmd_options --postinst --install-policy open; '
        'tb_exit_function 1',
        env={"anon_shared_inst_tb": None})
    assert proc.returncode == 0, (
        "open did not fail open:\n" + proc.stdout + proc.stderr)


def test_rejects_bad_value():
    ## Only closed|open|none are accepted; anything else aborts and never binds
    ## the garbage value.
    proc = _drive(
        'tb_parse_cmd_options --install-policy bogus; '
        'printf "POLICY=%s\\n" "${anon_shared_inst_tb:-UNSET}"',
        env={"anon_shared_inst_tb": None})
    assert proc.returncode != 0, proc.stdout + proc.stderr
    assert "POLICY=bogus" not in proc.stdout, proc.stdout + proc.stderr


def test_rejects_missing_value():
    ## A bare --install-policy with no value aborts rather than consuming the
    ## next token or binding an empty policy.
    proc = _drive(
        'tb_parse_cmd_options --install-policy; '
        'printf "POLICY=%s\\n" "${anon_shared_inst_tb:-UNSET}"',
        env={"anon_shared_inst_tb": None})
    assert proc.returncode != 0, proc.stdout + proc.stderr


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-v"]))
