#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
setpriv-tb-updater is the PRIVILEGE-DROP BOUNDARY: sandbox-update-torbrowser runs
update-torbrowser (download, extract, install) through it, as the unprivileged
'tb-updater' account instead of root. The security contract is narrow and exact:

  setpriv --reuid <uid> --regid <gid> --init-groups --reset-env -- <cmd>...

A regression that drops '--reuid'/'--regid' would run the whole untrusted-input
pipeline AS ROOT; dropping '--reset-env' would leak root's environment into it;
dropping '--init-groups' would keep root's supplementary groups. And if the
'tb-updater' account cannot be resolved, it must abort BEFORE executing anything
-- never fall through to setpriv with an empty id.

These drive the REAL main() (source-able via its was_executed guard) with 'id'
and 'setpriv' stubbed: 'id' feeds a known uid/gid (or an empty one to exercise
the resolution guard), 'setpriv' records its argv instead of dropping privilege.
The assertions pin the exact flags and the abort-before-run behavior.
"""

import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import tb_updater_testlib as T  # noqa: E402

try:
    SETPRIV = T.setpriv_tb_updater_script()
except SystemExit as exc:
    if exc.code != 77:
        raise
    pytest.skip("setpriv-tb-updater not available", allow_module_level=True)

REQUIRE = (
    'declare -f main >/dev/null || {\n'
    '   printf \'%s\\n\' "main not defined" >&2\n'
    f'   exit {T.DRIVE_UNUSABLE}\n'
    '}'
)

## 'id' -> a known uid/gid (empty to drive the resolution guard). 'setpriv' ->
## an argv recorder (one token per line) so we never actually drop privilege.
## log -> sink. __run invokes the REAL main with a sentinel command so the
## pass-through of the wrapped argv is observable too.
SETUP = (
    "log() { :; }\n"
    'id() {\n'
    '   case "$1" in\n'
    '      -u) printf \'%s\\n\' "${FAKE_UID}" ;;\n'
    '      -g) printf \'%s\\n\' "${FAKE_GID}" ;;\n'
    '   esac\n'
    '}\n'
    'setpriv() {\n'
    '   local __a\n'
    '   : > "${SETPRIV_MARKER}"\n'
    '   for __a in "$@"; do\n'
    '      printf \'%s\\n\' "${__a}" >> "${SETPRIV_MARKER}"\n'
    '   done\n'
    '}\n'
    '__run() { main /bin/echo wrapped-arg1 wrapped-arg2; }\n'
)

WRAPPED_CMD = ["/bin/echo", "wrapped-arg1", "wrapped-arg2"]


def _drive(tmp_path, *, uid, gid, policy=None):
    marker = tmp_path / "setpriv-argv"
    env = {
        "FAKE_UID": uid,
        "FAKE_GID": gid,
        "SETPRIV_MARKER": str(marker),
        ## Install-policy flag. None (the default) DELETES it from the child
        ## env, so the base cases exercise the no-wrapper path deterministically
        ## regardless of the runner's own environment; a string sets it.
        "anon_shared_inst_tb": policy,
    }
    proc = T.drive_sourced_function(
        SETPRIV, "__run", setup=SETUP, require=REQUIRE, env=env)
    assert proc.returncode != T.DRIVE_UNUSABLE, proc.stderr
    argv = (marker.read_text(encoding="utf-8").splitlines()
            if marker.exists() else None)
    return proc, argv


def test_drops_to_resolved_uid_and_gid(tmp_path):
    _proc, argv = _drive(tmp_path, uid="1234", gid="5678")
    assert argv is not None, "setpriv was never invoked"
    ## The flag's VALUE is the very next token (setpriv argv order).
    assert argv[argv.index("--reuid") + 1] == "1234", argv
    assert argv[argv.index("--regid") + 1] == "5678", argv


def test_hardening_flags_present(tmp_path):
    ## --init-groups (replace root's supplementary groups) and --reset-env (drop
    ## root's environment) are the env/group-leak guards; both must be passed.
    _proc, argv = _drive(tmp_path, uid="1234", gid="5678")
    assert "--init-groups" in argv, argv
    assert "--reset-env" in argv, argv


def test_wrapped_command_passed_after_separator(tmp_path):
    ## Everything after '--' is the command run under the dropped account, intact.
    _proc, argv = _drive(tmp_path, uid="1234", gid="5678")
    sep = argv.index("--")
    assert argv[sep + 1:] == WRAPPED_CMD, argv


def test_empty_uid_aborts_before_running(tmp_path):
    ## Unresolvable account -> abort, and crucially setpriv is NEVER reached (no
    ## privileged command runs with an empty id).
    proc, argv = _drive(tmp_path, uid="", gid="5678")
    assert proc.returncode != 0, "empty uid did not abort"
    assert argv is None, "setpriv ran despite an unresolved uid"


def test_empty_gid_aborts_before_running(tmp_path):
    proc, argv = _drive(tmp_path, uid="1234", gid="")
    assert proc.returncode != 0, "empty gid did not abort"
    assert argv is None, "setpriv ran despite an unresolved gid"


def test_policy_forwarded_across_reset_env(tmp_path):
    ## --reset-env strips anon_shared_inst_tb, so without this the inner
    ## update-torbrowser would default to 'open' (fail open) even when the
    ## caller set 'closed'. When set, it must be re-passed via 'env <k>=<v>'
    ## right after the '--' separator, ahead of the wrapped command, so
    ## 'closed' actually fails closed. Canary: fails on a setpriv-tb-updater
    ## that does not forward the policy.
    _proc, argv = _drive(tmp_path, uid="1234", gid="5678", policy="closed")
    assert argv is not None, "setpriv was never invoked"
    sep = argv.index("--")
    assert argv[sep + 1:] == ["env", "anon_shared_inst_tb=closed"] + WRAPPED_CMD, argv


def test_policy_absent_keeps_no_wrapper(tmp_path):
    ## Unset policy must leave the invocation byte-identical to the historical
    ## path: no 'env' wrapper, the wrapped command directly after '--'.
    _proc, argv = _drive(tmp_path, uid="1234", gid="5678")
    assert argv is not None, "setpriv was never invoked"
    sep = argv.index("--")
    assert argv[sep + 1:] == WRAPPED_CMD, argv
    assert "env" not in argv[sep + 1:], argv


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
