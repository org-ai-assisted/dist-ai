#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
update-torbrowser's account/privilege gates decide WHICH account may run the
updater, before it touches the network or the filesystem. A regression that
inverts or weakens one lets the download/extract/install pipeline run under the
wrong (or over-privileged) account. These pin the gate logic directly.

  * root_check (update-torbrowser): as non-root -> proceed (tb_running_as_root
    false); as root with no --postinst -> REFUSE (tb_exit_function 2). (The
    --postinst / Qubes-template DROP paths exec the real sandbox entry point /
    sudo, an integration concern, so they are out of scope for this unit.)
  * sysmaint_check: a blacklist in a user session (refuse 'sysmaint'), a
    whitelist in a sysmaint session (allow only 'sysmaint'/'tb-updater', refuse
    anything else). All five branches.

The gates are driven from the REAL sourced update-torbrowser. who_ami /
boot_session are re-set in the post-source setup (update-torbrowser assigns
who_ami from `whoami` at load), and tb_exit_function is replaced by a recorder
that captures the refusal code and exits with it, so a REFUSE shows up as both a
marker file and the process exit code while an ALLOW returns cleanly with no
marker.
"""

import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import tb_updater_testlib as T  # noqa: E402

try:
    UPDATER = T.update_torbrowser_script()
except SystemExit as exc:
    if exc.code != 77:
        raise
    pytest.skip("update-torbrowser not available", allow_module_level=True)

REQUIRE = (
    'for __f in root_check sysmaint_check tb_exit_function; do\n'
    '   declare -f "${__f}" >/dev/null || {\n'
    '      printf "%s not defined\\n" "${__f}" >&2\n'
    f'      exit {T.DRIVE_UNUSABLE}\n'
    '   }\n'
    'done'
)

## tb_exit_function -> recorder that writes the refusal code and exits with it.
## log -> sink. A gate that REFUSES thus exits non-zero with the marker written;
## a gate that ALLOWS returns 0 and never writes the marker.
BASE_SETUP = (
    "log() { :; }\n"
    'tb_exit_function() {\n'
    '   printf \'%s\' "${1}" > "${GATE_EXIT_MARKER}"\n'
    '   exit "${1}"\n'
    '}\n'
)


def _run(func, env, *, setup_extra=""):
    marker = env["__marker_path"]
    full_env = {k: v for k, v in env.items() if not k.startswith("__")}
    full_env["GATE_EXIT_MARKER"] = str(marker)
    proc = T.drive_sourced_function(
        UPDATER, func, setup=BASE_SETUP + setup_extra, require=REQUIRE,
        env=full_env)
    assert proc.returncode != T.DRIVE_UNUSABLE, proc.stderr
    code = marker.read_text(encoding="utf-8") if marker.exists() else None
    return proc, code


# --- sysmaint_check: who_ami / boot_session set in setup after sourcing -------

SYSMAINT_SETUP = (
    'who_ami="${TEST_WHO_AMI}"\n'
    'boot_session="${TEST_BOOT_SESSION}"\n'
)


def _sysmaint(tmp_path, *, who, session):
    marker = tmp_path / "exit"
    return _run("sysmaint_check",
                {"TEST_WHO_AMI": who, "TEST_BOOT_SESSION": session,
                 "__marker_path": marker},
                setup_extra=SYSMAINT_SETUP)


def test_sysmaint_user_session_ordinary_account_allowed(tmp_path):
    proc, code = _sysmaint(tmp_path, who="user", session="user_session")
    assert proc.returncode == 0, proc.stderr
    assert code is None, "an ordinary user-session account was wrongly refused"


def test_sysmaint_in_user_session_refused(tmp_path):
    ## Blacklist: 'sysmaint' must not run the updater in a user session.
    proc, code = _sysmaint(tmp_path, who="sysmaint", session="user_session")
    assert code == "2", f"sysmaint in user session not refused (rc {proc.returncode})"


def test_sysmaint_session_sysmaint_account_allowed(tmp_path):
    proc, code = _sysmaint(tmp_path, who="sysmaint", session="sysmaint_session")
    assert proc.returncode == 0, proc.stderr
    assert code is None


def test_sysmaint_session_tb_updater_account_allowed(tmp_path):
    ## tb-updater is whitelisted in a sysmaint session (it is the drop target).
    proc, code = _sysmaint(tmp_path, who="tb-updater", session="sysmaint_session")
    assert proc.returncode == 0, proc.stderr
    assert code is None


def test_sysmaint_session_other_account_refused(tmp_path):
    ## Whitelist: anything but sysmaint / tb-updater is refused in a sysmaint
    ## session.
    proc, code = _sysmaint(tmp_path, who="user", session="sysmaint_session")
    assert code == "2", f"non-whitelisted account not refused (rc {proc.returncode})"


# --- root_check: id --user stubbed ------------------------------------------

ROOT_SETUP = (
    'id() {\n'
    '   case "$1" in\n'
    '      --user) printf \'%s\\n\' "${TEST_UID}" ;;\n'
    '      *) command id "$@" ;;\n'
    '   esac\n'
    '}\n'
)


def test_root_check_non_root_proceeds(tmp_path):
    marker = tmp_path / "exit"
    ## A wrapper so we can observe the tb_running_as_root side effect.
    wrapper = ROOT_SETUP + (
        '__probe() { root_check; printf \'RUNNING_AS_ROOT=%s\\n\' '
        '"${tb_running_as_root}"; }\n')
    proc, code = _run("__probe",
                      {"TEST_UID": "1000", "__marker_path": marker},
                      setup_extra=wrapper)
    assert proc.returncode == 0, proc.stderr
    assert code is None, "non-root run was refused"
    assert "RUNNING_AS_ROOT=false" in proc.stdout, proc.stdout


def test_root_check_as_root_without_postinst_refused(tmp_path):
    ## Running as root with no --postinst must refuse (exit 2) -- never fall
    ## through to run the network/extract pipeline as root. Driven with no args,
    ## so the --postinst drop branch is not taken.
    marker = tmp_path / "exit"
    proc, code = _run("root_check",
                      {"TEST_UID": "0", "__marker_path": marker},
                      setup_extra=ROOT_SETUP)
    assert code == "2", f"root without --postinst not refused (rc {proc.returncode})"


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
