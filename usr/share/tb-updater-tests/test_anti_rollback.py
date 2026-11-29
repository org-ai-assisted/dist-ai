#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Anti-rollback gate: tb_remote_version_sanity_test (update-torbrowser) refuses a
remote "latest" version OLDER than the hardcoded known-good version. A malicious
or compromised update server that offers a stale, known-vulnerable Tor Browser
is the exact threat ("Other software update attack (rollback, indefinite
freeze)", update-torbrowser:235); this gate is what turns that into a hard
refusal instead of a silent downgrade. It also refuses an UNKNOWN version (the
parser rejected the server's file) and a dpkg-uncomparable one.

Driven from the REAL sourced update-torbrowser with the two version globals set
and the real `dpkg --compare-versions`; tb_exit_function is a recorder, the GUI
/ CLI output and help-text helpers are sinks. A REFUSE shows up as exit 9 with a
marker; an ACCEPT returns 0 with no marker.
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

FUNC = "tb_remote_version_sanity_test"

REQUIRE = (
    f'declare -f {FUNC} >/dev/null || {{\n'
    f'   printf \'%s\\n\' "{FUNC} not defined" >&2\n'
    f'   exit {T.DRIVE_UNUSABLE}\n'
    '}'
)

## tb_exit_function -> recorder+exit; GUI/CLI output + help-text -> sinks. The
## error-message strings reference several report vars, pre-set to empty so the
## refuse path expands cleanly under nounset.
SETUP = (
    "log() { :; }\n"
    "download_fail_help_set() { DOWNLOAD_FAIL_HELP=''; }\n"
    "output_gui() { :; }\n"
    "output_cli() { :; }\n"
    'tb_exit_function() {\n'
    '   printf \'%s\' "${1}" > "${GATE_EXIT_MARKER}"\n'
    '   exit "${1}"\n'
    '}\n'
    "output_opts=()\n"
    "installed_or_not_text=''\n"
    "tb_title=''\n"
    "tbb_recommended_versions_error=''\n"
    "TBB_VERSIONS_FILE_LINK=''\n"
    "tb_downloader_developers=''\n"
    "DOWNLOAD_FAIL_HELP=''\n"
    "SCRIPTNAME='update-torbrowser'\n"
    'tbb_version_stripped="${TEST_REMOTE_VERSION}"\n'
    'tbb_hardcoded_version="${TEST_HARDCODED_VERSION}"\n'
)


def _run(tmp_path, *, remote, hardcoded):
    marker = tmp_path / "exit"
    proc = T.drive_sourced_function(
        UPDATER, FUNC, setup=SETUP, require=REQUIRE,
        env={"TEST_REMOTE_VERSION": remote,
             "TEST_HARDCODED_VERSION": hardcoded,
             "GATE_EXIT_MARKER": str(marker)})
    assert proc.returncode != T.DRIVE_UNUSABLE, proc.stderr
    code = marker.read_text(encoding="utf-8") if marker.exists() else None
    return proc, code


def test_older_remote_version_refused(tmp_path):
    ## The rollback attack: server offers 13.0.0 while 14.0.0 is known-good.
    proc, code = _run(tmp_path, remote="13.0.0", hardcoded="14.0.0")
    assert code == "9", f"rollback to an older version not refused (rc {proc.returncode})"


def test_much_older_remote_version_refused(tmp_path):
    proc, code = _run(tmp_path, remote="9.5.1", hardcoded="14.0.3")
    assert code == "9", f"rollback not refused (rc {proc.returncode})"


def test_newer_remote_version_accepted(tmp_path):
    proc, code = _run(tmp_path, remote="15.0.0", hardcoded="14.0.0")
    assert proc.returncode == 0, proc.stderr
    assert code is None, "a legitimate newer version was refused"


def test_equal_remote_version_accepted(tmp_path):
    proc, code = _run(tmp_path, remote="14.0.0", hardcoded="14.0.0")
    assert proc.returncode == 0, proc.stderr
    assert code is None, "the known-good version itself was refused"


def test_unknown_remote_version_refused(tmp_path):
    ## The parser could not establish a version -> must not proceed.
    proc, code = _run(tmp_path, remote="UNKNOWN", hardcoded="14.0.0")
    assert code == "9", f"UNKNOWN version not refused (rc {proc.returncode})"


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
