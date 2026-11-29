#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Regression: update-torbrowser's --reset (hard reset) path does NOT re-download;
it reuses the PREVIOUSLY-DOWNLOADED version read from a local state file
(tbb_version_previous_downloaded_version_stripped). tb_version_processing
substitutes that value for the regex-validated remote-feed version and then
interpolates it into download filenames and paths. Without re-validation a
corrupted/garbage local state value (or the 'UNKNOWN' / 'none' sanitize
fallbacks) would flow through unchecked.

The fix re-validates the reused version with the SAME check the remote feed gets
(version-validator's tb_version_looks_valid), refusing (tb_exit_function 19) a
value that is not a plausible version number. These tests drive the REAL
tb_version_processing from the sourced update-torbrowser, with the REAL
version-validator sourced (as production does before this runs): an invalid
reused version must REFUSE (exit 19); a valid one must proceed.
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
    VALIDATOR = T.version_validator_script()
except SystemExit as exc:
    if exc.code != 77:
        raise
    pytest.skip("tb-updater subject not available", allow_module_level=True)

REQUIRE = (
    'declare -f tb_version_processing >/dev/null || {\n'
    '   printf \'%s\\n\' "tb_version_processing not defined" >&2\n'
    f'   exit {T.DRIVE_UNUSABLE}\n'
    '}'
)

## tb_exit_function -> recorder+exit; log -> sink. The REAL version-validator is
## sourced to provide tb_version_looks_valid, exactly as update-torbrowser does
## at runtime before tb_version_processing runs. The ARCH_DOWNLOAD / TBB_* /
## tb_downloaded_files_folder vars are set empty so the ACCEPT path's filename
## interpolation is clean under nounset (a REFUSE exits before reaching it).
SETUP = (
    "log() { :; }\n"
    'tb_exit_function() {\n'
    '   printf \'%s\' "${1}" > "${GATE_EXIT_MARKER}"\n'
    '   exit "${1}"\n'
    '}\n'
    'source "${VERSION_VALIDATOR}"\n'
    'tb_hard_reset="true"\n'
    'tbb_version_previous_downloaded_version_stripped="${TEST_PREV_VERSION}"\n'
    'ARCH_DOWNLOAD=""\n'
    'TBB_REMOTE_FOLDER=""\n'
    'TBB_DOWNLOAD_APPENDIX=""\n'
    'tb_downloaded_files_folder=""\n'
)


def _run(tmp_path, prev_version):
    marker = tmp_path / "exit"
    proc = T.drive_sourced_function(
        UPDATER, "tb_version_processing", setup=SETUP, require=REQUIRE,
        env={"TEST_PREV_VERSION": prev_version,
             "VERSION_VALIDATOR": VALIDATOR,
             "GATE_EXIT_MARKER": str(marker)})
    assert proc.returncode != T.DRIVE_UNUSABLE, proc.stderr
    code = marker.read_text(encoding="utf-8") if marker.exists() else None
    return proc, code


def test_reset_metacharacter_version_refused(tmp_path):
    ## ':' is not a version character -> refuse.
    proc, code = _run(tmp_path, "14.5:8")
    assert code == "19", f"invalid --reset version not refused (rc {proc.returncode})"


def test_reset_double_dot_version_refused(tmp_path):
    ## An empty segment ('..') -> refuse.
    proc, code = _run(tmp_path, "1.2..3")
    assert code == "19", f"malformed --reset version not refused (rc {proc.returncode})"


def test_reset_unknown_version_refused(tmp_path):
    ## 'UNKNOWN' is the sanitize-string fallback when no version was parsed; it
    ## has no dotted structure, so it must be refused rather than used as a path.
    proc, code = _run(tmp_path, "UNKNOWN")
    assert code == "19", f"'UNKNOWN' --reset version not refused (rc {proc.returncode})"


def test_reset_none_version_refused(tmp_path):
    ## 'none' is the default when there is no previous-download record.
    proc, code = _run(tmp_path, "none")
    assert code == "19", f"'none' --reset version not refused (rc {proc.returncode})"


def test_reset_valid_version_accepted(tmp_path):
    ## A plausible version proceeds (no refusal marker).
    proc, code = _run(tmp_path, "14.0.2")
    assert proc.returncode == 0, proc.stderr
    assert code is None, "a valid --reset version was wrongly refused"


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
