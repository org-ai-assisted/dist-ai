#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Guard for tb-updater's version-validator library (sourced by update-torbrowser).

version-validator turns an UNTRUSTED RecommendedTBBVersions JSON file into the
recommended Tor Browser version string, and reads the locally installed version
from the install's version file. Both feed the update decision, so a regression
that accepts a malformed/oversized/non-ASCII version, or misreads the installed
version, would drive a wrong or attacker-influenced update. Nothing else catches
that.

version-validator is a pure (strict-free) library, so these tests source the
REAL file and drive its functions directly, with only log output stubbed. The
untrusted-input hardening (length cap, ASCII check, version regex) and the
installed-version detection run exactly as shipped; version-parser.py and the
helper-scripts tools (sanitize-string, unicode-show, grep-find-unicode-wrapper,
jq, ...) are the real ones.
"""

import json
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import tb_updater_testlib as T  # noqa: E402

try:
    VALIDATOR = T.version_validator_script()
except SystemExit as exc:
    ## 77 = target genuinely unavailable -> authorized module skip; any other
    ## code is a FATAL resolution error and must not be masked into a skip.
    if exc.code != 77:
        raise
    pytest.skip("version-validator not available", allow_module_level=True)

## Only log output is stubbed; every validation/detection step runs as shipped.
STUBS = "log() { :; }\n"

## Refuse to drive an older version-validator missing a function under test (it
## would otherwise no-op and the test would falsely pass).
REQUIRE = (
    'for __f in tbbversion tbbversion_installed set_stripped_tbb_version; do\n'
    '   declare -f "${__f}" >/dev/null || {\n'
    '      printf "%s not defined\\n" "${__f}" >&2\n'
    f'      exit {T.DRIVE_UNUSABLE}\n'
    '   }\n'
    'done'
)


def _drive(body, env):
    """Source the real library and run `body` (a shell snippet that calls a
    real function and prints KEY=value result lines), returning the process."""
    setup = f"{STUBS}__run() {{\n{body}\n}}\n"
    proc = T.drive_sourced_function(
        VALIDATOR, "__run", setup=setup, require=REQUIRE, env=env)
    assert proc.returncode != T.DRIVE_UNUSABLE, proc.stderr
    return proc


def _field(stdout, key):
    """The last `key=value` line's value (the driven function may also emit
    hexdump/diagnostic noise on a reject path)."""
    vals = [ln[len(key) + 1:] for ln in stdout.splitlines()
            if ln.startswith(key + "=")]
    assert vals, f"{key}= not found in:\n{stdout}"
    return vals[-1]


def _write_recommended(tmp_path, obj):
    """A RecommendedTBBVersions file: the update-info JSON version-parser reads."""
    path = tmp_path / "RecommendedTBBVersions"
    path.write_text(json.dumps(obj), encoding="utf-8")
    return path


TBBVERSION_BODY = (
    'tbbversion; __rc=$?\n'
    "printf 'RC=%s\\n' \"${__rc}\"\n"
    "printf 'STRIPPED=%s\\n' \"${tbb_version_stripped:-}\"\n"
    "printf 'ERROR=%s\\n' \"${tbb_recommended_versions_error:-}\"\n"
)

INSTALLED_BODY = (
    'tbbversion_installed; __rc=$?\n'
    "printf 'RC=%s\\n' \"${__rc}\"\n"
    "printf 'SUCCESS=%s\\n' \"${tbb_locally_installed_version_detect_success:-}\"\n"
    "printf 'VERSION=%s\\n' \"${tbb_locally_installed_version_stripped:-}\"\n"
)


def _tbbversion_env(recommended):
    ## version-parser.py requires its input/output temp files under /tmp (an
    ## AppArmor-policy invariant it enforces itself), and tbbversion creates them
    ## with mktemp -- which honors TMPDIR. Pin TMPDIR=/tmp so the test matches the
    ## production layout regardless of the runner's default TMPDIR.
    return {"SCRIPTNAME": "version-validator-test",  # nosec B108
            "TMPDIR": "/tmp",  # nosec B108
            "RecommendedTBBVersions": str(recommended)}


def test_set_stripped_version_passes_clean_version(tmp_path):
    proc = _drive(
        'set_stripped_tbb_version "${RAW}"\n'
        "printf 'STRIPPED=%s\\n' \"${tbb_version_stripped}\"\n",
        {"SCRIPTNAME": "t", "RAW": "14.5.3"})
    assert proc.returncode == 0, proc.stderr
    assert _field(proc.stdout, "STRIPPED") == "14.5.3"


def test_set_stripped_version_caps_length(tmp_path):
    proc = _drive(
        'set_stripped_tbb_version "${RAW}"\n'
        "printf 'STRIPPED=%s\\n' \"${tbb_version_stripped}\"\n",
        {"SCRIPTNAME": "t", "RAW": "1" * 50})
    assert proc.returncode == 0, proc.stderr
    ## sanitize-string caps at 20 characters: an oversized string is truncated,
    ## never passed through whole.
    assert len(_field(proc.stdout, "STRIPPED")) <= 20


def test_tbbversion_accepts_valid_version(tmp_path):
    rec = _write_recommended(tmp_path, {"version": "14.5.3"})
    proc = _drive(TBBVERSION_BODY, _tbbversion_env(rec))
    assert _field(proc.stdout, "RC") == "0"
    assert _field(proc.stdout, "STRIPPED") == "14.5.3"
    assert _field(proc.stdout, "ERROR") == ""


def test_tbbversion_rejects_malformed_version(tmp_path):
    ## Passes the parser (short, ASCII) but is not a valid version number.
    rec = _write_recommended(tmp_path, {"version": "14.5:8"})
    proc = _drive(TBBVERSION_BODY, _tbbversion_env(rec))
    assert _field(proc.stdout, "STRIPPED") == "UNKNOWN"
    assert "valid version number" in _field(proc.stdout, "ERROR")


def test_tbbversion_rejects_empty_version(tmp_path):
    rec = _write_recommended(tmp_path, {"version": ""})
    proc = _drive(TBBVERSION_BODY, _tbbversion_env(rec))
    assert _field(proc.stdout, "STRIPPED") == "UNKNOWN"
    assert "empty" in _field(proc.stdout, "ERROR")


def test_tbbversion_rejects_oversized_version(tmp_path):
    ## version-parser.py itself refuses a > 20-char version (exit 3) -> the
    ## "file invalid or malicious" branch, not a trusted version.
    rec = _write_recommended(tmp_path, {"version": "9" * 40})
    proc = _drive(TBBVERSION_BODY, _tbbversion_env(rec))
    assert _field(proc.stdout, "STRIPPED") == "UNKNOWN"
    assert _field(proc.stdout, "ERROR") != ""


def test_tbbversion_rejects_non_ascii_version(tmp_path):
    ## Valid UTF-8 but NON-ASCII (an accented char): it passes version-parser.py
    ## (which only enforces UTF-8 + length), then version-validator's own
    ## unicode-show check rejects it as a potential unicode attack on bash/the
    ## scripts -> UNKNOWN. This is the anti-unicode defense, distinct from the
    ## version-regex: assert the unicode-show branch specifically fired.
    ## chr() keeps THIS source ASCII-only while the version string carries a real
    ## non-ASCII code point (U+00E9, an accented 'e') at runtime.
    rec = _write_recommended(tmp_path, {"version": "14.0" + chr(0x00e9)})
    proc = _drive(TBBVERSION_BODY, _tbbversion_env(rec))
    assert _field(proc.stdout, "STRIPPED") == "UNKNOWN"
    assert "unicode-show" in _field(proc.stdout, "ERROR")


def test_tbbversion_missing_recommended_file_returns_error(tmp_path):
    proc = _drive(TBBVERSION_BODY,
                  _tbbversion_env(tmp_path / "does-not-exist"))
    ## A missing RecommendedTBBVersions file is a hard error (return 1), not a
    ## silent UNKNOWN.
    assert _field(proc.stdout, "RC") == "1"


def _installed_env(tmp_path, *, version_json=None, make_folder=True):
    folder = tmp_path / "tbb"
    if make_folder:
        folder.mkdir()
    version_file = tmp_path / "version"
    if version_json is not None:
        version_file.write_text(version_json, encoding="utf-8")
    return {"SCRIPTNAME": "t",
            "tbb_folder": str(folder),
            "tb_local_version_file": str(version_file)}


def test_installed_version_detected_from_json(tmp_path):
    env = _installed_env(tmp_path, version_json='{"version":"14.5.3"}')
    proc = _drive(INSTALLED_BODY, env)
    assert _field(proc.stdout, "SUCCESS") == "true"
    assert _field(proc.stdout, "VERSION") == "14.5.3"


def test_installed_version_missing_folder(tmp_path):
    env = _installed_env(tmp_path, make_folder=False)
    proc = _drive(INSTALLED_BODY, env)
    assert _field(proc.stdout, "SUCCESS") != "true"
    assert "None installed" in _field(proc.stdout, "VERSION")


def test_installed_version_missing_version_file(tmp_path):
    ## Folder present, version file absent.
    env = _installed_env(tmp_path, version_json=None, make_folder=True)
    proc = _drive(INSTALLED_BODY, env)
    assert _field(proc.stdout, "SUCCESS") != "true"
    assert "Version file not found" in _field(proc.stdout, "VERSION")


def test_installed_version_malformed_json(tmp_path):
    env = _installed_env(tmp_path, version_json="not-json-at-all\n")
    proc = _drive(INSTALLED_BODY, env)
    assert _field(proc.stdout, "SUCCESS") != "true"
    ## jq fails on the garbage input -> the part-1 parse-failure message.
    assert "Parsing version file" in _field(proc.stdout, "VERSION")


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
