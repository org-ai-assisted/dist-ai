#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Regression: sandbox-update-torbrowser's stash_tarball_to_stash reads a
'resume_hint' file dropped by update-torbrowser to learn which partial download
files to carry across a failed run. That hint originates next to an
attacker-influenceable download, so the function validates it hard before acting
on any name: the file must be valid unicode, every line must be a
'TBB_SIG_FILENAME=' / 'TBB_PACKAGE_FILENAME=' assignment with a non-empty key
AND value, and each value must match '^[-a-zA-Z0-9_.]+\\.tar\\.xz(\\.asc)?$' --
so a path separator, an absolute path, a shell metacharacter or any other
filename is rejected and NOTHING is moved. Any rejected line aborts the whole
function before the stash directory is ever touched.

The root E2E (run-sandbox-resume) drives only the VALID hint, so every reject
branch is untested. These tests drive the REAL function with ensure_stash_dir
replaced by a marker-recorder: a hint that validates reaches it (marker
written); a hint that is rejected returns first (no marker). The real
unicode-show and the real case/regex validation run unmodified.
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

FUNC = "stash_tarball_to_stash"

REQUIRE = (
    f'declare -f {FUNC} >/dev/null || {{\n'
    f'   printf \'%s\\n\' "{FUNC} not defined" >&2\n'
    f'   exit {T.DRIVE_UNUSABLE}\n'
    '}'
)

## ensure_stash_dir is the first thing a VALIDATED hint reaches; replacing it
## with a recorder turns "did validation accept?" into an observable marker file.
## log -> sink. The real unicode-show + the real case/regex checks still run.
SETUP = (
    "log() { :; }\n"
    'ensure_stash_dir() { printf proceeded > "${STASH_TEST_MARKER}"; }\n'
)

INSTALL_FOLDER = "tb"

VALID_HINT = (
    "TBB_SIG_FILENAME=tor-browser.tar.xz.asc\n"
    "TBB_PACKAGE_FILENAME=tor-browser.tar.xz\n"
)


def _drive(tmp_path, hint):
    ## Lay out the download folder the function derives from tb_updater_home and
    ## drop the hint there; a trailing newline on every line so `while read`
    ## processes the final line too.
    home = tmp_path / "work"
    files_dir = home / ".cache" / INSTALL_FOLDER / "files"
    files_dir.mkdir(parents=True)
    hint_path = files_dir / "resume_hint"
    mode = "wb" if isinstance(hint, (bytes, bytearray)) else "w"
    with open(hint_path, mode) as handle:
        handle.write(hint)
    marker = tmp_path / "marker"

    env = {
        "tb_updater_home": str(home),
        "tb_install_folder": INSTALL_FOLDER,
        "STASH_TEST_MARKER": str(marker),
    }
    proc = T.drive_sourced_function(
        SANDBOX, FUNC, setup=SETUP, require=REQUIRE, env=env)
    return proc, marker


def _assert_accepted(tmp_path, hint):
    proc, marker = _drive(tmp_path, hint)
    ## The marker (written by the ensure_stash_dir recorder) is the signal that
    ## validation accepted. The function's final command is the real privileged
    ## 'setpriv-tb-updater mv', which is absent in a unit env and dominates the
    ## exit status -- that root action is deliberately out of scope here, so the
    ## accept assertion rides the marker, not the environment-polluted rc.
    assert marker.exists(), \
        f"a valid resume hint did not reach the stash step; stderr: {proc.stderr}"


def _assert_rejected(tmp_path, hint):
    proc, marker = _drive(tmp_path, hint)
    assert proc.returncode == 0, f"stderr: {proc.stderr}"
    assert not marker.exists(), \
        "a malicious/invalid resume hint was accepted (reached the stash step)"


def test_valid_hint_accepted(tmp_path):
    _assert_accepted(tmp_path, VALID_HINT)


def test_valid_single_key_accepted(tmp_path):
    _assert_accepted(tmp_path, "TBB_PACKAGE_FILENAME=tor-browser.tar.xz\n")


def test_unknown_key_rejected(tmp_path):
    _assert_rejected(tmp_path, "EVIL_FILENAME=tor-browser.tar.xz\n")


def test_path_traversal_value_rejected(tmp_path):
    _assert_rejected(tmp_path,
                     "TBB_SIG_FILENAME=../../etc/passwd.tar.xz\n")


def test_absolute_path_value_rejected(tmp_path):
    _assert_rejected(tmp_path,
                     "TBB_PACKAGE_FILENAME=/etc/passwd.tar.xz\n")


def test_non_tarxz_value_rejected(tmp_path):
    _assert_rejected(tmp_path, "TBB_SIG_FILENAME=evil.sh\n")


def test_empty_value_rejected(tmp_path):
    _assert_rejected(tmp_path, "TBB_SIG_FILENAME=\n")


def test_metacharacter_value_rejected(tmp_path):
    ## A shell-injection-flavoured value: spaces/';' fail the strict regex.
    _assert_rejected(tmp_path,
                     "TBB_PACKAGE_FILENAME=x.tar.xz; rm -rf /\n")


def test_mixed_valid_then_invalid_rejected(tmp_path):
    ## A single bad line aborts the whole hint -- the earlier valid line must not
    ## get stashed on its own.
    _assert_rejected(
        tmp_path,
        "TBB_PACKAGE_FILENAME=tor-browser.tar.xz\n"
        "TBB_SIG_FILENAME=../evil.tar.xz.asc\n")


def test_non_unicode_hint_rejected(tmp_path):
    ## unicode-show fails on non-unicode input -> the whole hint is rejected.
    _assert_rejected(tmp_path, b"TBB_SIG_FILENAME=\xff\xfe.tar.xz\n")


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
