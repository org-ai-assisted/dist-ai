#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Regression: version-parser.py is the hardened extractor for the "version"
string out of the ATTACKER-CONTROLLED RecommendedTBBVersions JSON feed. Its
whole job is to reject hostile input before it ever reaches shell arithmetic or
a filename, so each guard below is load-bearing:

  * input AND output path must be under '/tmp/' (an AppArmor-policy invariant --
    version-validator hands it mktemp files there);
  * input must be an existing regular file;
  * input size is capped at 2 MiB before any read/parse;
  * input must be valid UTF-8, valid JSON, a JSON object (dict), with a
    'version' that is a string of at most 20 characters.

Only the happy path reaches it through version-validator/tbbversion today
(test_version_validator.py), with well-formed '/tmp' files -- so the '/tmp'
confinement, the 2 MiB cap and the type/shape rejects have no coverage. These
tests drive the REAL parser directly as a subprocess (no copy, no stub), one
case per guard, asserting the exact reject code the caller relies on to
distinguish "reject, keep installed version" (3) from "environment error" (2).
"""

import os
import subprocess
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import tb_updater_testlib as T  # noqa: E402

try:
    PARSER = T.version_parser_script()
except SystemExit as exc:
    ## 77 = target genuinely unavailable -> authorized module skip; any other
    ## code is a FATAL resolution error and must not be masked into a skip.
    if exc.code != 77:
        raise
    pytest.skip("version-parser.py not available", allow_module_level=True)

## The parser REQUIRES both paths under /tmp, so every fixture file lives there,
## not under pytest's tmp_path (which is typically /var/tmp/... on these hosts).
TMP_ROOT = "/tmp"


def _run(input_path, output_path):
    ## Run with 'python3 -I' (isolated: ignores env/user site, mirrors the
    ## script's own '-Bsu' shebang) and '--quiet' to keep stderr clean; the
    ## parser's contract is entirely in its EXIT CODE plus the output file.
    return subprocess.run(
        [sys.executable, "-I", PARSER, "--quiet", input_path, output_path],
        capture_output=True, text=True, check=False, timeout=30)


def _tmpfile(tmp_path_factory, name, data):
    ## A real file under /tmp (the parser rejects anything else). pytest's
    ## basetemp is not under /tmp here, so allocate our own uniquely-named dir.
    import tempfile
    d = tempfile.mkdtemp(prefix="tb-version-parser-test-", dir=TMP_ROOT)
    p = os.path.join(d, name)
    mode = "wb" if isinstance(data, (bytes, bytearray)) else "w"
    with open(p, mode) as handle:
        handle.write(data)
    return p


def _out(_unused=None):
    import tempfile
    d = tempfile.mkdtemp(prefix="tb-version-parser-test-out-", dir=TMP_ROOT)
    return os.path.join(d, "out")


def test_valid_version_extracted(tmp_path_factory):
    src = _tmpfile(tmp_path_factory, "in.json", '{"version": "14.5.3"}')
    out = _out()
    proc = _run(src, out)
    assert proc.returncode == 0, proc.stderr
    with open(out, encoding="utf-8") as handle:
        assert handle.read() == "14.5.3"


def test_input_outside_tmp_refused(tmp_path):
    ## tmp_path is NOT under /tmp on these hosts -> the /tmp confinement must
    ## reject it (exit 2) before any read.
    src = tmp_path / "in.json"
    src.write_text('{"version": "14.5.3"}', encoding="utf-8")
    proc = _run(str(src), _out())
    assert proc.returncode == 2, proc.stderr


def test_output_outside_tmp_refused(tmp_path_factory, tmp_path):
    src = _tmpfile(tmp_path_factory, "in.json", '{"version": "14.5.3"}')
    out = tmp_path / "out"  ## not under /tmp
    proc = _run(src, str(out))
    assert proc.returncode == 2, proc.stderr


def test_missing_input_refused():
    missing = os.path.join(TMP_ROOT, "tb-version-parser-test-does-not-exist")
    proc = _run(missing, _out())
    assert proc.returncode == 2, proc.stderr


def test_oversized_input_refused(tmp_path_factory):
    ## 2 MiB + 1 byte: the size cap must refuse before parsing. Content is
    ## otherwise-valid JSON padded with whitespace so only the SIZE trips it.
    body = '{"version": "14.5.3"}'
    pad = " " * (2 * 1024 * 1024 + 1 - len(body))
    src = _tmpfile(tmp_path_factory, "in.json", body + pad)
    proc = _run(src, _out())
    assert proc.returncode == 3, proc.stderr


def test_non_utf8_input_refused(tmp_path_factory):
    src = _tmpfile(tmp_path_factory, "in.json", b"\xff\xfe\x00bad")
    proc = _run(src, _out())
    assert proc.returncode == 3, proc.stderr


def test_malformed_json_refused(tmp_path_factory):
    src = _tmpfile(tmp_path_factory, "in.json", '{"version": ')
    proc = _run(src, _out())
    assert proc.returncode == 3, proc.stderr


def test_json_not_object_refused(tmp_path_factory):
    ## A JSON array deserializes to a list, not a dict -> reject.
    src = _tmpfile(tmp_path_factory, "in.json", '["14.5.3"]')
    proc = _run(src, _out())
    assert proc.returncode == 3, proc.stderr


def test_version_not_string_refused(tmp_path_factory):
    src = _tmpfile(tmp_path_factory, "in.json", '{"version": 1453}')
    proc = _run(src, _out())
    assert proc.returncode == 3, proc.stderr


def test_version_missing_refused(tmp_path_factory):
    ## No 'version' key -> get() returns None, which is not a str -> reject.
    src = _tmpfile(tmp_path_factory, "in.json", '{"other": "14.5.3"}')
    proc = _run(src, _out())
    assert proc.returncode == 3, proc.stderr


def test_version_too_long_refused(tmp_path_factory):
    ## 21 characters, one past the 20-char cap.
    src = _tmpfile(tmp_path_factory, "in.json",
                   '{"version": "123456789012345678901"}')
    proc = _run(src, _out())
    assert proc.returncode == 3, proc.stderr


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
