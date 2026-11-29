#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Regression: recover_interrupted_publish repairs a crash during the atomic swap
in publish_browser_to_global_dir. The swap retires the live tree to '<dir>.old'
and moves the freshly built tree from '<dir>.tmp' into place with two renames; a
kill between them can leave '${root_browser_dir}' ABSENT with the good tree
still in '.tmp' (fully built) or '.old' (previous). On the next run this
function restores the best available tree, preferring '.tmp', then discards any
stale staging/backup trees. Crucially, if '${root_browser_dir}' already EXISTS
(a build that aborted BEFORE the swap leaves the live tree in place plus a
partial '.tmp'), it must NOT pull the partial '.tmp' in -- it only cleans up.

test_publish_atomic.py covers the forward publish; the recovery path was
untested. These drive the REAL function (safe-rm real, log a sink) with the
published dir steered via tb_global_binary_dir.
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

FUNC = "recover_interrupted_publish"

REQUIRE = (
    f'declare -f {FUNC} >/dev/null || {{\n'
    f'   printf \'%s\\n\' "{FUNC} not defined" >&2\n'
    f'   exit {T.DRIVE_UNUSABLE}\n'
    '}'
)

BASE_STUBS = "log() { :; }\n"

MARK = "start-tor-browser"


def _tree(path, tag):
    ## A minimal browser tree with a tagged marker file so we can tell which of
    ## '.tmp' / '.old' / a prior live tree ended up published.
    d = path / ".tb" / "tor-browser" / "Browser"
    d.mkdir(parents=True)
    (d / MARK).write_text(tag + "\n", encoding="utf-8")


def _drive(global_dir):
    return T.drive_sourced_function(
        SANDBOX, FUNC, setup=BASE_STUBS, require=REQUIRE,
        env={"tb_global_binary_dir": str(global_dir)})


def _published_tag(global_dir):
    marker = global_dir / ".tb" / "tor-browser" / "Browser" / MARK
    return marker.read_text(encoding="utf-8").strip() if marker.is_file() else None


def test_absent_root_restored_from_tmp(tmp_path):
    root = tmp_path / "tb-binary"
    _tree(tmp_path / "tb-binary.tmp", "TMP")
    proc = _drive(root)
    assert proc.returncode == 0, proc.stderr
    assert _published_tag(root) == "TMP", "root not restored from .tmp"
    assert not (tmp_path / "tb-binary.tmp").exists()
    assert not (tmp_path / "tb-binary.old").exists()


def test_absent_root_restored_from_old_when_no_tmp(tmp_path):
    root = tmp_path / "tb-binary"
    _tree(tmp_path / "tb-binary.old", "OLD")
    proc = _drive(root)
    assert proc.returncode == 0, proc.stderr
    assert _published_tag(root) == "OLD", "root not restored from .old"
    assert not (tmp_path / "tb-binary.old").exists()


def test_tmp_preferred_over_old(tmp_path):
    root = tmp_path / "tb-binary"
    _tree(tmp_path / "tb-binary.tmp", "TMP")
    _tree(tmp_path / "tb-binary.old", "OLD")
    proc = _drive(root)
    assert proc.returncode == 0, proc.stderr
    assert _published_tag(root) == "TMP", "the complete .tmp must win over .old"
    assert not (tmp_path / "tb-binary.tmp").exists()
    assert not (tmp_path / "tb-binary.old").exists()


def test_existing_root_not_clobbered_by_partial_tmp(tmp_path):
    ## A build that aborted BEFORE the swap: the live tree is intact and a
    ## partial '.tmp' exists. The live tree must be kept as-is; the partial '.tmp'
    ## only gets discarded.
    root = tmp_path / "tb-binary"
    _tree(root, "LIVE")
    _tree(tmp_path / "tb-binary.tmp", "PARTIAL")
    proc = _drive(root)
    assert proc.returncode == 0, proc.stderr
    assert _published_tag(root) == "LIVE", \
        "existing live tree was clobbered by a partial .tmp"
    assert not (tmp_path / "tb-binary.tmp").exists(), "partial .tmp not discarded"


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
