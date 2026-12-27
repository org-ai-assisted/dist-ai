#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Regression: recover_interrupted_publish repairs an interruption of the atomic
swap in publish_browser_to_global_dir. The swap moves the live tree to
'<dir>.old' and then the new tree from '<dir>.tmp' into place, so an
interruption between the two leaves no live tree.

  * '.tmp' is complete only if '.old' exists. It is then preferred; without
    '.old' it can be a partial copy and must not be published.
  * tb-updater.postinst creates an empty live directory before each run, which
    must not count as a live tree, or both recovery copies get deleted.
  * cleanup() repairs the swap too, so that a run ended by a signal does not
    leave the browser absent.
  * If nothing can be moved into place, the recovery copies are kept.

These drive the REAL functions (safe-rm real, log a sink) with the published dir
steered via tb_global_binary_dir. test_publish_atomic.py covers the publish.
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

## save_sbom_fragment writes to /usr/share/sbom; record the call only.
BASE_STUBS = (
    "log() { :; }\n"
    'save_sbom_fragment() { true > "${tb_global_binary_dir}.sbom-saved"; }\n'
)

MARK = "start-tor-browser"


def _tree(path, tag):
    ## A minimal browser tree with a tagged marker file so we can tell which of
    ## '.tmp' / '.old' / a prior live tree ended up published.
    d = path / ".tb" / "tor-browser" / "Browser"
    d.mkdir(parents=True)
    (d / MARK).write_text(tag + "\n", encoding="utf-8")


def _drive(global_dir, func=FUNC, setup=""):
    return T.drive_sourced_function(
        SANDBOX, func, setup=BASE_STUBS + setup, require=REQUIRE,
        env={"tb_global_binary_dir": str(global_dir)})


def _published_tag(global_dir):
    marker = global_dir / ".tb" / "tor-browser" / "Browser" / MARK
    return marker.read_text(encoding="utf-8").strip() if marker.is_file() else None


def test_tmp_without_old_is_not_published(tmp_path):
    root = tmp_path / "tb-binary"
    _tree(tmp_path / "tb-binary.tmp", "PARTIAL")
    proc = _drive(root)
    assert proc.returncode == 0, proc.stderr
    assert _published_tag(root) is None, "a possibly partial .tmp was published"
    assert not (tmp_path / "tb-binary.tmp").exists()


def test_empty_root_from_postinst_is_repaired(tmp_path):
    root = tmp_path / "tb-binary"
    root.mkdir()
    _tree(tmp_path / "tb-binary.tmp", "TMP")
    _tree(tmp_path / "tb-binary.old", "OLD")
    proc = _drive(root)
    assert proc.returncode == 0, proc.stderr
    assert _published_tag(root) == "TMP", "both browser trees were lost"
    assert (tmp_path / "tb-binary.sbom-saved").exists(), \
        "the SBOM fragment still describes the previous version"
    assert not (tmp_path / "tb-binary.old").exists()


def test_cleanup_repairs_an_interrupted_swap(tmp_path):
    root = tmp_path / "tb-binary"
    _tree(tmp_path / "tb-binary.tmp", "TMP")
    _tree(tmp_path / "tb-binary.old", "OLD")
    proc = _drive(root, func="cleanup", setup=(
        "cleanup_dir_as_tb_updater() { :; }\n"
        "mountpoint() { return 1; }\n"
        ## cleanup removes this folder; the default is the real one in /run/user.
        'tb_updater_run_dir="${tb_global_binary_dir}.run"\n'
        'wl_sock="${tb_updater_run_dir}/wayland-0"\n'
        'tb_publish_staging_dir="${tb_global_binary_dir}.tmp"\n'))
    assert proc.returncode != T.DRIVE_UNUSABLE, proc.stderr
    assert _published_tag(root) == "TMP", "the browser is absent after cleanup"


def test_recovery_copies_kept_if_nothing_can_be_moved(tmp_path):
    root = tmp_path / "tb-binary"
    _tree(tmp_path / "tb-binary.tmp", "TMP")
    _tree(tmp_path / "tb-binary.old", "OLD")
    proc = _drive(root, setup="mv() { return 1; }\n")
    assert proc.returncode not in (0, T.DRIVE_UNUSABLE), proc.stderr
    assert (tmp_path / "tb-binary.tmp").is_dir()
    assert (tmp_path / "tb-binary.old").is_dir()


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
