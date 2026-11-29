#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Regression: sandbox-update-torbrowser's save_sbom_fragment publishes an SBOM
fragment from the freshly built browser tree into a global fragments dir. The
source lives UNDER the browser tree, which is extracted from an upstream
tarball -- so a malicious or tampered tarball could plant a SYMLINK at
'sbom-fragment.json' pointing outside the tree (e.g. /etc/shadow) and get its
contents published, world-readable, as the fragment. save_sbom_fragment refuses
that: it rejects any symlink at the source, requires the canonicalized source to
stay strictly under the canonicalized browser dir, rejects an unsafe
browser-name (used in the destination filename), and removes any stale
destination on every reject.

test_publish_atomic.py STUBS this function out entirely, so the escape guard has
no coverage. These tests drive the REAL function (nothing stubbed but the 'log'
sink) with the destination dir pointed at a fixture via TB_SBOM_FRAGMENTS_DIR:
  * a valid in-tree fragment is published 0644;
  * a symlink source escaping the tree is refused and a stale dest removed
    (canary: FAILS if the '-L'/prefix guard is dropped -- the escaped content
    would be published);
  * a symlink source even to an IN-TREE file is refused wholesale ('-L' guard);
  * an unsafe browser name is refused with no dest written;
  * a missing fragment removes any stale dest rather than leaving it.
"""

import os
import stat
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

FUNC = "save_sbom_fragment"

REQUIRE = (
    f'declare -f {FUNC} >/dev/null || {{\n'
    f'   printf \'%s\\n\' "{FUNC} not defined" >&2\n'
    f'   exit {T.DRIVE_UNUSABLE}\n'
    '}'
)

## Refuse an older script that hardcodes the fragments dir and ignores the test
## seam: without it the function would act on the real '/usr/share' path and the
## assertions below would not describe what ran.
REQUIRE += (
    '\ndeclare -f save_sbom_fragment >/dev/null && '
    'declare -f save_sbom_fragment | grep -q TB_SBOM_FRAGMENTS_DIR || {\n'
    f'   printf \'%s\\n\' "save_sbom_fragment lacks TB_SBOM_FRAGMENTS_DIR seam" >&2\n'
    f'   exit {T.DRIVE_UNUSABLE}\n'
    '}'
)

## log -> sink; everything else (readlink, safe-rm, mkdir, install) runs real.
BASE_STUBS = "log() { :; }\n"

INSTALL_FOLDER = "tb"
BROWSER_NAME = "tor-browser"
FRAG_REL = f".cache/{INSTALL_FOLDER}/sbom-fragment.json"


def _env(root_browser_dir, frag_dir, *, browser_name=BROWSER_NAME):
    return {
        ## root_browser_dir is DERIVED (root_browser_dir="${tb_global_binary_dir}"),
        ## so it must be steered through tb_global_binary_dir, not set directly --
        ## the script's top-level assignment would otherwise clobber a direct value.
        "tb_global_binary_dir": str(root_browser_dir),
        "tb_install_folder": INSTALL_FOLDER,
        "tb_browser_name": browser_name,
        "TB_SBOM_FRAGMENTS_DIR": str(frag_dir),
    }


def _drive(root_browser_dir, frag_dir, *, browser_name=BROWSER_NAME):
    return T.drive_sourced_function(
        SANDBOX, FUNC, setup=BASE_STUBS, require=REQUIRE,
        env=_env(root_browser_dir, frag_dir, browser_name=browser_name))


def _make_browser_tree(root_browser_dir):
    frag = root_browser_dir / FRAG_REL
    frag.parent.mkdir(parents=True)
    return frag


def test_valid_in_tree_fragment_published(tmp_path):
    root = tmp_path / "tb-binary"
    frag = _make_browser_tree(root)
    frag.write_text('{"sbom": "ok"}\n', encoding="utf-8")
    frag_dir = tmp_path / "fragments.d"

    proc = _drive(root, frag_dir)
    assert proc.returncode == 0, f"stderr: {proc.stderr}"

    dest = frag_dir / f"{BROWSER_NAME}.cdx.json"
    assert dest.is_file(), "valid in-tree fragment was not published"
    assert dest.read_text(encoding="utf-8") == '{"sbom": "ok"}\n'
    assert dest.stat().st_mode & stat.S_IROTH, "fragment not world-readable"


def test_symlink_escape_refused_and_stale_removed(tmp_path):
    root = tmp_path / "tb-binary"
    frag = _make_browser_tree(root)
    ## The planted symlink escapes the browser tree to a neutral outside file.
    secret = tmp_path / "outside-secret"
    secret.write_text("TOP-SECRET-OUTSIDE-TREE\n", encoding="utf-8")
    frag.symlink_to(secret)

    frag_dir = tmp_path / "fragments.d"
    frag_dir.mkdir()
    stale = frag_dir / f"{BROWSER_NAME}.cdx.json"
    stale.write_text("STALE\n", encoding="utf-8")

    proc = _drive(root, frag_dir)
    assert proc.returncode == 0, f"stderr: {proc.stderr}"
    ## The escaping symlink's target must NOT be published, and the stale dest
    ## must be gone -- not left pointing at an unpublished/old fragment.
    assert not stale.exists(), \
        "stale dest left in place after a refused symlink-escape publish"
    assert "TOP-SECRET-OUTSIDE-TREE" not in \
        (stale.read_text(encoding="utf-8") if stale.exists() else ""), \
        "escaped symlink target was published as the SBOM fragment"


def test_in_tree_symlink_refused(tmp_path):
    ## A symlink is rejected wholesale by the '-L' guard, even when its target is
    ## itself inside the tree -- the defense does not try to reason about where a
    ## symlink points.
    root = tmp_path / "tb-binary"
    frag = _make_browser_tree(root)
    real_inside = root / ".cache" / INSTALL_FOLDER / "real.json"
    real_inside.write_text('{"sbom": "in-tree"}\n', encoding="utf-8")
    frag.symlink_to(real_inside)

    frag_dir = tmp_path / "fragments.d"
    proc = _drive(root, frag_dir)
    assert proc.returncode == 0, f"stderr: {proc.stderr}"
    assert not (frag_dir / f"{BROWSER_NAME}.cdx.json").exists(), \
        "a symlink source was published despite the wholesale symlink refusal"


def test_unsafe_browser_name_refused(tmp_path):
    root = tmp_path / "tb-binary"
    frag = _make_browser_tree(root)
    frag.write_text('{"sbom": "ok"}\n', encoding="utf-8")
    frag_dir = tmp_path / "fragments.d"

    ## A browser name with a path separator would escape the fragments dir in the
    ## destination filename; it must be refused before any dest is computed.
    proc = _drive(root, frag_dir, browser_name="evil/escape")
    assert proc.returncode == 0, f"stderr: {proc.stderr}"
    assert not frag_dir.exists() or not any(frag_dir.iterdir()), \
        "an unsafe browser name still wrote a fragment"


def test_missing_fragment_removes_stale_dest(tmp_path):
    ## No fragment in the tree at all -> any stale published fragment is removed,
    ## not left behind to masquerade as current.
    root = tmp_path / "tb-binary"
    (root / ".cache" / INSTALL_FOLDER).mkdir(parents=True)
    frag_dir = tmp_path / "fragments.d"
    frag_dir.mkdir()
    stale = frag_dir / f"{BROWSER_NAME}.cdx.json"
    stale.write_text("STALE\n", encoding="utf-8")

    proc = _drive(root, frag_dir)
    assert proc.returncode == 0, f"stderr: {proc.stderr}"
    assert not stale.exists(), "stale dest not removed when no fragment present"


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
