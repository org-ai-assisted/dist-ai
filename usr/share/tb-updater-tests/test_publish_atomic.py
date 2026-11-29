#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Regression: sandbox-update-torbrowser must publish the freshly built browser to
the system-wide '/var/cache/tb-binary' ATOMICALLY.

The old inline publish wiped the live dir FIRST, then did a multi-step,
non-rollback copy (copy .tb, copy .cache/tb, then chmod world-readable). Any
mid-copy failure -- ENOSPC on a space-tight Qubes TemplateVM, a kill -- left a
partial, world-UNREADABLE, '.cache/tb'-less tree in the published location, with
the previous good install already destroyed. That tree then shipped to every
Qubes DispVM, where Tor Browser could not read its own files and the disposable
exited the moment it launched ("DispVM starts and goes down a few moments
later"). See forums.whonix.org/t/23626.

publish_browser_to_global_dir builds the whole tree (copy + root ownership +
world-readable modes) in a same-filesystem staging dir and swaps it in with
renames, retiring the previous install only once the new one is complete. These
tests source the REAL script and drive the real function with only root
ownership (chown), the SBOM publish, log output, and safe-rm (a private-ai-config
tool absent on CI runners) stubbed:
  * success publishes the browser AND '.cache/tb' and makes the tree
    world-readable (the permission fix that lets the DispVM 'user' account run it);
  * a mid-copy failure leaves the PREVIOUS install intact and readable, never a
    partial or world-unreadable tree (canary: FAILS on the old destroy-then-copy
    logic, which wipes the live dir before the failing copy);
  * a missing '.cache/tb' still publishes the browser rather than shipping nothing;
  * insufficient free space is refused EARLY, before any live-dir mutation, so a
    would-be ENOSPC mid-copy becomes a loud failure with the old install intact.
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
    ## 77 = target genuinely unavailable -> authorized module skip; any other
    ## code is a FATAL resolution error and must not be masked into a skip.
    if exc.code != 77:
        raise
    pytest.skip("sandbox-update-torbrowser not available",
                allow_module_level=True)

FUNC = "publish_browser_to_global_dir"

## Refuse an older sandbox-update-torbrowser that lacks the atomic publisher: it
## would be absent, not merely a no-op, so the drive would report UNUSABLE rather
## than pass vacuously.
REQUIRE = (
    f'declare -f {FUNC} >/dev/null || {{\n'
    f'   printf \'%s\\n\' "{FUNC} not defined" >&2\n'
    f'   exit {T.DRIVE_UNUSABLE}\n'
    '}'
)

## Stubbed externals (isolation only):
##   log               -- output sink.
##   save_sbom_fragment -- writes to /usr/share/sbom; not under test here.
##   chown             -- root action; a non-root test cannot chown to root:root.
##                        Ownership is orthogonal to the readability + atomicity
##                        properties the chmod/copy/swap logic provides.
## safe-rm is NOT stubbed: it is a real dependency (the Debian safe-rm package,
## pulled in transitively via helper-scripts), required in CI through this suite's
## dm-consumer.yml apt-packages, so the publisher's real cleanup semantics run.
## The copy, mkdir, chmod, safe-rm cleanup and the rename-based swap run as shipped.
BASE_STUBS = (
    "log() { :; }\n"
    "save_sbom_fragment() { :; }\n"
    "chown() { :; }\n"
)

BROWSER_REL = ".tb/tor-browser/Browser/start-tor-browser"
CACHE_REL = ".cache/tb/tbb_version_last_downloaded_save_file"


def _make_work_tree(work, *, with_cache=True):
    """Populate a tb-updater work tree as a finished install would: a restrictive
    (0700) start-tor-browser the DispVM 'user' account must still be able to run,
    and optionally the '.cache/tb' version-save file."""
    browser = work / BROWSER_REL
    browser.parent.mkdir(parents=True)
    browser.write_text("#!/bin/sh\necho browser\n", encoding="utf-8")
    browser.chmod(0o700)
    if with_cache:
        cache = work / CACHE_REL
        cache.parent.mkdir(parents=True)
        cache.write_text("14.5.3\n", encoding="utf-8")
        cache.chmod(0o600)


def _env(work, global_dir):
    return {
        ## Overridable only for this test; points the publish step at fixtures.
        "tb_updater_home": str(work),
        "tb_global_binary_dir": str(global_dir),
    }


def _drive(work, global_dir, *, extra_setup="", errexit=False):
    setup = BASE_STUBS + extra_setup
    if errexit:
        ## Reproduce production: the real script runs the publisher under
        ## 'set -o errexit', so a failing copy aborts mid-build. The default
        ## drive shell has errexit OFF, so opt in where the failure path matters.
        setup += "set -o errexit\n"
    return T.drive_sourced_function(
        SANDBOX, FUNC, setup=setup, require=REQUIRE, env=_env(work, global_dir))


def test_publish_sets_world_readable_tree(tmp_path):
    work = tmp_path / "work"
    work.mkdir()
    _make_work_tree(work, with_cache=True)
    global_dir = tmp_path / "tb-binary"

    proc = _drive(work, global_dir)
    assert proc.returncode != T.DRIVE_UNUSABLE, proc.stderr
    assert proc.returncode == 0, f"stderr: {proc.stderr}\nstdout: {proc.stdout}"

    published = global_dir / BROWSER_REL
    assert published.is_file(), "browser not published"
    assert (global_dir / CACHE_REL).is_file(), ".cache/tb not published"

    ## The permission fix: every published path is world-readable, directories
    ## and the (owner-)executable launcher world-traversable/executable. Without
    ## this the DispVM 'user' account cannot read the browser and the disposable
    ## exits on launch.
    assert published.stat().st_mode & stat.S_IROTH, "browser not world-readable"
    assert published.stat().st_mode & stat.S_IXOTH, "launcher not world-executable"
    assert (global_dir / ".tb/tor-browser").stat().st_mode & stat.S_IXOTH, \
        "browser dir not world-traversable"


def test_publish_without_cache_still_publishes_browser(tmp_path):
    work = tmp_path / "work"
    work.mkdir()
    ## A work tree with the browser but no '.cache/tb' (version-save file).
    _make_work_tree(work, with_cache=False)
    global_dir = tmp_path / "tb-binary"

    proc = _drive(work, global_dir)
    assert proc.returncode != T.DRIVE_UNUSABLE, proc.stderr
    assert proc.returncode == 0, f"stderr: {proc.stderr}\nstdout: {proc.stdout}"

    ## Defense in depth: publish the browser rather than aborting and shipping
    ## nothing just because the optional cache dir is missing.
    assert (global_dir / BROWSER_REL).is_file(), \
        "browser not published when .cache/tb absent"


def test_copy_failure_keeps_previous_install_intact(tmp_path):
    work = tmp_path / "work"
    work.mkdir()
    _make_work_tree(work, with_cache=True)

    ## A previous good install already lives in the published location, readable.
    global_dir = tmp_path / "tb-binary"
    prev = global_dir / BROWSER_REL
    prev.parent.mkdir(parents=True)
    prev.write_text("PREVIOUS-GOOD-INSTALL\n", encoding="utf-8")
    prev.chmod(0o755)

    ## Force the first copy to fail, as ENOSPC would on a space-tight TemplateVM.
    ## Under errexit this aborts the publisher mid-build, before the swap.
    proc = _drive(work, global_dir, extra_setup="cp() { return 1; }\n",
                  errexit=True)

    ## The build failed ...
    assert proc.returncode not in (0, T.DRIVE_UNUSABLE), (
        f"publisher unexpectedly succeeded: stderr={proc.stderr}")
    ## ... but the previous install must be fully intact and readable: the live
    ## dir is never touched before the staged tree is complete. The old
    ## destroy-then-copy logic wiped it first, so this FAILS on the pre-fix code.
    assert prev.is_file(), "previous install was destroyed by a failed publish"
    assert prev.read_text(encoding="utf-8") == "PREVIOUS-GOOD-INSTALL\n", \
        "previous install was clobbered by a failed publish"
    assert prev.stat().st_mode & stat.S_IROTH, \
        "previous install left world-unreadable by a failed publish"


def test_insufficient_free_space_refuses_and_keeps_install(tmp_path):
    work = tmp_path / "work"
    work.mkdir()
    _make_work_tree(work, with_cache=True)

    ## A previous good install already lives in the published location, readable.
    global_dir = tmp_path / "tb-binary"
    prev = global_dir / BROWSER_REL
    prev.parent.mkdir(parents=True)
    prev.write_text("PREVIOUS-GOOD-INSTALL\n", encoding="utf-8")
    prev.chmod(0o755)

    ## Report almost no free space on the target filesystem (df stubbed to 1 KiB).
    ## Under errexit the pre-flight check must refuse the publish EARLY, before any
    ## staging/backup/live-dir mutation -- turning a would-be ENOSPC mid-copy into
    ## a loud, early failure.
    proc = _drive(work, global_dir,
                  extra_setup='df() { printf "%s\\n" 1024; }\n', errexit=True)

    assert proc.returncode not in (0, T.DRIVE_UNUSABLE), (
        f"publisher did not refuse on insufficient space: stderr={proc.stderr}")
    ## The previous install is fully intact: nothing is touched before the check.
    assert prev.is_file() and \
        prev.read_text(encoding="utf-8") == "PREVIOUS-GOOD-INSTALL\n", \
        "previous install disturbed by a refused low-space publish"
    ## No staging residue either.
    assert not (tmp_path / "tb-binary.tmp").exists(), "staging dir left behind"


def test_post_swap_failure_is_nonfatal(tmp_path):
    work = tmp_path / "work"
    work.mkdir()
    _make_work_tree(work, with_cache=True)
    global_dir = tmp_path / "tb-binary"

    ## Force a POST-SWAP step to fail (the SBOM write), under errexit. Once the
    ## atomic swap has placed the new install, a cleanup/SBOM hiccup must not fail
    ## the run -- otherwise the postinst reports a successful publish as a failure.
    proc = _drive(work, global_dir,
                  extra_setup="save_sbom_fragment() { return 1; }\n",
                  errexit=True)
    assert proc.returncode == 0, (
        f"a post-swap failure wrongly failed the publish: stderr={proc.stderr}")
    ## ... and the new install is live and world-readable.
    published = global_dir / BROWSER_REL
    assert published.is_file(), "browser not published"
    assert published.stat().st_mode & stat.S_IROTH, "browser not world-readable"


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
