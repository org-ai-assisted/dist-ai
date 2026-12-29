#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
In a Qubes Disposable the Tor Browser folder allows exec only if /home does.
An exec folder below a noexec home would let malware run from there, because
the user account can write to it. Uses real mounts and the real 'dispvm'. Only
'qubesdb-read' and the browser are replaced.
"""

import os
import shutil
import subprocess
import sys
import tempfile

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import tb_updater_testlib as T  # noqa: E402

PROBE = os.path.join(HERE, "dispvm_exec_probe.sh")
NO_NAMESPACE_RC = 3

pytestmark = pytest.mark.userns


def probe(level: int, variant: str = "") -> dict:
    """Run 'dispvm' at a remount-secure level, then try to start programs."""
    helper_scripts = os.environ.get("HELPER_SCRIPTS_PATH") or "/"
    ## Staged copies instead of the checkout: the probe mounts over /home, /run
    ## and /var/cache, and a user namespace often cannot read the checkout.
    with tempfile.TemporaryDirectory(dir="/tmp") as stage:  # nosec B108
        shutil.copytree(os.path.dirname(T.dispvm_script()),
                        stage + "/tb-updater/usr/libexec/tb-updater")
        shutil.copytree(helper_scripts + "/usr/libexec/helper-scripts",
                        stage + "/helper-scripts/usr/libexec/helper-scripts")
        os.mkdir(stage + "/helper-scripts/usr/bin")
        shutil.copy(helper_scripts + "/usr/bin/in-chroot-check",
                    stage + "/helper-scripts/usr/bin/")
        result = subprocess.run(
            ["bash", PROBE, stage, str(level), variant],
            capture_output=True, text=True, check=False, timeout=60)
    if result.returncode == NO_NAMESPACE_RC:
        pytest.fail("no mount namespace available, nothing was checked:\n"
                    + result.stdout + result.stderr)
    assert result.returncode == 0, result.stdout + result.stderr
    found = dict(line.split("=", 1) for line in result.stdout.splitlines()
                 if "=" in line)
    ## The storage folder is noexec at both levels, and the home folder is as
    ## the level says. Otherwise the test would prove nothing.
    cache = "started" if variant == "cache-exec" else "refused"
    assert found["cache_before"] == cache, result.stdout
    home = "refused" if level == 3 else "started"
    assert found["home_before"] == found["home_after"] == home, result.stdout
    assert "nosuid" in found["options"], result.stdout
    assert "nodev" in found["options"], result.stdout
    ## Nothing is started from these, so they are never exec.
    for name in ("download_after", "rw_browser_after", "rw_download_after"):
        assert found[name] == "refused", result.stdout
    ## Mounted, not copied: a copy would slow down the start.
    assert found["mounted"] == "yes", result.stdout
    return found


def test_level_3_blocks() -> None:
    """No exec folder below a noexec home."""
    found = probe(3)
    assert found["browser_after"] == "refused", found
    assert "noexec" in found["options"], found


def test_exec_storage_folder_does_not_matter() -> None:
    """If remounting /var/cache failed, the home folder still decides."""
    assert probe(3, "cache-exec")["browser_after"] == "refused"


def test_level_2_starts() -> None:
    """The noexec inherited from /var/cache must not block the browser."""
    assert probe(2)["browser_after"] == "started"


def test_hidden_mount_does_not_matter() -> None:
    """Only the visible mount of the home folder decides."""
    assert probe(2, "stacked")["browser_after"] == "started"


def test_unreadable_home_options_block() -> None:
    """Unknown options of the home folder do not grant exec."""
    assert probe(2, "unreadable")["browser_after"] == "refused"


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-v"]))
