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


def probe(level: int, home_options: str = "readable") -> dict:
    """Run 'dispvm' at a remount-secure level, then try to start programs."""
    helper_scripts = os.environ.get("HELPER_SCRIPTS_PATH") or "/"
    ## Not below /home, /run or /var, because the probe mounts over these.
    with tempfile.TemporaryDirectory(dir="/tmp") as stage:  # nosec B108
        shutil.copytree(os.path.dirname(T.dispvm_script()),
                        stage + "/tb-updater/usr/libexec/tb-updater")
        shutil.copytree(helper_scripts + "/usr/libexec/helper-scripts",
                        stage + "/helper-scripts/usr/libexec/helper-scripts")
        os.mkdir(stage + "/helper-scripts/usr/bin")
        shutil.copy(helper_scripts + "/usr/bin/in-chroot-check",
                    stage + "/helper-scripts/usr/bin/")
        result = subprocess.run(
            ["bash", PROBE, stage, str(level), home_options],
            capture_output=True, text=True, check=False, timeout=60)
    if result.returncode == NO_NAMESPACE_RC:
        pytest.skip("no mount namespace available (run as root or in CI)")
    assert result.returncode == 0, result.stdout + result.stderr
    found = dict(line.split("=", 1) for line in result.stdout.splitlines()
                 if "=" in line)
    ## The storage folder is noexec at both levels, and the home folder is as
    ## the level says. Otherwise the test would prove nothing.
    assert found["cache_before"] == "refused", result.stdout
    home = "refused" if level == 3 else "started"
    assert found["home_before"] == found["home_after"] == home, result.stdout
    assert "nosuid" in found["options"], result.stdout
    assert "nodev" in found["options"], result.stdout
    ## Mounted, not copied: a copy would slow down the start.
    assert found["mounted"] == "yes", result.stdout
    return found


def test_level_3_blocks() -> None:
    """No exec folder below a noexec home."""
    found = probe(3)
    assert found["browser_after"] == "refused", found
    assert "noexec" in found["options"], found


def test_level_2_starts() -> None:
    """The noexec inherited from /var/cache must not block the browser."""
    assert probe(2)["browser_after"] == "started"


def test_unreadable_home_options_block() -> None:
    """Unknown options of the home folder do not grant exec."""
    assert probe(2, "unreadable")["browser_after"] == "refused"


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-v"]))
