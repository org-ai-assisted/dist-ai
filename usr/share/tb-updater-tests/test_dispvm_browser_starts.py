#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Tor Browser starts in a Qubes Disposable although /home is noexec.
update-torbrowser promises this to the user. Uses real mounts and the real
'dispvm'. Only 'qubesdb-read' and the browser are replaced.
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


def test_browser_starts_from_noexec_home() -> None:
    """Only the Tor Browser folder becomes exec, the rest stays noexec."""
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
        result = subprocess.run(["bash", PROBE, stage], capture_output=True,
                                text=True, check=False, timeout=60)
    if result.returncode == NO_NAMESPACE_RC:
        pytest.skip("no mount namespace available (run as root or in CI)")
    assert result.returncode == 0, result.stdout + result.stderr
    found = dict(line.split("=", 1) for line in result.stdout.splitlines()
                 if "=" in line)
    ## Without these two the test would prove nothing.
    assert found["home_before"] == "refused", result.stdout
    assert found["cache_before"] == "refused", result.stdout
    assert found["browser_after"] == "started", result.stdout + result.stderr
    assert found["home_after"] == "refused", result.stdout
    assert "noexec" not in found["options"], result.stdout
    assert "nosuid" in found["options"], result.stdout
    assert "nodev" in found["options"], result.stdout


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-v"]))
