#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
The emergency shutdown launcher must start in the initramfs, where the dracut
module installs the program as /emerg-shutdown and /usr/bin/emerg-shutdown does
not exist. Runs the real launcher in a chroot laid out like the initramfs.
"""

import os
import pathlib
import shutil
import subprocess

import pytest

## Needs unprivileged user namespaces, see test_namespace_propagation.py.
pytestmark = pytest.mark.userns

NAME = "usr/libexec/security-misc/emerg-shutdown"


def _launcher() -> pathlib.Path:
    repo = os.environ.get("SECURITY_MISC_REPO", "")
    if repo:
        return pathlib.Path(repo) / (NAME + "#security-misc-shared")
    return pathlib.Path("/") / NAME


def _write_program(path: pathlib.Path, body: str) -> None:
    path.write_text("#!/bin/bash\n" + body, encoding="utf-8")
    path.chmod(0o755)


def test_launcher_starts_program_in_initramfs(tmp_path):
    root = tmp_path / "root"
    for folder in ("usr/bin", "usr/lib", "usr/lib64", "stubs", "dev"):
        (root / folder).mkdir(parents=True)
    ## Not all of /usr/bin: an installed emerg-shutdown would hide the fault.
    shutil.copy2("/usr/bin/bash", root / "usr" / "bin" / "bash")
    for link in ("bin", "lib", "lib64"):
        if os.path.islink("/" + link):
            (root / link).symlink_to("usr/" + link)
    (root / "dracut-state.sh").touch()
    (root / "dev" / "null").touch()
    (root / "launcher").write_bytes(_launcher().read_bytes())
    for name in ("modprobe", "sleep", "systemd-notify"):
        _write_program(root / "stubs" / name, "exit 0\n")
    _write_program(root / "emerg-shutdown", "printf '%s\\n' STARTED\n")
    script = (
        'mount --rbind -- /usr/lib "$1/usr/lib" && '
        'mount --rbind -- /usr/lib64 "$1/usr/lib64" && '
        'mount --bind -- /dev/null "$1/dev/null" && '
        'exec chroot "$1" /usr/bin/bash -c '
        '"PATH=/stubs:/usr/bin exec /usr/bin/bash /launcher"'
    )
    result = subprocess.run(
        ["unshare", "--map-root-user", "--mount", "--",
         "/bin/bash", "-c", script, "bash", str(root)],
        capture_output=True, text=True, check=False)
    assert result.returncode == 0, result.stderr
    assert result.stdout == "STARTED\n", result.stderr
