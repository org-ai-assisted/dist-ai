#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
update-torbrowser tells the user whether the browser will be able to start from
the home folder. A wrong "enabled" sends the user into a failing start, so an
unreadable mount or an image build must never be reported as enabled.
"""

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import tb_updater_testlib as T  # noqa: E402

SETUP = """
log() { printf '%s\\n' "LOG $1: $2"; }
findmnt() { printf '%s\\n' "TARGET ${*: -1}" >&2; printf '%s\\n' "${OPTIONS}"; return "${RC}"; }
## A session with its own mount namespace looks like a chroot to ischroot.
ischroot() { return 0; }
tb_title='Tor Browser'
tb_home_folder=/home/alice/.tb
"""

## As when executed: an unguarded failing command ends the updater.
STRICT = "set -o errexit -o nounset -o pipefail; shopt -s inherit_errexit"


def info(options: str, findmnt_rc: int = 0, booted: bool = True,
         account: str = "alice", folder: str = ".tb"):
    """Run the real tb_home_exec_info against the given mount options."""
    result = T.drive_sourced_function(
        T.update_torbrowser_script(), "tb_home_exec_info",
        setup=SETUP + f"OPTIONS='{options}' RC={findmnt_rc} "
        f"SYSTEMD_BOOTED_MARKER={'/' if booted else '/nonexistent'} "
        f"who_ami={account} tb_install_folder_dot={folder}\n" + STRICT)
    assert result.returncode == 0, result.stderr
    ## Never two contradictory states.
    assert result.stdout.count("Home folder exec:") == int(booted), \
        result.stdout
    return result


def test_noexec_says_disabled_and_how_to_enable() -> None:
    """The message is visible by default (notice) and actionable."""
    out = info("rw,nosuid,nodev,noexec,relatime").stdout
    assert out.startswith("LOG notice: Home folder exec: disabled")
    assert "sudo remount-secure --set-level 2" in out
    assert "sysmaint-panel" in out
    assert "https://www.kicksecure.com/wiki/Noexec" in out
    assert "https://www.whonix.org/wiki/Tor_Browser#Noexec" in out


def test_template_does_not_warn_about_disposables() -> None:
    """Disposables run the browser from an exec mount. Their users must not be
    told to lower security."""
    out = info("rw,noexec", account="tb-updater").stdout
    assert ("will not start in App Qubes. "
            "It will still start in Disposables.") in out
    assert "Disposables" not in info("rw,noexec").stdout
    ## Only the folder of Tor Browser gets such a mount.
    other = info("rw,noexec", account="tb-updater", folder=".mullvadbrowser")
    assert "will not start in App Qubes.\n" in other.stdout


def test_exec_says_enabled() -> None:
    """An exec home is reported as such, with the documentation link."""
    out = info("rw,nosuid,nodev,relatime").stdout
    assert out.startswith("LOG notice: Home folder exec: enabled")
    assert "https://www.kicksecure.com/wiki/Noexec" in out


def test_unreadable_mount_is_unknown() -> None:
    """A failing findmnt is not reported as enabled."""
    assert info("", findmnt_rc=1).stdout.startswith(
        "LOG notice: Home folder exec: unknown")


def test_silent_in_image_build() -> None:
    """An image build says nothing about the booted system."""
    assert "LOG" not in info("rw,relatime", booted=False).stdout


def test_checked_path() -> None:
    """The user's own folder, or /home when run as account tb-updater."""
    assert "TARGET /home/alice/.tb\n" in info("rw").stderr
    assert "TARGET /home\n" in info("rw", account="tb-updater").stderr


def test_runs_after_the_folder_exists() -> None:
    """findmnt needs an existing path, so the folders are created first."""
    lines = [line.strip()
             for line in T.read(T.update_torbrowser_script()).splitlines()]
    assert lines.index("tb_run_function tb_create_folders") \
        < lines.index("tb_run_function tb_home_exec_info")
