#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""pytest hooks for the 'userns' marker, imported by a suite's conftest.py."""

import os
import subprocess

import pytest


def pytest_configure(config):
    ## Register the 'userns' marker so the hardened container lane (which runs the
    ## suite without a -m filter) emits no unknown-marker warning, and the
    ## bare-runner lane can select these tests with 'pytest -m userns'.
    config.addinivalue_line(
        "markers",
        "userns: requires unprivileged user namespaces; runs only in the "
        "bare-runner userns CI lane (the hardened container cannot provide them)")


def _userns_env_diag() -> str:
    ## The governing knobs + caps, so a failure names its OWN cause instead of a
    ## guess. max_user_namespaces=0 (exhausted/hardened), unprivileged_userns_clone=0
    ## (legacy Debian switch), a set CapEff bit or the apparmor sysctl each fail
    ## unshare differently; reporting them turns "unavailable" into a diagnosis.
    bits = []
    try:
        who = subprocess.run(["id"], capture_output=True, text=True, check=False)
        bits.append("id=%s" % who.stdout.strip())
    except OSError as exc:
        bits.append("id=<%s>" % exc)
    for path in (
            "/proc/sys/user/max_user_namespaces",
            "/proc/sys/kernel/unprivileged_userns_clone",
            "/proc/sys/kernel/apparmor_restrict_unprivileged_userns"):
        try:
            with open(path, encoding="ascii") as handle:
                bits.append("%s=%s" % (path, handle.read().strip()))
        except OSError as exc:
            bits.append("%s=<%s>" % (path, exc.strerror or exc))
    try:
        with open("/proc/self/status", encoding="ascii") as handle:
            for line in handle:
                if line.startswith(("CapEff", "CapBnd")):
                    bits.append(line.strip().replace("\t", " "))
    except OSError:
        ## The caps line is diagnostic sugar; if /proc/self/status is unreadable,
        ## report the rest of the diagnosis rather than masking the userns failure.
        pass
    return " | ".join(bits)


def pytest_runtest_setup(item):
    ## The dist-ai container runs the suite without a -m filter, but cannot provide
    ## user namespaces: the host's AppArmor sysctl blocks them. The bare-runner lane
    ## relaxes that sysctl, so there an unavailable namespace is a failure.
    if item.get_closest_marker("userns") is None:
        return
    probe = subprocess.run(
        ["unshare", "--map-root-user", "--", "true"],
        capture_output=True, text=True, check=False)
    if probe.returncode == 0:
        return
    msg = (
        "unprivileged user namespaces unavailable (unshare rc=%d).\n"
        "unshare stderr: %s\nenv: %s"
        % (probe.returncode, probe.stderr.strip(), _userns_env_diag()))
    if os.environ.get("DIST_AI_USERNS_LANE") == "1":
        pytest.fail(msg + "\nDIST_AI_USERNS_LANE=1 but userns still blocked: "
                    "the lane's sysctl step regressed.")
    pytest.skip(msg + "\nexercised in the bare-runner userns CI lane.")
