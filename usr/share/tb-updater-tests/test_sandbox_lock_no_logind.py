#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Regression: sandbox-update-torbrowser must acquire its self-lock whenever root
## runs it with no user session (a package-build chroot / apt postinst / Qubes
## TemplateVM). helper-scripts' lockfile.sh now self-locks under the ROOT-OWNED
## /run/flocker/<uid>, which it CREATES on demand when run by root -- so no
## /run/user/<uid> and no XDG_RUNTIME_DIR are needed at all. It used to die at
## lockfile.sh with "no per-user ... dir, cannot create a lock directory!", and the
## script carried a manual /run/user/0 provisioning block (now deleted) to work
## around it. This test guards that lockfile.sh's root self-provision keeps the
## lock working AND that the lock no longer depends on XDG_RUNTIME_DIR.
##
## Faithful: runs the REAL sandbox-update-torbrowser as root (the postinst entry
## point) with FLOCKER_RUN_DIR_BASE pointed at a private tmp base (so the real
## /run/flocker is untouched) and with XDG_RUNTIME_DIR in each of the states that
## used to break the lock -- all must now be no-ops. Positive control: lockfile.sh
## must CREATE <base>/0 (proving execution reached the lock) AND the lock error must
## be absent. The script fails later (no Tor Browser download / tb-updater account
## in the test env) -- irrelevant here; only the pre-account self-lock is tested.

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

try:
    SANDBOX_BIN = T.sandbox_update_torbrowser_script()
except SystemExit as exc:
    ## 77 = target genuinely unavailable -> authorized module skip; any other
    ## code is a FATAL resolution error and must not be masked into a skip.
    if exc.code != 77:
        raise
    pytest.skip("sandbox-update-torbrowser not available",
                allow_module_level=True)

## lockfile.sh self-creates its per-uid dir only as root (the no-session image-build
## / postinst case this reproduces); a non-root run cannot create an entry under the
## root-owned /run/flocker parent and is the fail-closed path, not this regression.
if os.geteuid() != 0:
    pytest.skip("must run as root to reproduce the no-session lock condition",
                allow_module_level=True)

## The script sources helper-scripts (wc-test, has, log_run_die, light_sleep,
## lockfile) BEFORE the lock; without them it dies earlier and this test would pass
## vacuously. Require lockfile.sh to be resolvable the same way the script resolves
## it (HELPER_SCRIPTS_PATH prefix, else /usr).
_HS = os.environ.get("HELPER_SCRIPTS_PATH", "").strip()
LOCKFILE = os.path.join(_HS or "/",
                        "usr/libexec/helper-scripts/lockfile.sh")
if not os.path.isfile(LOCKFILE):
    pytest.skip(f"helper-scripts lockfile.sh not available ({LOCKFILE})",
                allow_module_level=True)

LOCK_ERROR = "no per-user lock dir"

## XDG_RUNTIME_DIR states that USED to break the lock when it lived under /run/user.
## The pivot to /run/flocker makes the lock independent of XDG_RUNTIME_DIR, so every
## one of these must now be a no-op.
##   ""                  build chroot / template postinst: var UNSET.
##   "/run/user/0"       `sudo`/pam_systemd exports root's own dir but logind
##                       never created it -- the real upgrade/TemplateVM failure.
##   "/run/user/<n>"     a foreign runtime dir inherited into root's env, absent.
BROKEN_XDG = ["", "/run/user/0", "/run/user/nonexistent-tb-lock-test"]


@pytest.mark.parametrize("xdg", BROKEN_XDG)
def test_self_lock_without_logind(xdg):
    """The real script must get past its self-lock with no user session, whatever
    XDG_RUNTIME_DIR holds: lockfile.sh root-creates <base>/0 and locks there."""
    base = tempfile.mkdtemp(prefix="tb-flockerbase-")
    ## Remove it so lockfile.sh's root self-provision is what re-creates <base> and
    ## <base>/0 -- that creation is the positive control proving the lock was reached.
    shutil.rmtree(base, ignore_errors=True)
    per_uid = os.path.join(base, "0")
    try:
        proc = subprocess.run(
            [SANDBOX_BIN, "--postinst"],
            capture_output=True,
            text=True,
            check=False,
            env=dict(os.environ, XDG_RUNTIME_DIR=xdg,
                     FLOCKER_RUN_DIR_BASE=base),
        )
        output = proc.stdout + proc.stderr
        ## Positive control: lockfile.sh must have root-created the per-uid lock dir,
        ## which proves execution reached the lock (not an earlier source failure).
        assert os.path.isdir(per_uid), (
            "sandbox-update-torbrowser did not reach lockfile.sh's root self-lock "
            f"(XDG_RUNTIME_DIR={xdg!r}, no {per_uid} created); it likely died "
            f"earlier. Output:\n{output}")
        ## The regression itself: the lock must not have failed.
        assert LOCK_ERROR not in output, (
            "sandbox-update-torbrowser still fails its self-lock with no user "
            f"session (XDG_RUNTIME_DIR={xdg!r}, {LOCK_ERROR!r} present):"
            f"\n{output}")
    finally:
        shutil.rmtree(base, ignore_errors=True)
