#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Regression: sandbox-update-torbrowser must acquire its self-lock whenever root
## has no usable per-user runtime dir, in two shapes: XDG_RUNTIME_DIR UNSET with no
## /run/user/0 (a package-build chroot, e.g. the Whonix Workstation image build at
## 3500_install-packages), and XDG_RUNTIME_DIR SET to a directory logind never
## created -- what `sudo`/pam_systemd and the apt postinst produce on a real
## upgrade and in a Qubes TemplateVM. helper-scripts' lockfile.sh creates root's
## own 0700 /run/user/0 on demand before the lock in every such case, so the script
## needs no external provisioning (without it the lock aborts "no per-user runtime
## dir, cannot create a lock directory!").
##
## Faithful: runs the REAL sandbox-update-torbrowser as root (the postinst entry
## point) with /run/user/0 absent. Positive control: lockfile.sh must CREATE
## /run/user/0 (proving execution reached the lock) AND the lock error must be
## absent. The script fails later (no Tor Browser download / tb-updater account
## in the test env) -- irrelevant here; only the pre-account self-lock is under
## test.

import os
import subprocess
import sys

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

## lockfile.sh self-creates root's /run/user/0 only as root; a non-root run cannot
## reproduce the no-logind condition meaningfully.
if os.geteuid() != 0:
    pytest.skip("must run as root to reproduce the no-logind lock condition",
                allow_module_level=True)

## The script sources helper-scripts (wc-test, has, log_run_die, light_sleep,
## lockfile) BEFORE the lock; without them it dies earlier and this test would
## pass vacuously. Require lockfile.sh to be resolvable the same way the script
## resolves it (HELPER_SCRIPTS_PATH prefix, else /usr).
_HS = os.environ.get("HELPER_SCRIPTS_PATH", "").strip()
LOCKFILE = os.path.join(_HS or "/",
                        "usr/libexec/helper-scripts/lockfile.sh")
if not os.path.isfile(LOCKFILE):
    pytest.skip(f"helper-scripts lockfile.sh not available ({LOCKFILE})",
                allow_module_level=True)

LOCK_ERROR = "no per-user runtime dir"

## The runtime-dir conditions root hits with no usable logind runtime dir. All
## must get past the self-lock; a bare `[ -z "$XDG_RUNTIME_DIR" ]` guard handled
## only the first.
##   ""                  build chroot / template postinst: var UNSET.
##   "/run/user/0"       `sudo`/pam_systemd exports root's own dir but logind
##                       never created it -- the real upgrade/TemplateVM failure.
##   "/run/user/<n>"     a foreign runtime dir inherited into root's env, absent.
BROKEN_XDG = ["", "/run/user/0", "/run/user/nonexistent-tb-lock-test"]


@pytest.mark.parametrize("xdg", BROKEN_XDG)
def test_self_lock_without_logind(xdg):
    """The real script must get past its self-lock with no usable runtime dir,
    whether XDG_RUNTIME_DIR is unset or set to a directory that does not exist."""
    ## Reproduce the no-logind condition in a PRIVATE mount namespace with a fresh
    ## tmpfs over /run/user: /run/user/0 is guaranteed absent for the subject, and
    ## neither lockfile.sh's on-demand /run/user/0 nor this test ever touches the
    ## host's /run/user (which a real root logind session may own). The positive
    ## control is checked inside the namespace and reported via a marker; the tmpfs
    ## (and the /run/user/0 created in it) vanishes with the namespace, so there is
    ## no host cleanup and no collection-time-vs-run-time race.
    inner = (
        'mount -t tmpfs tmpfs /run/user || exit 99\n'
        '"$1" --postinst\n'
        'rc=$?\n'
        'test -d /run/user/0 && printf "%s\\n" "DM_RUNUSER0_CREATED"\n'
        'exit "$rc"\n'
    )
    proc = subprocess.run(
        ["unshare", "--mount", "--propagation", "private", "--",
         "bash", "-c", inner, "bash", SANDBOX_BIN],
        capture_output=True,
        text=True,
        check=False,
        env=dict(os.environ, XDG_RUNTIME_DIR=xdg),
    )
    output = proc.stdout + proc.stderr
    ## Positive control: lockfile.sh must have created root's runtime dir (in the
    ## private tmpfs), proving execution reached the lock, not an earlier source
    ## failure.
    assert "DM_RUNUSER0_CREATED" in output, (
        "sandbox-update-torbrowser did not reach lockfile.sh's root self-lock "
        f"(no /run/user/0 created, XDG_RUNTIME_DIR={xdg!r}); it likely died "
        f"earlier. Output:\n{output}")
    ## The regression itself: the lock must not have failed.
    assert LOCK_ERROR not in output, (
        "sandbox-update-torbrowser still fails its self-lock without a usable "
        f"runtime dir (XDG_RUNTIME_DIR={xdg!r}, {LOCK_ERROR!r} present):"
        f"\n{output}")
