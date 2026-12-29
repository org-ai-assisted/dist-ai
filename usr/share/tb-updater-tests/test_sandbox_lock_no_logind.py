#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## sandbox-update-torbrowser must acquire its self-lock when root has no
## /run/user/0, in two shapes: XDG_RUNTIME_DIR UNSET (a package-build chroot) and
## XDG_RUNTIME_DIR=/run/user/0 without logind having created it (sudo /
## pam_systemd, a real upgrade, a Qubes TemplateVM). helper-scripts' lockfile.sh
## creates root's own 0700 /run/user/0 on demand in both. It creates no other
## directory: a missing foreign runtime dir must be refused.
##
## Faithful: runs the REAL sandbox-update-torbrowser as root (the postinst entry
## point) with /run/user/0 absent. The script fails later (no Tor Browser
## download in the test env) -- irrelevant here; only the self-lock is under test.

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


def _run_without_logind(xdg):
    """Run the real script in a private mount namespace with an empty /run/user.

    Neither lockfile.sh's on-demand /run/user/0 nor this test touches the host's
    /run/user, which a real root logind session may own. The script resolves the
    'tb-updater' account before it locks, so the namespace provides one."""
    inner = (
        'accounts="$(mktemp -d)" || exit 99\n'
        'for db in passwd group; do\n'
        '  cp -- "/etc/${db}" "${accounts}/${db}" || exit 99\n'
        'done\n'
        'if ! id -u tb-updater >/dev/null 2>&1; then\n'
        '  printf "%s\\n" "tb-updater:x:64999:64999::/nonexistent:/usr/sbin/nologin"'
        ' >> "${accounts}/passwd"\n'
        '  printf "%s\\n" "tb-updater:x:64999:" >> "${accounts}/group"\n'
        'fi\n'
        'mount --bind "${accounts}/passwd" /etc/passwd || exit 99\n'
        'mount --bind "${accounts}/group" /etc/group || exit 99\n'
        'mount -t tmpfs tmpfs /run/user || exit 99\n'
        '"$1" --postinst\n'
        'rc=$?\n'
        'test -d /run/user/0 && printf "%s\\n" "DM_RUNUSER0_CREATED"\n'
        'find /run/user -mindepth 1 -maxdepth 1 ! -name 0'
        ' -printf "DM_OTHER_CREATED %f\\n"\n'
        'umount /etc/passwd /etc/group\n'
        'rm -r -- "${accounts}"\n'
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
    return proc.returncode, proc.stdout + proc.stderr


@pytest.mark.parametrize("xdg", ["", "/run/user/0"])
def test_self_lock_without_logind(xdg):
    _, output = _run_without_logind(xdg)
    ## Positive control: execution reached the lock, not an earlier failure.
    assert "DM_RUNUSER0_CREATED" in output, output
    assert "DM_OTHER_CREATED" not in output, output
    assert LOCK_ERROR not in output, output


def test_missing_foreign_runtime_dir_is_refused():
    returncode, output = _run_without_logind(
        "/run/user/nonexistent-tb-lock-test")
    assert returncode == 1, output
    assert LOCK_ERROR in output, output
    assert "DM_RUNUSER0_CREATED" not in output, output
    assert "DM_OTHER_CREATED" not in output, output


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
