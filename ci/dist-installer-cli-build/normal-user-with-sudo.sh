#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## CI setup: create an unprivileged 'user' with passwordless sudo, so the
## installer runs as a normal user the way it does on a real system.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

## enforce_dir_mode <dir> <numeric-mode>: set the permission bits AND strip setuid/setgid.
## GNU chmod PRESERVES a directory's setuid/setgid bits even for a numeric mode with an explicit
## leading zero -- `chmod 0711` on a dir that is 2711/6711 leaves the special bits in place -- so a
## numeric chmod ALONE cannot guarantee the lock-dir parent is free of an inherited (setgid parent)
## or pre-planted 06000. Clear them with a symbolic op so the hardening is absolute. The strip is
## baked in here so no caller has to remember it.
enforce_dir_mode() {
  local dir="$1" mode="$2"
  chmod "${mode}" -- "${dir}"
  chmod u-s,g-s -- "${dir}"
}

## The regression test (dist-ai-registry-tests/flocker_mode_strips_special_test.sh) SOURCES this
## script to exercise enforce_dir_mode in isolation; stop before the root-only CI setup. Probe
## sourced-vs-executed with a subshell `return` rather than `${BASH_SOURCE[0]}`: BASH_SOURCE is
## UNSET when the script is fed on stdin (`bash < script.sh`), which `set -o nounset` aborts on,
## and a bare top-level `return` is itself invalid when executed. The probe reads no variable and
## runs the `return` only in the sourced case.
if (return 0 2>/dev/null); then
  return 0
fi

if test -f /etc/debian_version; then
   ## Debian trixie needs "--comment"; older Debian needs "--gecos".
   adduser --comment "" --disabled-password user || adduser --gecos "" --disabled-password user
   usermod -aG sudo user
   printf '%s\n' "%sudo ALL=(ALL) NOPASSWD: ALL" | tee /etc/sudoers.d/user
elif test -f /etc/fedora-release; then
   adduser user
   usermod -aG wheel user
   printf '%s\n' "%wheel ALL=(ALL) NOPASSWD: ALL" | tee /etc/sudoers.d/user
else
   exit 1
fi

## The installer takes a per-user concurrency lock (helper-scripts lockfile.sh)
## whose self-lock dir is /run/flocker/${EUID} under the ROOT-OWNED /run/flocker
## (mode 0711), NOT the user-owned /run/user/${EUID}. A CI container has no logind
## session + user-runtime-dir@.service to provision it, and a non-root caller fails
## closed by design, so create it here as root -- what the drop-in does in production.
user_uid="$(id --user user)"
## Refuse a pre-planted symlink at the lock path: the chmod/chown below DEREFERENCE a symlink
## (default chown/chmod follow links), so a `/run/flocker -> /home` link would hand the TARGET
## to root:root 0711. A symlink here is never legitimate in the fresh build container -- FAIL
## LOUD on the anomaly rather than silently following or deleting it.
if [ -L /run/flocker ]; then
  printf '%s\n' "refusing: /run/flocker is a symlink (unexpected in the build container)" >&2
  exit 1
fi
## -m applies to the deepest component only; /run exists and /run/flocker is made
## first, so no intermediate dir takes a default mode here.
## style-ok: allow-mkdir-then-chmod -- /run pre-exists so this is a single-component create (no parent widened); the chmod below enforces 0711 on a pre-existing dir that mkdir --parents --mode leaves unchanged
# shellcheck disable=SC2174
mkdir --parents --mode=0711 -- /run/flocker
## mkdir --parents does NOT reset mode OR ownership of an already-existing dir, so enforce both
## on a pre-existing /run/flocker. The lock dir's security invariant is a ROOT-owned 0711 parent
## (else a pre-existing owner could swap the per-uid lock dirs). chown BEFORE chmod: once root
## owns it the prior owner can no longer race a `chmod 0777` into the window between the two root
## steps, which would leave the dir root:root but world-writable.
chown root:root -- /run/flocker
enforce_dir_mode /run/flocker 0711
## Same symlink refusal for the per-uid leaf before its chown/chmod dereference it.
if [ -L "/run/flocker/${user_uid}" ]; then
  printf '%s\n' "refusing: /run/flocker/${user_uid} is a symlink (unexpected in the build container)" >&2
  exit 1
fi
# shellcheck disable=SC2174
mkdir --parents --mode=0700 -- "/run/flocker/${user_uid}"
## Set the group too (not a bare `chown user`): a pre-existing group on a pre-existing leaf would
## otherwise survive. The trailing-colon form sets the user's PRIMARY group -- NOT a hardcoded
## `user:user`, which fails under errexit where adduser USERGROUPS=no gives no same-named group.
chown user: -- "/run/flocker/${user_uid}"
enforce_dir_mode "/run/flocker/${user_uid}" 0700
