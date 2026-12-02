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
## -m applies to the deepest component only; /run exists and /run/flocker is made
## first, so no intermediate dir takes a default mode here.
## style-ok: allow-mkdir-then-chmod -- /run pre-exists so this is a single-component create (no parent widened); the chmod below enforces 0711 on a pre-existing dir that mkdir --parents --mode leaves unchanged
# shellcheck disable=SC2174
mkdir --parents --mode=0711 -- /run/flocker
## mkdir --parents does NOT reset mode OR ownership of an already-existing dir, so enforce both
## on a pre-existing /run/flocker (belt-and-suspenders, like the per-uid subdir below). The lock
## dir's security invariant is a ROOT-owned 0711 parent: a pre-existing user-owned /run/flocker
## would otherwise let that user create/replace the per-uid lock dirs under it.
chmod 0711 -- /run/flocker
chown root:root -- /run/flocker
# shellcheck disable=SC2174
mkdir --parents --mode=0700 -- "/run/flocker/${user_uid}"
chown user -- "/run/flocker/${user_uid}"
chmod 0700 -- "/run/flocker/${user_uid}"
