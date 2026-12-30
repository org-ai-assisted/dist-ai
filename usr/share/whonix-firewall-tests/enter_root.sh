#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Helper of generate_rulesets.sh: bind the system and the package into ROOT and
## run COMMAND there, then print FILE of ROOT. The output of COMMAND goes to
## stderr. Must start in a mount namespace of its own.
## chroot and not bwrap: Docker denies pivot_root, even to root.
##
## Usage: enter_root.sh ROOT FIREWALL_REPO HELPER_SCRIPTS FILE COMMAND...

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C
## chroot is in /usr/sbin on Debian, which the PATH of a normal user lacks.
export PATH="${PATH}:/usr/sbin"

root="$1"
firewall_repo="$2"
helper_scripts="$3"
file="$4"
shift 4

if [ "$(readlink -- /proc/self/ns/mnt)" = "$(readlink -- "/proc/${PPID}/ns/mnt")" ]; then
  printf '%s\n' "FATAL: $0: not in a mount namespace of its own" >&2
  exit 1
fi

bind_ro() {
  local source="$1" target="${root}$2"
  mkdir --parents -- "${target}"
  mount --rbind --options ro=recursive -- "${source}" "${target}"
}

for dir in /usr/bin /usr/sbin /usr/lib /usr/lib64 /etc/alternatives; do
  if [ -d "${dir}" ]; then
    bind_ro "${dir}" "${dir}"
  fi
done
## The machine may have the package installed. Its units must not count.
if [ -d "${root}/usr/lib/systemd/system" ]; then
  mkdir -- "${root}/no-units"
  bind_ro "${root}/no-units" /usr/lib/systemd/system
fi
bind_ro "${helper_scripts}" /usr/libexec/helper-scripts
bind_ro "${firewall_repo}/usr/libexec/whonix-firewall" /usr/libexec/whonix-firewall
bind_ro "${firewall_repo}/usr/bin" /package

## Neither /proc, whose links lead to the root of other processes, nor all of
## /dev: a read-only bind does not stop writes through a device file, and real
## root may open the disks. Read-only here stops a chmod of the host's /dev/null.
## Not mknod: a user namespace denies it.
mkdir -- "${root}/dev"
touch -- "${root}/dev/null"
mount --bind --options ro -- /dev/null "${root}/dev/null"

## Without capabilities not even a broken dry run can change the host firewall
## or remount the binds writable. Real root still has to execute a checkout owned
## by another user.
##
## FILE is read in there too: COMMAND may have made it, or a folder above it, a
## symlink, which must not resolve to a file of the host.
##
## Without capabilities, real root may still signal and trace other processes of
## root and connect to services of the host. In namespaces of its own it sees
## none of them, and nothing it starts outlives it. A session of its own keeps
## the caller out of its process group, which it may signal too. It gets no stdin:
## that may be the terminal of the caller, which a session of its own may read and
## reconfigure without being stopped. Stdin is the read-only bind: through a
## descriptor of the host's own /dev/null, fchmod would still reach the host.
## style-ok: R-103 -- the timeout of the caller must kill unshare, not a shell above it
# shellcheck disable=SC2016
exec unshare --pid --net --ipc --fork --kill-child -- \
  chroot "${root}" /usr/bin/setsid /usr/bin/setpriv --bounding-set=-all,+dac_override --inh-caps=-all -- \
  /usr/bin/env --ignore-environment PATH=/usr/sbin:/usr/bin LC_ALL=C \
  /usr/bin/bash -o errexit -c 'file="$1"; shift; "$@" >&2; cat -- "${file}"' \
  enter_root "${file}" "$@" < "${root}/dev/null"
