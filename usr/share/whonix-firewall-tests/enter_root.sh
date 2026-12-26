#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Helper of generate_rulesets.sh: bind the system and the package into ROOT and
## run COMMAND there. Must start in a mount namespace of its own.
## chroot and not bwrap: Docker denies pivot_root, even to root.
##
## Usage: enter_root.sh ROOT FIREWALL_REPO HELPER_SCRIPTS COMMAND...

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
shift 3

if [ "$(readlink -- /proc/self/ns/mnt)" = "$(readlink -- "/proc/${PPID}/ns/mnt")" ]; then
  printf '%s\n' "FATAL: $0: not in a mount namespace of its own" >&2
  exit 1
fi

bind_ro() {
  local source="$1" target="${root}$2"
  mkdir --parents -- "${target}"
  mount --rbind --options ro=recursive -- "${source}" "${target}"
}

for dir in /usr/bin /usr/sbin /usr/lib /usr/lib64 /etc/alternatives /dev /proc; do
  if [ -d "${dir}" ]; then
    bind_ro "${dir}" "${dir}"
  fi
done
bind_ro "${helper_scripts}" /usr/libexec/helper-scripts
bind_ro "${firewall_repo}/usr/libexec/whonix-firewall" /usr/libexec/whonix-firewall
bind_ro "${firewall_repo}/usr/bin" /package

## Without capabilities not even a broken dry run can change the host firewall,
## remount the binds writable or leave through /proc. Real root still has to
## execute a checkout owned by another user.
chroot "${root}" /usr/bin/setpriv --bounding-set=-all,+dac_override --inh-caps=-all -- \
  /usr/bin/env --ignore-environment PATH=/usr/sbin:/usr/bin LC_ALL=C "$@"
