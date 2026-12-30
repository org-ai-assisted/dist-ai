#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Helper of apparmor_enforce_test.sh: run COMMAND on a system that has the
## package installed, then write the generated and the loaded ruleset to OUTPUT.
##
## LAYERS holds the folders 'usr' and 'etc' of the package, ROLE_LAYER the same
## folders with the files that select the role.
##
## pivot_root and not chroot: AppArmor matches paths as seen from the root of the
## mount namespace.
##
## Must start as root, in mount, network and PID namespaces of its own.
##
## Usage: apparmor_root.sh ROOT LAYERS ROLE_LAYER OUTPUT COMMAND...

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C
export PATH="/usr/sbin:/usr/bin"

root="$1"
layers="$2"
role_layer="$3"
output="$4"
shift 4

if [ "$$" != "1" ]; then
  printf '%s\n' "FATAL: $0: not in a PID namespace of its own" >&2
  exit 1
fi

mount --types tmpfs --options mode=0755 tmpfs "${root}"
mkdir -- "${root}"/{dev,etc,home,mnt,proc,root,run,sys,tmp,usr,var}
chmod -- 1777 "${root}/tmp"
## Not accessible to root without a capability.
install --directory --mode=0700 --owner=nobody -- "${root}/home/user"
ln --symbolic -- usr/bin usr/sbin usr/lib usr/lib64 "${root}"

mount --types overlay --options "ro,lowerdir=${role_layer}/usr:${layers}/usr:/usr" overlay "${root}/usr"
mount --types overlay --options "ro,lowerdir=${role_layer}/etc:${layers}/etc:/etc" overlay "${root}/etc"
mount --types proc proc "${root}/proc"
mount --rbind -- /dev "${root}/dev"
mount --rbind -- /sys "${root}/sys"
mount --bind -- "${output}" "${root}/mnt"

mkdir --parents -- "${root}/run/lock" "${root}/run/qubes" "${root}/run/systemd" "${root}/var/lib" "${root}/var/log" "${root}/var/tmp"
ln --symbolic -- /run "${root}/var/run"
## systemctl and the journal of the machine. The service is not installed there.
mount --rbind -- /run/systemd "${root}/run/systemd"
## qubesdb-read talks to the real QubesDB.
mount --bind -- /run/qubes "${root}/run/qubes"

cd -- "${root}"
pivot_root . .
umount --lazy .
cd /

rc=0
/usr/bin/env --ignore-environment PATH=/usr/sbin:/usr/bin LC_ALL=C "$@" > /mnt/log 2>&1 < /dev/null || rc="$?"
printf '%s\n' "${rc}" > /mnt/rc
if [ -e /var/lib/whonix-firewall/firewall.nft ]; then
  cp -- /var/lib/whonix-firewall/firewall.nft /mnt/generated.nft
fi
nft --stateless list ruleset > /mnt/loaded.nft
