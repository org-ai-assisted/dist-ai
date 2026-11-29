#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Shared boot plumbing for the libvirt-dist test lanes: seed a throwaway qcow2
## OVERLAY over a base image (the backing image is never written), attach a 9p or
## virtiofs shared folder, boot it headless under a direct qemu, and read back the
## evidence a one-shot in-guest OBSERVER wrote into the share. Agentless: no guest
## login, no qemu-guest-agent, no sshd -- the observer is a seeded systemd unit, so
## the lane is deterministic with no console scripting. Factored out of
## boot_shared_mount_test.sh so boot_shared_mount_test.sh and transfer_matrix_test.sh
## share ONE implementation (dist-ai CLAUDE.md: shared setup belongs in a sourced
## helper, not copy-pasted per suite).
##
## Transport-parameterized: 9p accessmode=mapped (the default libvirt-dist attaches,
## mount-shared's fallback) and virtiofs (virtiofsd + memfd shared memory, the
## opt-in transport mount-shared tries first). The caller owns the OBSERVER script
## content and the assertions; this lib owns nbd/overlay/mount, the qemu device
## assembly, virtiofsd lifecycle, and sha/sentinel reconciliation helpers.
##
## Module state (set by bl_* below, torn down by bl_cleanup): the caller need not
## track nbd/virtiofsd handles. Each bl_* function prints its reason to stderr and
## returns non-zero on an environment gap, so the CALLER decides the skip code +
## carries the R-220 ## style-ok: allow-skip waiver at its own exit site.
##
## Pure sourced-only fragment: functions + state init only, no strict-mode preamble
## and no was_executed guard.
## style-ok: no-strict -- sourced-only fragment

bl_nbd_dev=''
bl_nbd_mnt=''
bl_virtiofsd_pid=''
bl_virtiofsd_sock=''
bl_virtiofsd_dir=''

## --- nbd overlay seed ---------------------------------------------------------

## Pick the first free /dev/nbdN (a used one has a non-zero size). Prints the dev
## path; returns 1 if none is free.
bl_pick_free_nbd() {
  local dev
  modprobe nbd max_part=16 &>/dev/null || true
  for dev in /dev/nbd*; do
    case "${dev}" in
      *p[0-9]*)
        continue
        ;;
    esac
    [ -b "${dev}" ] || continue
    if [ "$(blockdev --getsize64 "${dev}" 2>/dev/null || printf '%s\n' 0)" = '0' ]; then
      printf '%s\n' "${dev}"
      return 0
    fi
  done
  return 1
}

## Attach <overlay> over nbd, find its ext4 root partition, mount it. Sets
## bl_nbd_dev + bl_nbd_mnt and prints the mount dir on success. Return code is
## graded so a caller can map it (reason always on stderr) -- this function is
## usually invoked on the LHS of || / in a condition, where errexit is DISABLED in
## its body, so every hard step is checked EXPLICITLY (an unchecked failure would
## otherwise fall through and mis-report):
##   0  attached + mounted
##   1  ENVIRONMENT GAP (no free nbd / no ext4 root) -- caller SKIPs
##   2  OPERATIONAL FAILURE (qemu-nbd/mktemp/mount failed) -- caller FAILs, never a
##      silent skip (preserves the pre-refactor errexit-abort behaviour)
bl_nbd_attach_rootfs() {
  local overlay="$1" root_part part
  bl_nbd_dev="$(bl_pick_free_nbd)" || {
    printf '%s\n' "no free /dev/nbd device" >&2
    return 1
  }
  if ! qemu-nbd --connect="${bl_nbd_dev}" "${overlay}"; then
    printf '%s\n' "qemu-nbd could not connect ${bl_nbd_dev}" >&2
    bl_nbd_dev=''
    return 2
  fi
  ## Settle + re-read the partition table.
  sleep 2
  blockdev --rereadpt "${bl_nbd_dev}" &>/dev/null || true
  partprobe "${bl_nbd_dev}" &>/dev/null || true
  sleep 1
  ## The Whonix/Kicksecure image is GPT: p1 ESP, p2 bios_grub, p3 ext4 root. A
  ## generic cloud image may carry the ext4 root on p1; probe p3/p2/p1 in order.
  root_part=''
  for part in "${bl_nbd_dev}p3" "${bl_nbd_dev}p2" "${bl_nbd_dev}p1"; do
    if [ "$(blkid -o value -s TYPE "${part}" 2>/dev/null)" = 'ext4' ]; then
      root_part="${part}"
      break
    fi
  done
  if [ -z "${root_part}" ]; then
    qemu-nbd --disconnect "${bl_nbd_dev}" &>/dev/null || true
    bl_nbd_dev=''
    printf '%s\n' "no ext4 root partition in the image" >&2
    return 1
  fi
  if ! bl_nbd_mnt="$(mktemp --directory)" || [ -z "${bl_nbd_mnt}" ]; then
    qemu-nbd --disconnect "${bl_nbd_dev}" &>/dev/null || true
    bl_nbd_dev=''
    bl_nbd_mnt=''
    printf '%s\n' "mktemp could not create the nbd mount dir" >&2
    return 2
  fi
  if ! mount "${root_part}" "${bl_nbd_mnt}"; then
    rmdir "${bl_nbd_mnt}" &>/dev/null || true
    qemu-nbd --disconnect "${bl_nbd_dev}" &>/dev/null || true
    bl_nbd_mnt=''
    bl_nbd_dev=''
    printf '%s\n' "could not mount ${root_part}" >&2
    return 2
  fi
  printf '%s\n' "${bl_nbd_mnt}"
}

## Flush + detach the nbd overlay mounted by bl_nbd_attach_rootfs (call after
## seeding, before the boot -- a mounted overlay cannot also back the guest disk).
bl_nbd_detach() {
  if [ -n "${bl_nbd_mnt}" ] && mountpoint -q "${bl_nbd_mnt}"; then
    sync
    umount "${bl_nbd_mnt}" &>/dev/null || umount -l "${bl_nbd_mnt}" &>/dev/null || true
  fi
  [ -z "${bl_nbd_mnt}" ] || rmdir "${bl_nbd_mnt}" &>/dev/null || true
  [ -z "${bl_nbd_dev}" ] || qemu-nbd --disconnect "${bl_nbd_dev}" &>/dev/null || true
  bl_nbd_mnt=''
  bl_nbd_dev=''
}

## Seed a one-shot observer: install <guest_exec_host_path> into the mounted rootfs
## <rootfs> at /usr/local/bin/<basename>, write a <unit_name>.service that runs it
## after the share mount, and wire it into multi-user.target.wants. The caller has
## already written the observer script (its content is test-specific); this writes
## the generic unit + enablement so the observer runs once at boot and powers off.
bl_seed_observer_unit() {
  local rootfs="$1" guest_exec_host_path="$2" unit_name="$3"
  local base exec_guest unit
  base="$(basename -- "${guest_exec_host_path}")"
  exec_guest="/usr/local/bin/${base}"
  mkdir --parents "${rootfs}/usr/local/bin"
  install -m 0755 -- "${guest_exec_host_path}" "${rootfs}${exec_guest}"
  unit="${rootfs}/etc/systemd/system/${unit_name}.service"
  {
    printf '%s\n' '[Unit]'
    printf '%s\n' "Description=${unit_name} (dist-ai boot observer)"
    printf '%s\n' 'After=mnt-shared-kvm.service systemd-user-sessions.service network.target'
    printf '%s\n' 'Wants=mnt-shared-kvm.service'
    printf '%s\n' ''
    printf '%s\n' '[Service]'
    printf '%s\n' 'Type=oneshot'
    printf '%s\n' "ExecStart=${exec_guest}"
    printf '%s\n' 'TimeoutStartSec=180'
    printf '%s\n' 'RemainAfterExit=yes'
    printf '%s\n' ''
    printf '%s\n' '[Install]'
    printf '%s\n' 'WantedBy=multi-user.target'
  } > "${unit}"
  mkdir --parents "${rootfs}/etc/systemd/system/multi-user.target.wants"
  ln --symbolic --force "../${unit_name}.service" \
    "${rootfs}/etc/systemd/system/multi-user.target.wants/${unit_name}.service"
}

## --- qemu boot ----------------------------------------------------------------

## Locate a virtiofsd binary (standalone Rust daemon). Prints its path; returns 1
## (reason on stderr) when none is installed -- the caller skips the virtiofs cells.
bl_virtiofsd_locate() {
  local cand resolved
  for cand in virtiofsd /usr/libexec/virtiofsd /usr/lib/qemu/virtiofsd /usr/lib/virtiofsd; do
    case "${cand}" in
      /*)
        if [ -x "${cand}" ]; then
          printf '%s\n' "${cand}"
          return 0
        fi
        ;;
      *)
        resolved="$(type -P "${cand}" 2>/dev/null)"
        if [ -n "${resolved}" ]; then
          printf '%s\n' "${resolved}"
          return 0
        fi
        ;;
    esac
  done
  printf '%s\n' "virtiofsd not installed" >&2
  return 1
}

## PURE: print (one qemu arg per line) the device-assembly args for <transport>.
## No side effects -- the fast-path unit test asserts the token set directly.
##   bl_qemu_transport_args 9p <share_dir> <fmode> <dmode>
##   bl_qemu_transport_args virtiofs <virtiofsd_sock> <mem_mib>
## 9p reproduces EXACTLY what libvirt-dist attaches (security_model=mapped,
## mount_tag=shared); virtiofs needs a memfd shared-memory backend + a numa node
## over it (vhost-user-fs cannot map guest RAM otherwise).
bl_qemu_transport_args() {
  local transport="$1"
  case "${transport}" in
    9p)
      local share_dir="$2" fmode="${3:-0640}" dmode="${4:-0750}"
      printf '%s\n' '-fsdev'
      printf '%s\n' "local,id=fsdev0,path=${share_dir},security_model=mapped,fmode=${fmode},dmode=${dmode}"
      printf '%s\n' '-device'
      printf '%s\n' 'virtio-9p-pci,fsdev=fsdev0,mount_tag=shared'
      ;;
    virtiofs)
      local sock="$2" mem="$3"
      printf '%s\n' '-chardev'
      printf '%s\n' "socket,id=virtiofs0,path=${sock}"
      printf '%s\n' '-device'
      printf '%s\n' 'vhost-user-fs-pci,chardev=virtiofs0,tag=shared'
      printf '%s\n' '-object'
      printf '%s\n' "memory-backend-memfd,id=virtiofsmem,size=${mem}M,share=on"
      printf '%s\n' '-numa'
      printf '%s\n' 'node,memdev=virtiofsmem'
      ;;
    *)
      printf '%s\n' "bl_qemu_transport_args: unknown transport '${transport}'" >&2
      return 1
      ;;
  esac
}

## Boot <overlay> headless under a direct qemu with the <transport> share on
## <share_dir>, routing the guest serial to <serial_log>. For virtiofs, starts a
## virtiofsd for <share_dir> first (tracked in module state, stopped by bl_cleanup).
## umask 0002 matches libvirtd's process umask so a guest-created host inode's mode
## reflects the attach fmode the SAME way production does. Returns qemu's own rc;
## the caller treats boot failure as "no observer result" and ignores it (|| true).
##   bl_boot_direct_qemu <overlay> <serial_log> <timeout> <mem_mib> <transport> <share_dir> [fmode] [dmode]
bl_boot_direct_qemu() {
  local overlay="$1" serial_log="$2" timeout_s="$3" mem="$4" transport="$5" share_dir="$6"
  local fmode="${7:-0640}" dmode="${8:-0750}"
  local accel='tcg'
  [ -w /dev/kvm ] && accel='kvm'
  local -a transport_args=()
  if [ "${transport}" = 'virtiofs' ]; then
    local vfsd
    vfsd="$(bl_virtiofsd_locate)" || return 70
    if ! bl_virtiofsd_dir="$(mktemp --directory)" || [ -z "${bl_virtiofsd_dir}" ]; then
      printf '%s\n' "virtiofsd: could not create its runtime dir" >&2
      return 71
    fi
    bl_virtiofsd_sock="${bl_virtiofsd_dir}/virtiofsd.sock"
    ## Rootless, owned by our uid; --sandbox none keeps a single shared-dir export
    ## simple (multi-account idmap is a separate, waived concern in the matrix).
    "${vfsd}" --socket-path="${bl_virtiofsd_sock}" --shared-dir="${share_dir}" --sandbox none &>"${bl_virtiofsd_dir}/virtiofsd.log" &
    bl_virtiofsd_pid="$!"
    ## Wait for the socket to appear so qemu's chardev connect does not race.
    local waited=0
    while [ ! -S "${bl_virtiofsd_sock}" ] && [ "${waited}" -lt 20 ]; do
      sleep 0.5
      waited=$(( waited + 1 ))
    done
    if [ ! -S "${bl_virtiofsd_sock}" ]; then
      printf '%s\n' "virtiofsd did not create its socket" >&2
      bl_virtiofsd_stop
      return 71
    fi
    mapfile -t transport_args < <(bl_qemu_transport_args virtiofs "${bl_virtiofsd_sock}" "${mem}")
  else
    mapfile -t transport_args < <(bl_qemu_transport_args 9p "${share_dir}" "${fmode}" "${dmode}")
  fi
  local rc=0
  ( umask 0002
    timeout --kill-after=10 "${timeout_s}" qemu-system-x86_64 \
      -machine q35 -accel "${accel}" \
      -m "${mem}" -smp 2 \
      -drive file="${overlay}",if=virtio,format=qcow2 \
      "${transport_args[@]}" \
      -netdev user,id=n0 -device virtio-net-pci,netdev=n0 \
      -nographic -no-reboot </dev/null >"${serial_log}" 2>&1 ) || rc="$?"
  return "${rc}"
}

## Stop the virtiofsd started by bl_boot_direct_qemu and remove its socket dir.
bl_virtiofsd_stop() {
  if [ -n "${bl_virtiofsd_pid}" ] && kill -0 "${bl_virtiofsd_pid}" 2>/dev/null; then
    kill "${bl_virtiofsd_pid}" 2>/dev/null || true
    wait "${bl_virtiofsd_pid}" 2>/dev/null || true
  fi
  [ -z "${bl_virtiofsd_dir}" ] || safe-rm --recursive --force -- "${bl_virtiofsd_dir}" 2>/dev/null || true
  bl_virtiofsd_pid=''
  bl_virtiofsd_sock=''
  bl_virtiofsd_dir=''
}

## --- evidence reconciliation --------------------------------------------------

## Read a 'KEY: value' field from an observer result file (first match).
bl_probe_field() {
  sed -n "s/^$1: //p" "$2" | head -n 1
}

## PURE: print the sha256 hex of <file> (field 1 of sha256sum), nothing else.
bl_sha256() {
  sha256sum -- "$1" | cut -d' ' -f1
}

## PURE: return 0 iff every argument is distinct (guards a payload-reuse bug where
## one cell's bytes leak into another). Empty / single arg is trivially distinct.
bl_all_distinct() {
  local seen=() a b
  for a in "$@"; do
    for b in "${seen[@]}"; do
      [ "${a}" = "${b}" ] && return 1
    done
    seen+=( "${a}" )
  done
  return 0
}

## PURE: return 0 iff <file> exists and contains the sentinel <token> on a line of
## its own. The observer writes the sentinel LAST, so its absence means the observer
## did not run to completion -- a HARD FAIL for the caller, never a pass on the cells
## that happened to be present.
bl_sentinel_present() {
  local file="$1" token="$2"
  [ -f "${file}" ] || return 1
  grep --quiet --line-regexp --fixed-strings "${token}" "${file}"
}

## Tear down everything this lib may have started (nbd overlay + virtiofsd). Safe to
## call unconditionally from the caller's trap; domain undefine stays with the caller
## (it owns which domains it defined).
bl_cleanup() {
  bl_virtiofsd_stop
  bl_nbd_detach
}
