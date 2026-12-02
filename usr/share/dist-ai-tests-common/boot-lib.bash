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

## Print EVERY free /dev/nbdN (a used one has a non-zero size), one per line, so the
## caller can try qemu-nbd --connect on each in turn -- the connect is the atomic
## claim. Emitting the whole candidate set (not just the first) closes the TOCTOU
## where two concurrent lanes pick the same device before either connects. Prints
## nothing + returns 1 when none is free.
bl_pick_free_nbd() {
  local dev found=1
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
      found=0
    fi
  done
  return "${found}"
}

## Disconnect <dev> and VERIFY the export is actually gone, by the kernel's OWN connection
## marker -- not by signals that lie here:
##   - qemu-nbd --disconnect exits 0 even when the NBD_DISCONNECT ioctl was ignored, and
##     non-zero only when it cannot open() the node, so its exit status proves nothing.
##   - device SIZE is ambiguous: a connected 0-byte image also reads size 0, and a failed
##     getsize64 is absence-of-evidence, not evidence of release.
## /sys/block/nbdN/pid holds the client PID while a qemu-nbd export is attached and the
## kernel removes it on release -- an UNAMBIGUOUS present/absent signal. An absent marker
## (including a vanished node or an unloaded module) means not-attached -> released, so a
## stale handle never wedges; a present marker means still-attached -> keep (fail-closed).
## Poll briefly to let an async disconnect settle. Base overridable for hostless tests (a
## trusted-env test seam). Returns 0 iff the device is confirmed released.
bl_nbd_disconnect_verified() {
  local dev="$1" settle=0 pidfile
  pidfile="${BL_NBD_SYS_BLOCK:-/sys/block}/${dev##*/}/pid"
  qemu-nbd --disconnect "${dev}" &>/dev/null || true
  while :; do
    [ -e "${pidfile}" ] || return 0
    [ "${settle}" -ge 5 ] && return 1
    sleep 1
    settle=$(( settle + 1 ))
  done
}

## Roll back the nbd connection made by bl_nbd_attach_rootfs: disconnect and, ONLY once
## the device is CONFIRMED free, drop bl_nbd_dev. If it will not release KEEP the handle
## so bl_cleanup can retry -- clearing it blind would strand a still-attached device.
bl_nbd_rollback_dev() {
  [ -n "${bl_nbd_dev}" ] || return 0
  if bl_nbd_disconnect_verified "${bl_nbd_dev}"; then
    bl_nbd_dev=''
    return 0
  fi
  ## Device will not release -> signal OPERATIONAL failure so a caller can escalate its
  ## graded rc; the handle is KEPT for bl_cleanup to retry.
  return 2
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
  local overlay="$1" root_part part dev
  ## A leftover handle from a prior failed teardown (one bl_cleanup still owes a retry)
  ## must be released BEFORE a fresh attach -- the blind claim below would overwrite it
  ## and strand the old device. Release it first; if it will not release, fail
  ## operational (2) and KEEP it (never clobber a handle bl_cleanup still needs).
  if [ -n "${bl_nbd_dev}" ] || [ -n "${bl_nbd_mnt}" ]; then
    if ! bl_nbd_detach; then
      printf '%s\n' "refusing to attach: a prior nbd overlay is still attached" >&2
      return 2
    fi
  fi
  local -a candidates=()
  mapfile -t candidates < <(bl_pick_free_nbd)
  if [ "${#candidates[@]}" -eq 0 ]; then
    printf '%s\n' "no free /dev/nbd device" >&2
    return 1
  fi
  ## The qemu-nbd --connect is the ATOMIC claim: on a lost race (a concurrent lane
  ## just took this device) it fails, so advance to the NEXT free candidate rather
  ## than committing to a device picked blind. bl_nbd_dev is set only on a real claim.
  bl_nbd_dev=''
  for dev in "${candidates[@]}"; do
    if qemu-nbd --connect="${dev}" "${overlay}"; then
      bl_nbd_dev="${dev}"
      break
    fi
  done
  if [ -z "${bl_nbd_dev}" ]; then
    printf '%s\n' "qemu-nbd could not connect any free nbd device" >&2
    return 2
  fi
  ## Settle + re-read the partition table.
  sleep 2
  blockdev --rereadpt "${bl_nbd_dev}" &>/dev/null || true
  partprobe "${bl_nbd_dev}" &>/dev/null || true
  sleep 1
  ## The Whonix/Kicksecure image is GPT: p1 ESP, p2 bios_grub, p3 ext4 root. A generic
  ## cloud image may carry the ext4 root on p1; probe p3/p2/p1 in order. A single ext4 IS
  ## the root (the only shape our images and every fixture produce). With MORE THAN ONE
  ## ext4 (e.g. a separate ext4 /boot beside the root) positional-first could pick the
  ## non-root one, so disambiguate by the OS-root marker: mount each candidate read-only
  ## and prefer the one carrying both /etc and /usr (mirrors usr/bin/image-mount); fall
  ## back to the first in p-order if none carries it or the probe mount cannot run.
  local -a ext4_parts=()
  for part in "${bl_nbd_dev}p3" "${bl_nbd_dev}p2" "${bl_nbd_dev}p1"; do
    if [ "$(blkid -o value -s TYPE "${part}" 2>/dev/null)" = 'ext4' ]; then
      ext4_parts+=( "${part}" )
    fi
  done
  root_part=''
  if [ "${#ext4_parts[@]}" -eq 1 ]; then
    root_part="${ext4_parts[0]}"
  elif [ "${#ext4_parts[@]}" -gt 1 ]; then
    local probe_dir cand
    if probe_dir="$(mktemp --directory)"; then
      for cand in "${ext4_parts[@]}"; do
        if mount -o ro,nodev,nosuid,noexec,nosymfollow "${cand}" "${probe_dir}" 2>/dev/null; then
          if [ -d "${probe_dir}/etc" ] && [ -d "${probe_dir}/usr" ]; then
            umount "${probe_dir}" &>/dev/null || true
            root_part="${cand}"
            break
          fi
          umount "${probe_dir}" &>/dev/null || true
        fi
      done
      rmdir "${probe_dir}" &>/dev/null || true
    fi
    [ -n "${root_part}" ] || root_part="${ext4_parts[0]}"
  fi
  if [ -z "${root_part}" ]; then
    ## No ext4 root is an ENVIRONMENT gap (rc 1). But if the rollback cannot release the
    ## device that is OPERATIONAL (rc 2) -- escalate so the caller FAILs over a stranded
    ## device rather than silently skipping; keep rc 1 only when it released cleanly.
    if ! bl_nbd_rollback_dev; then
      printf '%s\n' "no ext4 root, and the nbd device would not release" >&2
      return 2
    fi
    printf '%s\n' "no ext4 root partition in the image" >&2
    return 1
  fi
  if ! bl_nbd_mnt="$(mktemp --directory)" || [ -z "${bl_nbd_mnt}" ]; then
    bl_nbd_mnt=''
    bl_nbd_rollback_dev
    printf '%s\n' "mktemp could not create the nbd mount dir" >&2
    return 2
  fi
  if ! mount "${root_part}" "${bl_nbd_mnt}"; then
    ## mount(8) can exit non-zero AFTER mount(2) already succeeded -- exit 16 (MNT_EX_FILEIO):
    ## mounted, but a utab update / post-mount chown/chmod/idmap/namespace step failed -- so the
    ## fs may be LIVE. Tear down through bl_nbd_detach, which probes the real mount state (umounts
    ## a live mount, fails closed + KEEPS both handles if it is busy) before releasing the device.
    ## A blind rollback would disconnect the nbd node out from under a live ext4 mount (fail-open).
    if ! bl_nbd_detach; then
      printf '%s\n' "could not mount ${root_part}, and its overlay would not release" >&2
      return 2
    fi
    printf '%s\n' "could not mount ${root_part}" >&2
    return 2
  fi
  printf '%s\n' "${bl_nbd_mnt}"
}

## True ONLY when <dir> is DEFINITIVELY not a mountpoint: `mountpoint -q` exits 32 (the path
## exists and is not a mount). Exit 0 = still mounted; exit 1 = a stat failure (ENOENT, EACCES,
## EIO, a shadowed mount, ...). FAIL CLOSED on every non-32 result, so a caller never drops a
## handle over a mount it could not disprove.
## Deliberately NO `[ -e ]`/ENOENT shortcut: `test`/`stat` cannot tell ENOENT from an existing-
## but-unprobeable or shadowed LIVE mount -- both fail stat identically -- so shortcutting a
## stat failure to "absent" would be a FAIL-OPEN (disconnect over a live mount). The only cost
## of fail-closed -- a wedge on a handle that points at an already-removed dir -- is removed at
## the SOURCE: bl_nbd_detach clears bl_nbd_mnt BEFORE removing its dir (and the attach
## mount-failure path tears down through bl_nbd_detach too), so the handle is never left set over
## a vanished path for a re-entrant detach (an EXIT-trap fired by SIGTERM mid-teardown) to choke on.
bl_mount_absent() {
  local rc
  mountpoint -q "$1"
  rc=$?
  [ "${rc}" -eq 32 ]
}

## Flush + detach the nbd overlay mounted by bl_nbd_attach_rootfs (call after
## seeding, before the boot -- a mounted overlay cannot also back the guest disk).
## FAIL-CLOSED: a handle is cleared ONLY once its resource is actually released, and
## a genuine detach failure returns non-zero (reason on stderr). So a MID-FLOW caller
## can refuse to boot over a still-attached overlay, and bl_cleanup can retry at
## teardown. Returns 0 only when fully torn down.
bl_nbd_detach() {
  if [ -n "${bl_nbd_mnt}" ]; then
    if ! bl_mount_absent "${bl_nbd_mnt}"; then
      sync
      ## NO lazy umount: `umount -l` returns 0 and clears the mountpoint flag WITHOUT
      ## releasing the device, so the fail-closed check below would pass while the
      ## overlay is still held (open fds + a live superblock over the nbd node) and the
      ## caller would boot over it. A busy mount must fail-closed, never be lazily hidden.
      umount "${bl_nbd_mnt}" &>/dev/null || true
    fi
    ## Not DEFINITIVELY unmounted after the umount (still mounted, OR the probe errored)
    ## -> detach failed; KEEP both handles and let the caller/bl_cleanup retry. Only a
    ## confirmed-absent mount may proceed to clear -- an inspection error must never read
    ## as "unmounted" and drop a handle over a still-live mount.
    if ! bl_mount_absent "${bl_nbd_mnt}"; then
      printf '%s\n' "could not confirm ${bl_nbd_mnt} is unmounted" >&2
      return 2
    fi
    ## Clear the handle BEFORE removing its dir. A SIGTERM between the two runs the EXIT-trap's
    ## bl_cleanup -> bl_nbd_detach again; a re-entry that found bl_nbd_mnt still pointing at the
    ## just-removed dir would wedge (fail-closed mount probe returns non-32 on the vanished path)
    ## and leak the still-connected qemu-nbd client. Clearing first makes the re-entry skip the
    ## mount block and go straight to the device disconnect below.
    local mnt="${bl_nbd_mnt}"
    bl_nbd_mnt=''
    rmdir "${mnt}" &>/dev/null || true
  fi
  if [ -n "${bl_nbd_dev}" ]; then
    ## Verify the device actually went free (size 0), not just that qemu-nbd exited 0 --
    ## a disconnect whose ioctl was ignored still exits 0 while the overlay stays attached.
    if bl_nbd_disconnect_verified "${bl_nbd_dev}"; then
      bl_nbd_dev=''
    else
      printf '%s\n' "could not disconnect ${bl_nbd_dev} (device still attached)" >&2
      return 2
    fi
  fi
  return 0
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
  ## The rootfs is an untrusted mounted guest image: a symlink planted at a leaf we write
  ## would be FOLLOWED by install/redirect, redirecting the write onto a HOST path. Remove
  ## any symlink sitting at each exact target first (rm removes the link, never follows it),
  ## then create. Intermediate parent dirs are out of scope (our own built test images).
  mkdir --parents "${rootfs}/usr/local/bin"
  safe-rm --force -- "${rootfs}${exec_guest}"
  install -m 0755 -- "${guest_exec_host_path}" "${rootfs}${exec_guest}"
  unit="${rootfs}/etc/systemd/system/${unit_name}.service"
  mkdir --parents "${rootfs}/etc/systemd/system"
  safe-rm --force -- "${unit}"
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
## (it owns which domains it defined). Best-effort at teardown: a detach that still
## fails here is only logged (handles kept) -- it must not abort the caller's trap
## before it removes its own temp dirs. Mid-flow callers check bl_nbd_detach directly.
bl_cleanup() {
  bl_virtiofsd_stop
  bl_nbd_detach || true
}
