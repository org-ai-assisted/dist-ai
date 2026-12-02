#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Fast-path unit test for dist-ai-tests-common/boot-lib.bash: the PURE helpers the
## heavy boot lanes (boot_shared_mount_test.sh, transfer_matrix_test.sh) rely on --
## transport device-arg assembly, sha256, payload-distinctness, and the
## observer-complete sentinel decision. No VM, no root, runs in milliseconds, so a
## one-line change to the boot-lib logic is seen WITHOUT a multi-minute boot. Each
## assertion carries a CANARY (the inverse input must fail) so the test cannot pass
## by being insensitive.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

## Resolve the subject (checkout sibling, else installed). A missing boot-lib.bash
## is a packaging bug in this own-component run, not an optional target -> FATAL.
boot_lib="$(dirname -- "$(readlink --canonicalize -- "$0")")/../dist-ai-tests-common/boot-lib.bash"
if [ ! -r "${boot_lib}" ]; then
  boot_lib='/usr/share/dist-ai-tests-common/boot-lib.bash'
fi
if [ ! -r "${boot_lib}" ]; then
  printf '%s\n' "FATAL: boot-lib.bash not found (looked beside the test and in /usr/share)" >&2
  exit 1
fi
# shellcheck source=../dist-ai-tests-common/boot-lib.bash
source "${boot_lib}"

test_failures=0
pass_count=0
pass() {
  pass_count=$(( pass_count + 1 ))
  printf '%s\n' "PASS: $*"
}
fail() {
  test_failures=$(( test_failures + 1 ))
  printf '%s\n' "FAIL: $*" >&2
}

sha_dir=''
cleanup() {
  [ -z "${sha_dir}" ] || safe-rm --recursive --force -- "${sha_dir}"
}
trap cleanup EXIT

## --- bl_qemu_transport_args: 9p -----------------------------------------------
## Assert the COMPLETE, ORDERED device-assembly vector (each flag line immediately
## followed by its value line), not just value substrings: qemu consumes the lines as
## positional argv, so a dropped or reordered -fsdev/-device flag yields a malformed
## command a substring check would miss. The helper emits ONLY these device args, so
## the exact vector is meaningful -- a real device change updates it on purpose.
nine_p="$(bl_qemu_transport_args 9p /run/share-probe 0640 0750)"
nine_p_expected="$(printf '%s\n' \
  '-fsdev' \
  'local,id=fsdev0,path=/run/share-probe,security_model=mapped,fmode=0640,dmode=0750' \
  '-device' \
  'virtio-9p-pci,fsdev=fsdev0,mount_tag=shared')"
if [ "${nine_p}" = "${nine_p_expected}" ]; then
  pass "9p transport args match the exact ordered device-assembly vector (-fsdev/value/-device/value)"
else
  fail "9p transport args diverged from the expected vector: ${nine_p//$'\n'/ }"
fi
## CANARY: the assertion is flag/order sensitive -- a vector with the -fsdev flag line
## dropped (its value kept) must NOT match (the old substring check passed this).
nine_p_dropflag="$(printf '%s\n' \
  'local,id=fsdev0,path=/run/share-probe,security_model=mapped,fmode=0640,dmode=0750' \
  '-device' \
  'virtio-9p-pci,fsdev=fsdev0,mount_tag=shared')"
if [ "${nine_p_expected}" = "${nine_p_dropflag}" ]; then
  fail "canary: the vector assertion is insensitive to a dropped -fsdev flag line"
else
  pass "canary: the vector assertion catches a dropped -fsdev flag line"
fi
## CANARY: 9p must NOT emit virtiofs-only tokens (proves the arms are distinct).
if grep --quiet --fixed-strings 'vhost-user-fs' <<< "${nine_p}" \
  || grep --quiet --fixed-strings 'memory-backend-memfd' <<< "${nine_p}"; then
  fail "canary: 9p transport args leaked a virtiofs token"
else
  pass "canary: 9p transport args carry no virtiofs token"
fi

## --- bl_qemu_transport_args: virtiofs -----------------------------------------
## Same exact-vector assertion for the virtiofs arm (-chardev/value/-device/value/
## -object/value/-numa/value): a dropped or reordered flag is caught, not just a
## missing value substring.
vfs="$(bl_qemu_transport_args virtiofs /run/vfs.sock 1536)"
vfs_expected="$(printf '%s\n' \
  '-chardev' \
  'socket,id=virtiofs0,path=/run/vfs.sock' \
  '-device' \
  'vhost-user-fs-pci,chardev=virtiofs0,tag=shared' \
  '-object' \
  'memory-backend-memfd,id=virtiofsmem,size=1536M,share=on' \
  '-numa' \
  'node,memdev=virtiofsmem')"
if [ "${vfs}" = "${vfs_expected}" ]; then
  pass "virtiofs transport args match the exact ordered device-assembly vector"
else
  fail "virtiofs transport args diverged from the expected vector: ${vfs//$'\n'/ }"
fi
## CANARY: the assertion is flag/order sensitive -- a vector with the -object flag line
## dropped (its value kept) must NOT match.
vfs_dropflag="$(printf '%s\n' \
  '-chardev' \
  'socket,id=virtiofs0,path=/run/vfs.sock' \
  '-device' \
  'vhost-user-fs-pci,chardev=virtiofs0,tag=shared' \
  'memory-backend-memfd,id=virtiofsmem,size=1536M,share=on' \
  '-numa' \
  'node,memdev=virtiofsmem')"
if [ "${vfs_expected}" = "${vfs_dropflag}" ]; then
  fail "canary: the vector assertion is insensitive to a dropped -object flag line"
else
  pass "canary: the vector assertion catches a dropped -object flag line"
fi
## CANARY: the memfd backend MUST be share=on (a private memfd silently gives the
## guest an empty share -- vhost-user-fs cannot map it).
if grep --quiet --fixed-strings 'share=on' <<< "${vfs}"; then
  pass "canary: virtiofs memfd backend is share=on"
else
  fail "canary: virtiofs memfd backend is not share=on (guest would see an empty share)"
fi

## --- bl_qemu_transport_args: unknown transport --------------------------------
if bl_qemu_transport_args bogus x y >/dev/null 2>&1; then
  fail "bl_qemu_transport_args accepted an unknown transport (should return non-zero)"
else
  pass "bl_qemu_transport_args rejects an unknown transport"
fi

## --- bl_sha256 ----------------------------------------------------------------
sha_dir="$(mktemp --directory)"
printf '%s' 'alpha-payload' > "${sha_dir}/a"
printf '%s' 'beta-payload' > "${sha_dir}/b"
sha_a="$(bl_sha256 "${sha_dir}/a")"
sha_a_ref="$(sha256sum -- "${sha_dir}/a" | cut -d' ' -f1)"
sha_b="$(bl_sha256 "${sha_dir}/b")"
if [ "${sha_a}" = "${sha_a_ref}" ] && [ -n "${sha_a}" ]; then
  pass "bl_sha256 matches sha256sum for a known file"
else
  fail "bl_sha256='${sha_a}' != sha256sum='${sha_a_ref}'"
fi
## CANARY: distinct content must yield distinct digests.
if [ "${sha_a}" != "${sha_b}" ]; then
  pass "canary: bl_sha256 distinguishes different content"
else
  fail "canary: bl_sha256 gave the same digest for different content"
fi

## --- bl_all_distinct ----------------------------------------------------------
if bl_all_distinct aaa bbb ccc; then
  pass "bl_all_distinct accepts an all-distinct set"
else
  fail "bl_all_distinct rejected an all-distinct set"
fi
## CANARY: a duplicate anywhere must be caught.
if bl_all_distinct aaa bbb aaa; then
  fail "canary: bl_all_distinct missed a duplicate (a payload-reuse bug would pass)"
else
  pass "canary: bl_all_distinct catches a duplicate"
fi

## --- bl_sentinel_present ------------------------------------------------------
sent="${sha_dir}/result.txt"
{
  printf '%s\n' 'CELL-9p-user-h2g: ok'
  printf '%s\n' 'OBSERVER-COMPLETE'
} > "${sent}"
if bl_sentinel_present "${sent}" 'OBSERVER-COMPLETE'; then
  pass "bl_sentinel_present finds the sentinel on its own line"
else
  fail "bl_sentinel_present did not find a present sentinel"
fi
## CANARY 1: absent sentinel must return non-zero (the hard-FAIL path).
printf '%s\n' 'CELL-9p-user-h2g: ok' > "${sent}"
if bl_sentinel_present "${sent}" 'OBSERVER-COMPLETE'; then
  fail "canary: bl_sentinel_present reported a missing sentinel as present (false green)"
else
  pass "canary: bl_sentinel_present rejects a missing sentinel"
fi
## CANARY 2: the token only as a SUBSTRING of a longer line must NOT match (a
## truncated observer that printed 'OBSERVER-COMPLETE-PENDING' is not complete).
printf '%s\n' 'OBSERVER-COMPLETE-PENDING' > "${sent}"
if bl_sentinel_present "${sent}" 'OBSERVER-COMPLETE'; then
  fail "canary: bl_sentinel_present matched a substring (line-regexp not enforced)"
else
  pass "canary: bl_sentinel_present requires a whole-line match"
fi

## --- nbd lifecycle: fail-closed detach + atomic claim + rollback handle keep -----
## Exercise the stateful nbd helpers hostlessly by shadowing the external commands
## (qemu-nbd/mount/umount/mountpoint/...) with recording stubs -- no root, no /dev/nbd.
## The REAL attach/detach lifecycle against /dev/nbd runs in the sandbox; these are the
## fast CI regression guards for the handle-retention + grading logic.
## Wrapped in one function so a single SC2317 waiver covers every stub -- the stubs are
## invoked indirectly, through the sourced subject, so shellcheck cannot see the calls.
# shellcheck disable=SC2317  ## stubs invoked indirectly via the sourced boot-lib subject
nbd_lifecycle_tests() {
  local f1_rc f1_lazy_ran f1c_mounted f1c_rc me_rc ord_mounted ord_cleared ord_rc f2_rc f2_mnt f3_rc f3c_rc m16_mnt m16_mounted m16_um m16_rc g2_mnt g2_rc g2_order g2b_rc g2b_order gd_rc nbd_sysblock nbd_cmd_log

  ## Shared stubs: skip the settle sleeps, and model nbd CONNECTED state the way the kernel
  ## does -- via /sys/block/nbdN/pid presence -- under an overridable base (BL_NBD_SYS_BLOCK)
  ## so the hostless test drives release/retain by creating or removing that marker. The
  ## subject trusts this marker, NOT qemu-nbd's exit status or device size.
  nbd_sysblock="${sha_dir}/sysblock"
  BL_NBD_SYS_BLOCK="${nbd_sysblock}"
  nbd_fake_connect() {
    mkdir --parents "${nbd_sysblock}/${1##*/}"
    touch "${nbd_sysblock}/${1##*/}/pid"
  }
  nbd_fake_release() { safe-rm --recursive --force -- "${nbd_sysblock}/${1##*/}"; }
  sleep() { :; }
  blockdev() { return 0; }

  ## F1: a BUSY mount (plain umount fails, mountpoint stays true) must make bl_nbd_detach
  ## FAIL and KEEP both handles, so a mid-flow caller never boots over a still-attached
  ## overlay. CRITICALLY, no lazy `umount -l` may run: a lazy detach returns 0 and clears
  ## the mountpoint flag WITHOUT releasing the device, which would make the fail-closed
  ## check pass over a still-held overlay. The stub distinguishes `umount -l` and records
  ## if it ran -- the assertion fails if the subject ever reaches for lazy umount.
  f1_lazy_ran=0
  umount() {
    case "$1" in
      -l)
        f1_lazy_ran=1
        return 0
        ;;
      *)
        return 32
        ;;
    esac
  }
  mountpoint() { [ "${f1_lazy_ran}" -eq 0 ]; }
  sync() { :; }
  rmdir() { return 0; }
  qemu-nbd() { return 0; }
  bl_nbd_mnt='/fake/mnt'
  bl_nbd_dev='/dev/nbd3'
  f1_rc=0
  bl_nbd_detach 2>/dev/null || f1_rc="$?"
  if [ "${f1_rc}" -ne 0 ] && [ "${bl_nbd_mnt}" = '/fake/mnt' ] && [ "${bl_nbd_dev}" = '/dev/nbd3' ] && [ "${f1_lazy_ran}" -eq 0 ]; then
    pass "F1: a busy mount makes bl_nbd_detach fail-closed, KEEP both handles, and use no lazy umount"
  else
    fail "F1: busy-mount detach rc=${f1_rc} mnt='${bl_nbd_mnt}' dev='${bl_nbd_dev}' lazy=${f1_lazy_ran} (expected non-zero + retained + no lazy)"
  fi
  ## CANARY: a clean path (mounted, the normal umount actually releases it, disconnect ok)
  ## returns 0 and CLEARS both handles. The mounted flag flips ONLY when the normal umount
  ## runs, and mountpoint reports absent (exit 32) only then -- so a regression that drops
  ## the umount call leaves the fixture "mounted" and the clean path FAILS, not silently passes.
  f1c_mounted=1
  mountpoint() {
    if [ "${f1c_mounted}" -eq 1 ]; then
      return 0
    fi
    return 32
  }
  umount() {
    f1c_mounted=0
    return 0
  }
  qemu-nbd() { return 0; }
  bl_nbd_mnt='/fake/mnt'
  bl_nbd_dev='/dev/nbd3'
  f1c_rc=0
  bl_nbd_detach 2>/dev/null || f1c_rc="$?"
  if [ "${f1c_rc}" -eq 0 ] && [ -z "${bl_nbd_mnt}" ] && [ -z "${bl_nbd_dev}" ]; then
    pass "canary: a clean detach returns 0 and clears both handles"
  else
    fail "canary: clean detach rc=${f1c_rc} mnt='${bl_nbd_mnt}' dev='${bl_nbd_dev}' (expected 0 + cleared)"
  fi
  ## A mountpoint probe that is NOT the definitive not-a-mount 32 -- exit 1 (any stat failure:
  ## inspection error, or a vanished/shadowed path) -- must NOT read as unmounted: detach
  ## fail-closes and KEEPS both handles rather than dropping a handle over a mount it could not
  ## disprove. The old any-non-zero logic cleared here.
  mountpoint() { return 1; }
  umount() { return 0; }
  qemu-nbd() { return 0; }
  bl_nbd_mnt='/fake/mnt'
  bl_nbd_dev='/dev/nbd3'
  me_rc=0
  bl_nbd_detach 2>/dev/null || me_rc="$?"
  if [ "${me_rc}" -ne 0 ] && [ "${bl_nbd_mnt}" = '/fake/mnt' ] && [ "${bl_nbd_dev}" = '/dev/nbd3' ]; then
    pass "a non-32 mountpoint probe (stat failure) fails detach closed and KEEPS both handles"
  else
    fail "mountpoint-error detach rc=${me_rc} mnt='${bl_nbd_mnt}' dev='${bl_nbd_dev}' (expected non-zero + retained)"
  fi
  ## ORDERING: bl_nbd_detach must clear bl_nbd_mnt BEFORE removing its dir, so a SIGTERM-fired
  ## EXIT-trap re-entry never finds the handle pointing at an already-removed dir (which the
  ## fail-closed probe above would wedge on, leaking the still-connected client). The rmdir stub
  ## asserts the handle is already empty at removal time; the old clear-after-rmdir order left it
  ## set, so this FAILS on the pre-fix code.
  ord_mounted=1
  mountpoint() {
    if [ "${ord_mounted}" -eq 1 ]; then
      return 0
    fi
    return 32
  }
  umount() {
    ord_mounted=0
    return 0
  }
  ord_cleared=0
  rmdir() {
    if [ -z "${bl_nbd_mnt}" ]; then
      ord_cleared=1
    fi
    return 0
  }
  qemu-nbd() { return 0; }
  bl_nbd_mnt='/fake/mnt'
  bl_nbd_dev='/dev/nbd3'
  ord_rc=0
  bl_nbd_detach 2>/dev/null || ord_rc="$?"
  if [ "${ord_rc}" -eq 0 ] && [ "${ord_cleared}" -eq 1 ] && [ -z "${bl_nbd_mnt}" ] && [ -z "${bl_nbd_dev}" ]; then
    pass "bl_nbd_detach clears bl_nbd_mnt BEFORE removing its dir (no re-entry wedge window)"
  else
    fail "detach ordering rc=${ord_rc} cleared_before_rmdir=${ord_cleared} mnt='${bl_nbd_mnt}' dev='${bl_nbd_dev}'"
  fi
  rmdir() { return 0; }

  ## F2: the qemu-nbd --connect is the atomic claim -- a lost race on the first free
  ## candidate must advance to the NEXT candidate, not fail on the device picked blind.
  bl_pick_free_nbd() { printf '%s\n' /dev/nbd0 /dev/nbd1; }
  partprobe() { return 0; }
  modprobe() { return 0; }
  mount() { return 0; }
  blkid() {
    case "$*" in
      *'/dev/nbd1p3'*)
        printf '%s\n' 'ext4'
        ;;
      *)
        printf '%s\n' ''
        ;;
    esac
  }
  f2_mnt="${sha_dir}/f2mnt"
  mktemp() {
    mkdir --parents "${f2_mnt}"
    printf '%s\n' "${f2_mnt}"
  }
  qemu-nbd() {
    case "$1" in
      --connect=/dev/nbd0)
        return 1
        ;;
      *)
        return 0
        ;;
    esac
  }
  bl_nbd_dev=''
  bl_nbd_mnt=''
  f2_rc=0
  bl_nbd_attach_rootfs /fake/overlay.qcow2 >/dev/null 2>&1 || f2_rc="$?"
  if [ "${f2_rc}" -eq 0 ] && [ "${bl_nbd_dev}" = '/dev/nbd1' ]; then
    pass "F2: nbd attach advances past a lost-race candidate to the next free device"
  else
    fail "F2: attach did not land on the second candidate (rc=${f2_rc}, dev='${bl_nbd_dev}')"
  fi
  bl_nbd_dev=''
  bl_nbd_mnt=''

  ## F3: a no-ext4 rollback whose device stays CONNECTED must KEEP bl_nbd_dev so bl_cleanup
  ## can retry AND grade rc 2 (OPERATIONAL -- the device would not release), not rc 1 (a mere
  ## env skip): a stranded device is a failure the caller must see, never swallow as a skip.
  ## The disconnect EXITS 0 (the real qemu-nbd quirk) yet the kernel marker persists -- the
  ## subject must trust the marker, not the exit status; exit-status logic would clear it here.
  bl_pick_free_nbd() { printf '%s\n' /dev/nbd4; }
  blkid() { printf '%s\n' ''; }  ## no ext4 root anywhere -> the root_part-empty rollback
  qemu-nbd() { return 0; }        ## --connect + --disconnect both "succeed" (exit 0)
  nbd_fake_connect /dev/nbd4      ## ...but the client marker persists -> not released
  bl_nbd_dev=''
  bl_nbd_mnt=''
  f3_rc=0
  bl_nbd_attach_rootfs /fake/overlay.qcow2 >/dev/null 2>&1 || f3_rc="$?"
  if [ "${f3_rc}" -eq 2 ] && [ "${bl_nbd_dev}" = '/dev/nbd4' ]; then
    pass "F3: a no-ext4 rollback that cannot release the device grades rc2 (operational) and RETAINS it"
  else
    fail "F3: rollback rc=${f3_rc} dev='${bl_nbd_dev}' (expected operational rc2 + retained device)"
  fi
  ## CANARY: when the device actually goes free (marker gone), the rollback clears bl_nbd_dev
  ## and the no-ext4 branch grades rc 1 (a clean environment skip, no stranded resource).
  nbd_fake_release /dev/nbd4
  bl_nbd_dev=''
  bl_nbd_mnt=''
  f3c_rc=0
  bl_nbd_attach_rootfs /fake/overlay.qcow2 >/dev/null 2>&1 || f3c_rc="$?"
  if [ "${f3c_rc}" -eq 1 ] && [ -z "${bl_nbd_dev}" ]; then
    pass "canary: a clean no-ext4 rollback clears bl_nbd_dev and grades rc1 (env skip)"
  else
    fail "canary: rollback-clear rc=${f3c_rc} dev='${bl_nbd_dev}' (expected rc1 + cleared)"
  fi

  ## MOUNT-16: mount(8) can exit non-zero AFTER mount(2) already succeeded (exit 16: mounted but
  ## a utab/chown/idmap post-step failed), so the fs is LIVE. The mount-failure rollback must
  ## probe the real mount state and UMOUNT before dropping the device, never blindly disconnect
  ## the nbd node out from under a live ext4 mount. The old rollback assumed not-mounted and
  ## skipped umount -- so the umount-ran assertion FAILS on the pre-fix code.
  bl_pick_free_nbd() { printf '%s\n' /dev/nbd8; }
  blkid() {
    case "$*" in
      *'/dev/nbd8p3'*)
        printf '%s\n' 'ext4'
        ;;
      *)
        printf '%s\n' ''
        ;;
    esac
  }
  m16_mnt="${sha_dir}/m16mnt"
  mktemp() {
    mkdir --parents "${m16_mnt}"
    printf '%s\n' "${m16_mnt}"
  }
  m16_mounted=1
  mount() { return 16; }  ## non-zero, but the fs IS mounted (post-mount step failed)
  mountpoint() {
    if [ "${m16_mounted}" -eq 1 ]; then
      return 0
    fi
    return 32
  }
  m16_um=0
  umount() {
    m16_um=1
    m16_mounted=0
    return 0
  }
  rmdir() { return 0; }
  qemu-nbd() {
    if [ "$1" = '--disconnect' ]; then
      nbd_fake_release "$2"
    fi
    return 0
  }
  nbd_fake_connect /dev/nbd8  ## device connected; the --disconnect stub releases its marker
  bl_nbd_dev=''
  bl_nbd_mnt=''
  m16_rc=0
  bl_nbd_attach_rootfs /fake/overlay.qcow2 >/dev/null 2>&1 || m16_rc="$?"
  if [ "${m16_rc}" -eq 2 ] && [ "${m16_um}" -eq 1 ] && [ -z "${bl_nbd_dev}" ] && [ -z "${bl_nbd_mnt}" ]; then
    pass "mount exit-16 (mounted-but-failed) rollback UMOUNTS before dropping the device"
  else
    fail "mount-16 rollback rc=${m16_rc} umounted=${m16_um} dev='${bl_nbd_dev}' mnt='${bl_nbd_mnt}' (expected rc2 + umount-ran + both cleared)"
  fi
  rmdir() { return 0; }

  ## GUARD: a leftover handle from a prior failed teardown must NOT be clobbered by the
  ## next attach (which would strand the old device so bl_cleanup could never retry).
  ## Case A: the leftover device disconnects cleanly -> attach releases it, then claims
  ## a fresh device.
  bl_pick_free_nbd() { printf '%s\n' /dev/nbd7; }
  blkid() {
    case "$*" in
      *'/dev/nbd7p3'*)
        printf '%s\n' 'ext4'
        ;;
      *)
        printf '%s\n' ''
        ;;
    esac
  }
  g2_mnt="${sha_dir}/g2mnt"
  mktemp() {
    mkdir --parents "${g2_mnt}"
    printf '%s\n' "${g2_mnt}"
  }
  mount() { return 0; }
  ## Record every qemu-nbd command so the ORDER can be asserted, not just the final handle.
  qemu-nbd() {
    nbd_cmd_log="${nbd_cmd_log}[$*]"
    return 0
  }
  nbd_fake_release /dev/nbd6  ## the leftover device is gone -> guard releases it, claims fresh
  bl_nbd_dev='/dev/nbd6'
  bl_nbd_mnt=''
  nbd_cmd_log=''
  g2_rc=0
  bl_nbd_attach_rootfs /fake/overlay.qcow2 >/dev/null 2>&1 || g2_rc="$?"
  ## The leftover MUST be disconnected BEFORE the fresh claim -- a claim that overwrote
  ## /dev/nbd6 without first disconnecting it would strand the old export.
  g2_order=0
  case "${nbd_cmd_log}" in
    *'[--disconnect /dev/nbd6]'*'[--connect=/dev/nbd7'*)
      g2_order=1
      ;;
  esac
  if [ "${g2_rc}" -eq 0 ] && [ "${bl_nbd_dev}" = '/dev/nbd7' ] && [ "${g2_order}" -eq 1 ]; then
    pass "guard: attach disconnects the leftover /dev/nbd6 BEFORE claiming a fresh /dev/nbd7"
  else
    fail "guard: leftover-handle rc=${g2_rc} dev='${bl_nbd_dev}' log='${nbd_cmd_log}' (expected disconnect-nbd6-then-connect-nbd7)"
  fi
  ## Case B (canary): the leftover disconnect EXITS 0 but the client marker persists (still
  ## attached) -> attach must FAIL (2), KEEP the leftover, and make NO fresh --connect (a new
  ## claim would strand nbd6). Exit-status-only logic would clear it here and connect nbd7.
  qemu-nbd() {
    nbd_cmd_log="${nbd_cmd_log}[$*]"
    return 0
  }
  nbd_fake_connect /dev/nbd6
  bl_nbd_dev='/dev/nbd6'
  bl_nbd_mnt=''
  nbd_cmd_log=''
  g2b_rc=0
  bl_nbd_attach_rootfs /fake/overlay.qcow2 >/dev/null 2>&1 || g2b_rc="$?"
  g2b_order=0
  case "${nbd_cmd_log}" in
    *'[--connect='*)
      g2b_order=1  ## any connect attempt while the leftover is still held is a violation
      ;;
  esac
  if [ "${g2b_rc}" -eq 2 ] && [ "${bl_nbd_dev}" = '/dev/nbd6' ] && [ "${g2b_order}" -eq 0 ]; then
    pass "canary: attach refuses (rc2), KEEPS the still-connected leftover, and makes NO fresh connect"
  else
    fail "canary: still-connected leftover rc=${g2b_rc} dev='${bl_nbd_dev}' log='${nbd_cmd_log}' (expected rc2 + kept nbd6 + no connect)"
  fi
  nbd_fake_release /dev/nbd6

  ## A still-connected device (client marker present) must make bl_nbd_detach KEEP the
  ## handle and report failure -- a disconnect is confirmed ONLY by the marker's removal,
  ## never by qemu-nbd exiting 0 while the export is still live.
  qemu-nbd() { return 0; }
  nbd_fake_connect /dev/nbd8
  bl_nbd_mnt=''
  bl_nbd_dev='/dev/nbd8'
  gd_rc=0
  bl_nbd_detach 2>/dev/null || gd_rc="$?"
  if [ "${gd_rc}" -ne 0 ] && [ "${bl_nbd_dev}" = '/dev/nbd8' ]; then
    pass "guard: a still-connected device makes bl_nbd_detach KEEP the handle and fail-closed"
  else
    fail "guard: still-connected detach rc=${gd_rc} dev='${bl_nbd_dev}' (expected non-zero + kept /dev/nbd8)"
  fi
  nbd_fake_release /dev/nbd8

  unset -f sync rmdir umount mountpoint qemu-nbd bl_pick_free_nbd sleep blockdev \
    partprobe modprobe mount blkid mktemp nbd_fake_connect nbd_fake_release
  unset BL_NBD_SYS_BLOCK
  bl_nbd_dev=''
  bl_nbd_mnt=''
}
nbd_lifecycle_tests

## --- bl_seed_observer_unit: symlink-safe leaf writes --------------------------
## The rootfs is an untrusted mounted guest image. A symlink planted at a seed leaf (the
## installed exec, the .service unit) must NOT be followed -- following it redirects a
## write onto a HOST path outside the rootfs. Plant a symlink at each exact leaf pointing
## at an out-of-rootfs sentinel and assert the sentinel is untouched.
seed_root="$(mktemp --directory)"
seed_outside="$(mktemp --directory)"
printf '%s' 'SENTINEL-UNIT' > "${seed_outside}/unit-victim"
printf '%s' 'SENTINEL-EXEC' > "${seed_outside}/exec-victim"
printf '%s\n' '#!/bin/sh' > "${seed_root}/observer.sh"
mkdir --parents "${seed_root}/usr/local/bin" "${seed_root}/etc/systemd/system"
ln --symbolic -- "${seed_outside}/exec-victim" "${seed_root}/usr/local/bin/observer.sh"
ln --symbolic -- "${seed_outside}/unit-victim" "${seed_root}/etc/systemd/system/obs-probe.service"
bl_seed_observer_unit "${seed_root}" "${seed_root}/observer.sh" 'obs-probe' >/dev/null 2>&1 || true
if [ "$(cat -- "${seed_outside}/unit-victim")" = 'SENTINEL-UNIT' ] \
  && [ "$(cat -- "${seed_outside}/exec-victim")" = 'SENTINEL-EXEC' ]; then
  pass "bl_seed_observer_unit does not follow a symlink planted at a seed leaf (host file untouched)"
else
  fail "bl_seed_observer_unit followed a planted symlink and clobbered a host file outside the rootfs"
fi
## CANARY: after seeding, each leaf is a REGULAR file, not the planted symlink (the link was
## removed, not followed). The pre-fix plain '>'/install followed it, clobbering the sentinel.
if [ -f "${seed_root}/etc/systemd/system/obs-probe.service" ] \
  && [ ! -L "${seed_root}/etc/systemd/system/obs-probe.service" ] \
  && [ ! -L "${seed_root}/usr/local/bin/observer.sh" ]; then
  pass "canary: bl_seed_observer_unit replaces a symlinked leaf with a real file"
else
  fail "canary: a seed leaf remained a symlink after seeding"
fi
safe-rm --recursive --force -- "${seed_root}" "${seed_outside}"

## --- bl_nbd_attach_rootfs: multi-ext4 root disambiguation by OS marker ---------
## With MORE THAN ONE ext4 partition, positional-first (p3>p2>p1) could pick a non-root
## ext4 (e.g. a separate /boot). The selector must mount-probe and prefer the ext4 carrying
## the OS-root marker (/etc + /usr). Fixture: ext4 on BOTH p2 and p3, marker ONLY on p2 --
## a correct selector picks p2, while the pre-fix positional pick took the first ext4, p3.
# shellcheck disable=SC2317  ## stubs invoked indirectly via the sourced subject
twoext4_marker_test() {
  local last_src rc
  BL_NBD_SYS_BLOCK="${sha_dir}/sysblock2"
  sleep() { :; }
  blockdev() { return 0; }
  partprobe() { return 0; }
  bl_pick_free_nbd() { printf '%s\n' /dev/nbd5; }
  qemu-nbd() { return 0; }
  ## ext4 on p2 and p3; p1 is not ext4.
  blkid() {
    case "$*" in
      *'/dev/nbd5p2'* | *'/dev/nbd5p3'*)
        printf '%s\n' 'ext4'
        ;;
      *)
        printf '%s\n' ''
        ;;
    esac
  }
  last_src=''
  ## Record the last-mounted source; the OS-root marker (/etc + /usr) lives ONLY on p2.
  mount() {
    local -a margs=( "$@" )
    local src="${margs[-2]}" tgt="${margs[-1]}"
    last_src="${src}"
    if [ "${src}" = '/dev/nbd5p2' ]; then
      mkdir --parents "${tgt}/etc" "${tgt}/usr"
    fi
    return 0
  }
  umount() {
    safe-rm --recursive --force -- "${1}/etc" "${1}/usr" 2>/dev/null || true
    return 0
  }
  mktemp() {
    local d="${sha_dir}/nbdmnt2"
    mkdir --parents "${d}"
    printf '%s\n' "${d}"
  }
  rmdir() { return 0; }
  bl_nbd_dev=''
  bl_nbd_mnt=''
  rc=0
  bl_nbd_attach_rootfs /fake/overlay.qcow2 >/dev/null 2>&1 || rc="$?"
  if [ "${rc}" -eq 0 ] && [ "${last_src}" = '/dev/nbd5p2' ]; then
    pass "bl_nbd_attach_rootfs picks the OS-root (marker-bearing) ext4 p2 over the positional-first p3"
  else
    fail "multi-ext4 select rc=${rc} mounted='${last_src}' (expected the marker-bearing /dev/nbd5p2)"
  fi
  ## CANARY: p3 sorts first in p3>p2>p1, so a positional-first pick (the pre-fix behavior)
  ## would mount p3 -- the assertion above is sensitive to that regression.
  if [ "${last_src}" != '/dev/nbd5p3' ]; then
    pass "canary: selection is NOT the positional-first ext4 (p3); the marker decided it"
  else
    fail "canary: selection fell back to positional-first p3 (marker probe ineffective)"
  fi
  unset -f sleep blockdev partprobe bl_pick_free_nbd qemu-nbd blkid mount umount mktemp rmdir
  unset BL_NBD_SYS_BLOCK
  bl_nbd_dev=''
  bl_nbd_mnt=''
}
twoext4_marker_test

if [ "${test_failures}" -ne 0 ]; then
  printf '%s\n' "FAILED: ${test_failures} assertion(s) (${pass_count} passed)." >&2
  exit 1
fi
printf '%s\n' "OK: boot-lib helpers (${pass_count} assertions)."
