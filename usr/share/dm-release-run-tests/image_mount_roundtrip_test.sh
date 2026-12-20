#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## End-to-end: image-mount opens a GPT-partitioned LUKS VDI disk image read-WRITE over
## qemu-nbd, runs a command that creates a file on it, and after teardown the write has
## persisted and no nbd / device-mapper residue is left. Exercises the real connect ->
## settle-partitions -> unlock -> mount -> run -> sync -> unmount path (not just the arg
## seam in image_mount_args_test). Also proves a real vdi passes the uniform self-containment
## gate (nbd_connect now probes every format, including vdi, before opening).
##
## The image is PARTITIONED (LUKS on partition 1) and a VDI -- the layout the Calamares
## install produces and the format the tool targets. The partition table also exercises
## settle_partitions waiting for the partition node rather than returning on the whole-disk
## PTTYPE signature. A raw image would trip qemu-nbd's raw-probe block-0 write restriction.
##
## SECOND case: a MULTI-filesystem image whose OS root is NOT the first mountable fs -- an
## EFI System Partition (vfat) sorts BEFORE the ext4 root, exactly the GPT layout the Whonix
## KVM qcow2 build emits (ESP + bios_grub + root). image-mount must mount the ROOT (the fs
## carrying /etc + /usr), not the first mountable fs (the ESP). RED on the old "first
## mountable" selector, which mounted the ESP and left every caller without /etc or /boot.
##
## Needs root + qemu-nbd + qemu-img + cryptsetup + mkfs.ext4 + mkfs.vfat + parted + a working
## nbd module, so it SKIPS (exit 77) on the plain host suite and RUNS in the sandbox (root).

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

## ENV GATE (genuine optional-lane skips): this real LUKS+nbd E2E runs ONLY in the root,
## nbd-capable sandbox lane. A non-root host suite, or an env that cannot load the nbd module,
## genuinely cannot run it -> SKIP.
if [ "$(id -u)" != '0' ]; then
   printf '%s\n' "SKIP: real LUKS+nbd mount needs root; run in the sandbox" >&2
   exit 77  ## style-ok: allow-skip: real LUKS+nbd read-write mount needs root (sandbox lane)
fi
modprobe nbd max_part=16 2>/dev/null || true
if [ ! -b /dev/nbd0 ]; then
   printf '%s\n' "SKIP: nbd module unavailable (no /dev/nbd0)" >&2
   exit 77  ## style-ok: allow-skip: the nbd kernel module is not loadable in this environment
fi
## REQUIRED TOOLS: past the gate we ARE in the provisioned root nbd lane, so a missing
## formatter/util is an ENVIRONMENT BUG, not a skip -- fail loud. A silent skip here would stop
## gating the real mount path the moment a provisioning dependency regressed.
for tool in qemu-nbd qemu-img cryptsetup mkfs.ext4 mkfs.vfat parted losetup; do
   if ! type -P "${tool}" >/dev/null 2>&1; then
      printf '%s\n' "FATAL: required tool '${tool}' absent in the root nbd lane (provisioning bug)" >&2
      exit 1
   fi
done

test_dir="$(dirname -- "$(readlink --canonicalize -- "$0")")"
subject="${IMAGE_MOUNT_BIN:-}"
if [ -z "${subject}" ]; then
   if [ -x "${test_dir}/../../bin/image-mount" ]; then
      subject="${test_dir}/../../bin/image-mount"
   else
      subject='/usr/bin/image-mount'
   fi
fi
[ -x "${subject}" ] || { printf '%s\n' "FATAL: image-mount not executable at ${subject}" >&2; exit 1; }

work="$(mktemp --directory)"
prep_name="vdmrt-prep-$$"
verify_name="vdmrt-verify-$$"
boot_name="vdmrt-boot-$$"
rootboot_name="vdmrt-rootboot-$$"
loop_devs=()
# shellcheck disable=SC2317  ## runs via the EXIT trap
test_cleanup() {
   ## Unmount EVERY mount point any phase may have left -- an abort between a `mount` and its inline
   ## `umount` otherwise leaks it: errexit would kill the rest of cleanup, and safe-rm would hit a
   ## live mount. mountpoint-guarded so an already-unmounted (happy-path) dir is a no-op. Must run
   ## BEFORE the cryptsetup/losetup teardown below (sbroot/rbroot sit on the mapper devices, sbboot/
   ## rbdecoy on the loop partitions).
   local mp
   for mp in mnt mpmnt sbboot sbroot rbdecoy rbroot; do
      if mountpoint --quiet -- "${work}/${mp}" 2>/dev/null; then
         umount -- "${work}/${mp}" || true
      fi
   done
   for n in "${prep_name}" "${verify_name}" "${boot_name}" "${rootboot_name}"; do
      if [ -e "/dev/mapper/${n}" ]; then
         cryptsetup close -- "${n}" || true
      fi
   done
   local d
   for d in "${loop_devs[@]}"; do
      ## losetup --detach takes NO '--' separator (it rejects it); the device paths are
      ## ours (mktemp work dir), so passing them directly is safe.
      losetup --detach "${d}" 2>/dev/null || true
   done
   safe-rm --recursive --force -- "${work}"
}
trap test_cleanup EXIT

pass=0
fail=0
check() {
   local desc="$1" got="$2" want="$3"
   if [ "${got}" = "${want}" ]; then
      printf '%s\n' "ok: ${desc}"
      pass=$(( pass + 1 ))
   else
      printf '%s\n' "FAIL: ${desc}" "  got:  ${got}" "  want: ${want}" >&2
      fail=$(( fail + 1 ))
   fi
}

## Expose a raw file's partitions as /dev/loopNp*, waiting for the first node. Echoes the loop
## device path; the CALLER appends it to loop_devs for teardown -- registering here would be a
## no-op, since this function is called in a $(...) command substitution (a subshell), so the
## parent loop_devs would stay empty and the EXIT trap would detach nothing (loop-device leak).
loop_partscan() {
   local file="$1" nparts="${2:-1}" dev i
   dev="$(losetup --find --partscan --show -- "${file}")"
   for ((i = 0; i < 40; i++)); do
      udevadm settle 2>/dev/null || true
      if [ -b "${dev}p${nparts}" ]; then
         break
      fi
      sleep 0.25
   done
   printf '%s' "${dev}"
}

raw="${work}/prep.raw"
img="${work}/disk.vdi"
vraw="${work}/verify.raw"
pf="${work}/pf"
printf '%s' 'roundtrip-test-passphrase' > "${pf}"
chmod 0600 -- "${pf}"

## Build a GPT disk with one partition holding a LUKS2 + ext4 volume, then convert to VDI so
## the tool sees the on-disk format it targets. Fast pbkdf for a throwaway image. The
## passphrase file has NO trailing newline, matching luks_open's stripped read.
truncate --size=128M -- "${raw}"
parted --script -- "${raw}" mklabel gpt mkpart primary 1MiB 100%
prep_loop="$(loop_partscan "${raw}")"
loop_devs+=( "${prep_loop}" )
cryptsetup luksFormat --batch-mode --type luks2 --pbkdf pbkdf2 --pbkdf-force-iterations 1000 \
   --key-file "${pf}" -- "${prep_loop}p1"
cryptsetup open --key-file "${pf}" -- "${prep_loop}p1" "${prep_name}"
mkfs.ext4 -q -- "/dev/mapper/${prep_name}"
cryptsetup close -- "${prep_name}"
losetup --detach "${prep_loop}"
qemu-img convert -f raw -O vdi -- "${raw}" "${img}"

## Act: mount read-write and create a marker file on the guest filesystem.
rc=0
"${subject}" run --disk "${img}" --format vdi --passphrase-file "${pf}" -- touch marker || rc=$?
check 'image-mount run exits 0' "${rc}" '0'

## No leftover device-mapper node from the tool's own mapping (im-<pid>-luks).
leftover="$(find /dev/mapper -maxdepth 1 -name 'im-[0-9]*-luks' 2>/dev/null | wc -l)"
check 'no device-mapper residue from the tool' "${leftover}" '0'

## Verify the write persisted: convert the tool-written VDI back to raw and inspect it
## read-only through an independent LUKS open on the partition.
qemu-img convert -f vdi -O raw -- "${img}" "${vraw}"
verify_loop="$(loop_partscan "${vraw}")"
loop_devs+=( "${verify_loop}" )
cryptsetup open --readonly --key-file "${pf}" -- "${verify_loop}p1" "${verify_name}"
mkdir -- "${work}/mnt"
mount --read-only -- "/dev/mapper/${verify_name}" "${work}/mnt"
if [ -e "${work}/mnt/marker" ]; then
   check 'marker written by the run command persisted after unmount' 'present' 'present'
else
   check 'marker written by the run command persisted after unmount' 'absent' 'present'
fi
umount -- "${work}/mnt"
cryptsetup close -- "${verify_name}"

## --- SECOND case: OS-root selection on a multi-filesystem image (ESP sorts before root) ---
mp_raw="${work}/mp.raw"
mp_img="${work}/mp.qcow2"
## p1 = 64MiB ESP (vfat), p2 = the ext4 root. The ESP sorts FIRST, matching the Whonix KVM
## qcow2 GPT layout; under the old "first mountable" selector image-mount mounted p1 (vfat).
truncate --size=192M -- "${mp_raw}"
parted --script -- "${mp_raw}" mklabel gpt \
   mkpart ESP fat32 1MiB 65MiB \
   mkpart root ext4 65MiB 100%
mp_loop="$(loop_partscan "${mp_raw}" 2)"
loop_devs+=( "${mp_loop}" )
mkfs.vfat -F 32 -- "${mp_loop}p1" >/dev/null
mkfs.ext4 -q -- "${mp_loop}p2"
## Plant the Linux root markers (/etc + /usr) on the ROOT partition ONLY; the ESP has neither.
mkdir -- "${work}/mpmnt"
mount -- "${mp_loop}p2" "${work}/mpmnt"
mkdir -- "${work}/mpmnt/etc" "${work}/mpmnt/usr"
umount -- "${work}/mpmnt"
losetup --detach "${mp_loop}"
qemu-img convert -f raw -O qcow2 -- "${mp_raw}" "${mp_img}"

## Act: the run command reports ROOT only if it landed on the fs carrying /etc + /usr. The old
## selector mounts the ESP (vfat, no /etc) -> prints nothing; the fix mounts the ext4 root.
mp_rc=0
mp_out="$("${subject}" run --disk "${mp_img}" --format qcow2 -- \
   sh -c '[ -d etc ] && [ -d usr ] && printf ROOT' 2>/dev/null)" || mp_rc=$?
## Require BOTH the ROOT marker AND a clean exit: a non-zero rc (e.g. a failed final unmount
## leaving nbd/dm residue) must FAIL the check, never pass on the stdout alone.
[ "${mp_rc}" -eq 0 ] || mp_out="rc=${mp_rc}(${mp_out})"
check 'image-mount mounts the OS root (etc+usr), not the ESP, and tears down clean' "${mp_out}" 'ROOT'

## --- THIRD case: a SEPARATE /boot partition assembled over the LUKS root ---
## The Kicksecure Calamares LUKS install emits ESP (vfat) + /boot (ext4) + LUKS root, so the OS
## root has an EMPTY /boot mountpoint and grub.cfg/grubenv live on the /boot partition. image-mount
## must overlay that partition at <root>/boot so a caller sees <root>/boot/grub/grub.cfg -- the exact
## layout that failed vbox-grub-set-next-boot-mode on the KVM-installed qcow2. RED on the root-only
## mount (<root>/boot is empty -> grub.cfg absent).
sb_raw="${work}/sb.raw"
sb_img="${work}/sb.qcow2"
## p1 = ESP (vfat, no grub.cfg), p2 = ext4 /boot (carries grub/grub.cfg), p3 = LUKS -> ext4 root.
truncate --size=320M -- "${sb_raw}"
parted --script -- "${sb_raw}" mklabel gpt \
   mkpart ESP fat32 1MiB 33MiB \
   mkpart boot ext4 33MiB 160MiB \
   mkpart root ext4 160MiB 100%
sb_loop="$(loop_partscan "${sb_raw}" 3)"
loop_devs+=( "${sb_loop}" )
mkfs.vfat -F 32 -- "${sb_loop}p1" >/dev/null
mkfs.ext4 -q -- "${sb_loop}p2"
cryptsetup luksFormat --batch-mode --type luks2 --pbkdf pbkdf2 --pbkdf-force-iterations 1000 \
   --key-file "${pf}" -- "${sb_loop}p3"
cryptsetup open --key-file "${pf}" -- "${sb_loop}p3" "${boot_name}"
mkfs.ext4 -q -- "/dev/mapper/${boot_name}"
## /boot partition: plant the authoritative grub/grub.cfg the overlay must surface.
mkdir -- "${work}/sbboot"
mount -- "${sb_loop}p2" "${work}/sbboot"
mkdir -- "${work}/sbboot/grub"
printf '%s\n' 'set default=0' > "${work}/sbboot/grub/grub.cfg"
umount -- "${work}/sbboot"
## LUKS root: /etc + /usr markers + an EMPTY /boot mountpoint (as the installer leaves it).
mkdir -- "${work}/sbroot"
mount -- "/dev/mapper/${boot_name}" "${work}/sbroot"
mkdir -- "${work}/sbroot/etc" "${work}/sbroot/usr" "${work}/sbroot/boot"
umount -- "${work}/sbroot"
cryptsetup close -- "${boot_name}"
losetup --detach "${sb_loop}"
qemu-img convert -f raw -O qcow2 -- "${sb_raw}" "${sb_img}"

## Act: the run command sees <root>/boot/grub/grub.cfg only if the separate /boot was overlaid.
sb_rc=0
sb_out="$("${subject}" run --disk "${sb_img}" --format qcow2 --passphrase-file "${pf}" -- \
   sh -c '[ -f boot/grub/grub.cfg ] && printf BOOT' 2>/dev/null)" || sb_rc=$?
[ "${sb_rc}" -eq 0 ] || sb_out="rc=${sb_rc}(${sb_out})"
check 'image-mount overlays the separate /boot so <root>/boot/grub/grub.cfg is reachable' "${sb_out}" 'BOOT'

## --- FOURTH case: a root that carries its OWN /boot/grub/grub.cfg must NOT be shadowed ---
## The overlay runs ONLY when <root>/boot/grub/grub.cfg is ABSENT. If grub is installed on the root
## fs (single-partition image) and a STALE same-content partition also carries grub/grub.cfg, the
## root's authoritative grub.cfg must win -- else grub-select would read/write the wrong grubenv.
## RED on the unguarded overlay (it mounts the stale partition over the root's real /boot).
rb_raw="${work}/rb.raw"
rb_img="${work}/rb.qcow2"
## p1 = plain ext4 DECOY carrying grub/grub.cfg, p2 = LUKS root with /etc + /usr + its OWN
## /boot/grub/grub.cfg. The decoy sorts FIRST, so an unguarded overlay would pick it.
truncate --size=320M -- "${rb_raw}"
parted --script -- "${rb_raw}" mklabel gpt \
   mkpart decoy ext4 1MiB 128MiB \
   mkpart root ext4 128MiB 100%
rb_loop="$(loop_partscan "${rb_raw}" 2)"
loop_devs+=( "${rb_loop}" )
mkfs.ext4 -q -- "${rb_loop}p1"
cryptsetup luksFormat --batch-mode --type luks2 --pbkdf pbkdf2 --pbkdf-force-iterations 1000 \
   --key-file "${pf}" -- "${rb_loop}p2"
cryptsetup open --key-file "${pf}" -- "${rb_loop}p2" "${rootboot_name}"
mkfs.ext4 -q -- "/dev/mapper/${rootboot_name}"
## Decoy partition: a stale grub/grub.cfg that must NOT be surfaced.
mkdir -- "${work}/rbdecoy"
mount -- "${rb_loop}p1" "${work}/rbdecoy"
mkdir -- "${work}/rbdecoy/grub"
printf '%s\n' 'STALEDECOYCFG' > "${work}/rbdecoy/grub/grub.cfg"
umount -- "${work}/rbdecoy"
## Root: /etc + /usr + its OWN authoritative /boot/grub/grub.cfg (grub on the root fs).
mkdir -- "${work}/rbroot"
mount -- "/dev/mapper/${rootboot_name}" "${work}/rbroot"
mkdir -- "${work}/rbroot/etc" "${work}/rbroot/usr" "${work}/rbroot/boot" "${work}/rbroot/boot/grub"
printf '%s\n' 'ROOTAUTHCFG' > "${work}/rbroot/boot/grub/grub.cfg"
umount -- "${work}/rbroot"
cryptsetup close -- "${rootboot_name}"
losetup --detach "${rb_loop}"
qemu-img convert -f raw -O qcow2 -- "${rb_raw}" "${rb_img}"

## Act: the surfaced <root>/boot/grub/grub.cfg must be the ROOT's own, never the stale decoy.
rb_rc=0
rb_out="$("${subject}" run --disk "${rb_img}" --format qcow2 --passphrase-file "${pf}" -- \
   cat boot/grub/grub.cfg 2>/dev/null)" || rb_rc=$?
[ "${rb_rc}" -eq 0 ] || rb_out="rc=${rb_rc}"
check "image-mount keeps the root's own grub.cfg (no stale-partition shadow)" "${rb_out}" 'ROOTAUTHCFG'

printf '%s\n' "" "${pass} pass, ${fail} fail"
[ "${fail}" -eq 0 ] || exit 1
