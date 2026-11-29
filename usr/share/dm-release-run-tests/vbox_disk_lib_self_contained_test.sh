#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## nbd_connect opens the disk with qemu-nbd AS ROOT. Pinning the format is not enough for a
## multi-file format: a crafted VMDK FLAT extent (or a qcow2 backing file) can reference an
## external HOST path (RW ... FLAT "/etc/shadow"), so qemu-nbd's root open becomes arbitrary host
## read/write. nbd_connect must reject an image that is not self-contained BEFORE opening it,
## UNIFORMLY for EVERY format (no vdi special-case). Source the real vbox-disk-lib.bsh, stub
## qemu-nbd, and assert: a crafted vmdk/qcow2 is refused and qemu-nbd is never reached; a clean
## vdi and a clean qcow2 open normally (a single-file vdi passes the uniform probe). No root, no nbd.
##
## Needs qemu-img (the self-contained probe + fixture creation); SKIPS if absent.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

if ! type -P qemu-img >/dev/null 2>&1; then
   ## REQUIRED, not optional: every case builds a real image with qemu-img and drives the real
   ## self-containment probe, so its absence is an environment bug -> fail loud, never skip.
   printf '%s\n' "FATAL: qemu-img absent -- required (self-containment probe + fixtures)" >&2
   exit 1
fi

test_dir="$(dirname -- "$(readlink --canonicalize -- "$0")")"
lib="${VBOX_DISK_LIB:-}"
if [ -z "${lib}" ]; then
   if [ -f "${test_dir}/../../libexec/image-test/vbox-disk-lib.bsh" ]; then
      lib="${test_dir}/../../libexec/image-test/vbox-disk-lib.bsh"
   else
      lib='/usr/libexec/image-test/vbox-disk-lib.bsh'
   fi
fi
[ -r "${lib}" ] || { printf '%s\n' "FATAL: vbox-disk-lib.bsh not found at ${lib}" >&2; exit 1; }

work="$(mktemp --directory)"
# shellcheck disable=SC2317  ## runs via the EXIT trap
test_cleanup() { safe-rm --recursive --force -- "${work}"; }
trap test_cleanup EXIT

# shellcheck disable=SC2317  ## may be reached by a lib function (nbd_connect rejects -> die)
die() { printf '%s\n' "die: $1" >&2; exit 97; }
# shellcheck source=../../libexec/image-test/vbox-disk-lib.bsh
source "${lib}"

nbd_log="${work}/nbd.called"
true > "${nbd_log}"
## Stub qemu-nbd: record that the real open WOULD have happened; never touch a device.
# shellcheck disable=SC2317  ## invoked by nbd_connect
qemu-nbd() { printf '%s\n' "called $*" >> "${nbd_log}"; }

pass=0
fail=0
check() {
   if [ "$2" = "$3" ]; then
      printf '%s\n' "PASS: $1"
      pass=$(( pass + 1 ))
   else
      printf '%s\n' "FAIL: $1" "  got:  $2" "  want: $3" >&2
      fail=$(( fail + 1 ))
   fi
}

## Fixtures: a crafted monolithicFlat VMDK whose extent points at a HOST file, plus a clean vdi
## and a clean qcow2 (both self-contained).
host_target="${work}/host_target"
printf '%s' 'HOST-SECRET' > "${host_target}"
cat > "${work}/evil.vmdk" <<DESC
# Disk DescriptorFile
version=1
CID=12345678
parentCID=ffffffff
createType="monolithicFlat"
RW 2048 FLAT "${host_target}" 0
DESC
qemu-img create -f vdi "${work}/clean.vdi" 1M >/dev/null
qemu-img create -f qcow2 "${work}/clean.qcow2" 1M >/dev/null

## 1. Crafted vmdk referencing a host file -> REFUSED, qemu-nbd never reached.
true > "${nbd_log}"
rc=0
( nbd_connect /dev/nbd-fake "${work}/evil.vmdk" vmdk rw ) >/dev/null 2>&1 || rc=$?
check 'crafted vmdk (external extent) is refused' "$([ "${rc}" -ne 0 ] && printf '%s' yes || printf '%s' no)" 'yes'
check 'qemu-nbd NOT reached for the crafted vmdk' "$([ ! -s "${nbd_log}" ] && printf '%s' yes || printf '%s' no)" 'yes'

## 1b. Crafted qcow2 whose external data_file references a host file -> REFUSED. The data_file
## lives at format-specific.data.data-file, NOT a backing file or a VMDK extent, so a
## field-specific check misses it; the recursive self-containment walk must still catch it.
qcow2_data="${work}/qcow2_data"
printf '%s' 'HOST-DATA' > "${qcow2_data}"
qemu-img create -f qcow2 -o data_file="${qcow2_data}",data_file_raw=on "${work}/evil.qcow2" 16 >/dev/null
true > "${nbd_log}"
rc=0
( nbd_connect /dev/nbd-fake "${work}/evil.qcow2" qcow2 rw ) >/dev/null 2>&1 || rc=$?
check 'crafted qcow2 (external data_file) is refused' "$([ "${rc}" -ne 0 ] && printf '%s' yes || printf '%s' no)" 'yes'
check 'qemu-nbd NOT reached for the crafted qcow2' "$([ ! -s "${nbd_log}" ] && printf '%s' yes || printf '%s' no)" 'yes'

## 2. Clean vdi -> opened. The gate is now UNIFORM (no vdi skip), so a single-file vdi is
## actually PROBED and must PASS: qemu-img info reports only the disk itself, so the probe
## returns 0 and nbd_connect reaches qemu-nbd. First assert the real probe passes the vdi
## directly (the operator's verify-before-relying requirement), then that nbd_connect opens it.
self_contained="${QEMU_IMAGE_SELF_CONTAINED:-${vbox_disk_lib_dir}/qemu-image-self-contained}"
rc=0; "${self_contained}" "${work}/clean.vdi" vdi >/dev/null 2>&1 || rc=$?
check 'real self-containment probe PASSES a clean vdi (uniform gate, no skip)' \
   "$([ "${rc}" -eq 0 ] && printf '%s' yes || printf '%s' no)" 'yes'
true > "${nbd_log}"
nbd_connect /dev/nbd-fake "${work}/clean.vdi" vdi rw >/dev/null 2>&1 || true
check 'clean vdi reaches qemu-nbd (passed the uniform probe)' "$([ -s "${nbd_log}" ] && printf '%s' yes || printf '%s' no)" 'yes'

## 3. Clean qcow2 (self-contained, no backing) -> opened (the check must not over-reject).
true > "${nbd_log}"
nbd_connect /dev/nbd-fake "${work}/clean.qcow2" qcow2 rw >/dev/null 2>&1 || true
check 'clean qcow2 (self-contained) reaches qemu-nbd' "$([ -s "${nbd_log}" ] && printf '%s' yes || printf '%s' no)" 'yes'

## 4. A backed qcow2 OVERLAY (the dm-whonix-pair disposable KVM reset): its backing-filename
## resolves OFF-disk by design, so it is self-contained ONLY relative to the pinned base.
## PINNED-IDENTITY contract (not "a backing is allowed"): the overlay opens IFF the allowed
## backing passed to nbd_connect resolves to the overlay's ACTUAL base; absent or WRONG -> refused.
base="${work}/base.qcow2"
qemu-img create -f qcow2 "${base}" 4M >/dev/null
overlay="${work}/overlay.qcow2"
qemu-img create -f qcow2 -b "${base}" -F qcow2 "${overlay}" >/dev/null
decoy="${work}/decoy.qcow2"
qemu-img create -f qcow2 "${decoy}" 4M >/dev/null

## 4a. No pinned backing -> the overlay's off-disk backing is refused, qemu-nbd never reached.
true > "${nbd_log}"
rc=0
( nbd_connect /dev/nbd-fake "${overlay}" qcow2 rw ) >/dev/null 2>&1 || rc=$?
check 'backed overlay refused with NO pinned backing' "$([ "${rc}" -ne 0 ] && printf '%s' yes || printf '%s' no)" 'yes'
check 'qemu-nbd NOT reached for the unpinned overlay' "$([ ! -s "${nbd_log}" ] && printf '%s' yes || printf '%s' no)" 'yes'

## 4b. Pinned to the CORRECT base -> accepted, reaches qemu-nbd. First the real probe directly.
rc=0; "${self_contained}" "${overlay}" qcow2 "${base}" >/dev/null 2>&1 || rc=$?
check 'real probe PASSES the overlay pinned to its own base' \
   "$([ "${rc}" -eq 0 ] && printf '%s' yes || printf '%s' no)" 'yes'
true > "${nbd_log}"
nbd_connect /dev/nbd-fake "${overlay}" qcow2 rw "${base}" >/dev/null 2>&1 || true
check 'overlay pinned to its base reaches qemu-nbd' "$([ -s "${nbd_log}" ] && printf '%s' yes || printf '%s' no)" 'yes'

## 4c. Pinned to the WRONG base (a decoy) -> still refused: the pin is an identity assertion
## against the overlay's real backing, not a blanket "any backing" allowance.
rc=0; "${self_contained}" "${overlay}" qcow2 "${decoy}" >/dev/null 2>&1 || rc=$?
check 'real probe REFUSES the overlay pinned to a WRONG base' \
   "$([ "${rc}" -ne 0 ] && printf '%s' yes || printf '%s' no)" 'yes'
true > "${nbd_log}"
rc=0
( nbd_connect /dev/nbd-fake "${overlay}" qcow2 rw "${decoy}" ) >/dev/null 2>&1 || rc=$?
check 'overlay pinned to a WRONG base refused' "$([ "${rc}" -ne 0 ] && printf '%s' yes || printf '%s' no)" 'yes'
check 'qemu-nbd NOT reached for the wrong-pin overlay' "$([ ! -s "${nbd_log}" ] && printf '%s' yes || printf '%s' no)" 'yes'

## 4d. Pinning a base does NOT re-open the arbitrary-extent hole: a crafted vmdk extent pointing
## at a host file is still refused even when an (unrelated) allowed backing is supplied.
true > "${nbd_log}"
rc=0
( nbd_connect /dev/nbd-fake "${work}/evil.vmdk" vmdk rw "${base}" ) >/dev/null 2>&1 || rc=$?
check 'crafted vmdk still refused even WITH a pinned backing' "$([ "${rc}" -ne 0 ] && printf '%s' yes || printf '%s' no)" 'yes'
check 'qemu-nbd NOT reached for the crafted vmdk under a pin' "$([ ! -s "${nbd_log}" ] && printf '%s' yes || printf '%s' no)" 'yes'

## 4e. Pinning a base must NOT admit the base's OWN off-disk references: a caller-owned base whose
## qcow2 header points data_file at a HOST path is refused even when pinned. qemu-nbd opening the
## overlay as root follows the whole chain into the base's data_file, so the probe must walk the
## full --backing-chain (not just the overlay's immediate refs). Fails on a probe that infos only
## the top image.
evil_base="${work}/evil_base.qcow2"
qemu-img create -f qcow2 -o data_file="${host_target}",data_file_raw=on "${evil_base}" 16 >/dev/null
evil_overlay="${work}/evil_overlay.qcow2"
qemu-img create -f qcow2 -b "${evil_base}" -F qcow2 "${evil_overlay}" >/dev/null
rc=0; "${self_contained}" "${evil_overlay}" qcow2 "${evil_base}" >/dev/null 2>&1 || rc=$?
check 'real probe REFUSES an overlay whose pinned base has an off-disk data_file' \
   "$([ "${rc}" -ne 0 ] && printf '%s' yes || printf '%s' no)" 'yes'
true > "${nbd_log}"
rc=0
( nbd_connect /dev/nbd-fake "${evil_overlay}" qcow2 rw "${evil_base}" ) >/dev/null 2>&1 || rc=$?
check 'overlay with a crafted pinned base refused' "$([ "${rc}" -ne 0 ] && printf '%s' yes || printf '%s' no)" 'yes'
check 'qemu-nbd NOT reached for the crafted-base overlay' "$([ ! -s "${nbd_log}" ] && printf '%s' yes || printf '%s' no)" 'yes'

## 4f. A RELATIVE path-bearing ref anywhere in the chain is fail-closed, even when it canonicalizes
## INTO the allowed set: root qemu-nbd resolves a relative data_file at open time against ITS cwd
## (/root for the privleap action), which the probe cannot replicate, so a base with
## data_file=../etc/sink that the probe would realpath onto the overlay still lets qemu open a
## different host path (the ../etc/shadow -> /etc/shadow escape). Every legit caller passes an
## absolute overlay backed by an absolute base, so rejecting non-absolute refs regresses nothing.
## Fails on a probe that realpath-joins a relative ref against the top disk's directory.
mkdir -p -- "${work}/relimg/sub/etc" "${work}/relimg/etc"
printf '%s' 'SINK-DATA' > "${work}/relimg/etc/sink"
rel_base="${work}/relimg/sub/rel_base.qcow2"
## Craft from the base's dir so the relative data_file resolves (base-dir-relative) to the sink.
( cd "${work}/relimg/sub" && qemu-img create -f qcow2 -o data_file=../etc/sink,data_file_raw=on rel_base.qcow2 16 >/dev/null )
rel_overlay="${work}/relimg/sub/etc/sink"
qemu-img create -f qcow2 -b "${rel_base}" -F qcow2 "${rel_overlay}" >/dev/null
rc=0; "${self_contained}" "${rel_overlay}" qcow2 "${rel_base}" >/dev/null 2>&1 || rc=$?
check 'real probe REFUSES a pinned base with a RELATIVE data_file' \
   "$([ "${rc}" -ne 0 ] && printf '%s' yes || printf '%s' no)" 'yes'
true > "${nbd_log}"
rc=0
( nbd_connect /dev/nbd-fake "${rel_overlay}" qcow2 rw "${rel_base}" ) >/dev/null 2>&1 || rc=$?
check 'overlay with a relative-data_file pinned base refused' "$([ "${rc}" -ne 0 ] && printf '%s' yes || printf '%s' no)" 'yes'
check 'qemu-nbd NOT reached for the relative-ref overlay' "$([ ! -s "${nbd_log}" ] && printf '%s' yes || printf '%s' no)" 'yes'

## 4g. A relative BACKING-filename is NOT a data-file: qemu resolves it deterministically against
## the overlay's own directory (and qemu-img reports the resolved ABSOLUTE in full-backing-filename,
## which is exactly what qemu-nbd opens), so an overlay created with a relative `-b base.qcow2`
## pinned to that base is ACCEPTED -- the probe keys on full-backing-filename, never the raw
## relative backing-filename. Fails on a probe that rejected every relative chain ref blanket.
relback_base="${work}/relback_base.qcow2"
qemu-img create -f qcow2 "${relback_base}" 1M >/dev/null
## Craft the overlay from the base's dir so `-b` records a RELATIVE backing-filename.
( cd "${work}" && qemu-img create -f qcow2 -F qcow2 -b relback_base.qcow2 relback_overlay.qcow2 >/dev/null )
relback_overlay="${work}/relback_overlay.qcow2"
rc=0; "${self_contained}" "${relback_overlay}" qcow2 "${relback_base}" >/dev/null 2>&1 || rc=$?
check 'real probe ACCEPTS a relative-backing overlay pinned to its base' \
   "$([ "${rc}" -eq 0 ] && printf '%s' yes || printf '%s' no)" 'yes'
## ...but still only to the CORRECT base: a wrong pin is refused (full-backing-filename off-pin).
rc=0; "${self_contained}" "${relback_overlay}" qcow2 "${decoy}" >/dev/null 2>&1 || rc=$?
check 'real probe REFUSES the relative-backing overlay pinned to a WRONG base' \
   "$([ "${rc}" -ne 0 ] && printf '%s' yes || printf '%s' no)" 'yes'
true > "${nbd_log}"
nbd_connect /dev/nbd-fake "${relback_overlay}" qcow2 rw "${relback_base}" >/dev/null 2>&1 || true
check 'relative-backing overlay pinned to its base reaches qemu-nbd' "$([ -s "${nbd_log}" ] && printf '%s' yes || printf '%s' no)" 'yes'

## 4h. SYMLINK canonicalization: nbd_connect realpaths the disk ONCE and uses the SAME canonical
## path for the probe AND the qemu-nbd open, so a symlinked overlay is resolved to its real target
## before either. qemu-nbd then opens the real overlay (whose relative `-b base.qcow2` resolves to
## the REAL base), the probe vets that same real chain, and pinning the real base is ACCEPTED -- a
## "decoy base beside the symlink" can never be opened, because the symlink never reaches qemu-nbd
## unresolved. The open is driven with the REALPATH, not the symlink string. Fails on code that
## did not canonicalize (which refused the legit real-base pin because the probe saw the decoy).
mkdir -p -- "${work}/sreal" "${work}/slink"
qemu-img create -f qcow2 "${work}/sreal/base.qcow2" 1M >/dev/null
( cd "${work}/sreal" && qemu-img create -f qcow2 -F qcow2 -b base.qcow2 overlay.qcow2 >/dev/null )
qemu-img create -f qcow2 "${work}/slink/base.qcow2" 1M >/dev/null   ## decoy beside the symlink (never opened)
ln --symbolic -- "${work}/sreal/overlay.qcow2" "${work}/slink/link.qcow2"
true > "${nbd_log}"
( nbd_connect /dev/nbd-fake "${work}/slink/link.qcow2" qcow2 rw "${work}/sreal/base.qcow2" ) >/dev/null 2>&1 || true
check 'symlinked overlay pinned to its REAL base reaches qemu-nbd' \
   "$([ -s "${nbd_log}" ] && printf '%s' yes || printf '%s' no)" 'yes'
check 'qemu-nbd opened the realpath, not the symlink string' \
   "$(grep --quiet --fixed-strings -- "${work}/sreal/overlay.qcow2" "${nbd_log}" && ! grep --quiet --fixed-strings -- 'slink/link.qcow2' "${nbd_log}" && printf '%s' yes || printf '%s' no)" 'yes'

## 4i. `..`-THROUGH-A-SYMLINK bypass: nbd_connect's single up-front realpath resolves `..` through
## the KERNEL, so a path like `a/link/../evil.vmdk` (link = a directory symlink) is bound to the
## SAME file for the probe and qemu-nbd. A lexical transform (abspath) would collapse `a/link/..`
## -> `a` and probe a DECOY extent beside the link (symlinked to the allowed disk), while qemu-nbd,
## opening the raw string, follows the symlink and opens a DIFFERENT, off-disk host extent as root.
## With one realpath the probe sees exactly that off-disk extent -> REFUSED, qemu-nbd never reached.
## Fails on the pre-change code (abspath probe + non-canonicalizing nbd_connect), which reached qemu-nbd.
mkdir -p -- "${work}/dd/real/child" "${work}/dd/a"
printf '%s' secret > "${work}/dd/secret"
ln --symbolic -- "${work}/dd/real/child" "${work}/dd/a/link"
printf '%s\n' '# Disk DescriptorFile' 'version=1' 'CID=12345678' 'parentCID=ffffffff' \
   'createType="monolithicFlat"' 'RW 1 FLAT "extent.raw" 0' > "${work}/dd/real/evil.vmdk"
ln --symbolic -- "${work}/dd/real/evil.vmdk" "${work}/dd/a/evil.vmdk"
ln --symbolic -- "${work}/dd/real/evil.vmdk" "${work}/dd/a/extent.raw"   ## lexical decoy -> the allowed disk
ln --symbolic -- "${work}/dd/secret" "${work}/dd/real/extent.raw"        ## kernel target -> off-disk host file
true > "${nbd_log}"
rc=0
( nbd_connect /dev/nbd-fake "${work}/dd/a/link/../evil.vmdk" vmdk rw ) >/dev/null 2>&1 || rc=$?
check 'dotdot-through-symlink crafted extent refused' "$([ "${rc}" -ne 0 ] && printf '%s' yes || printf '%s' no)" 'yes'
check 'qemu-nbd NOT reached for the dotdot-symlink vmdk' "$([ ! -s "${nbd_log}" ] && printf '%s' yes || printf '%s' no)" 'yes'

## 4j. A RELATIVE --disk path (image-mount / vbox-disk-extract forward --disk as given, e.g.
## `image-mount run --disk clean.qcow2`) is absolutized by nbd_connect's realpath before the probe,
## so a clean relative disk reaches qemu-nbd. Canonicalizing is the caller's job, done once here;
## the probe itself requires an absolute path (a relative one fail-closes at its isabs gate). Fails
## on code where nbd_connect did not realpath (the probe then got a relative disk and refused it).
qemu-img create -f qcow2 "${work}/relpath_clean.qcow2" 1M >/dev/null
true > "${nbd_log}"
( cd "${work}" && nbd_connect /dev/nbd-fake relpath_clean.qcow2 qcow2 rw ) >/dev/null 2>&1 || true
check 'relative --disk clean image reaches qemu-nbd (nbd_connect canonicalizes)' \
   "$([ -s "${nbd_log}" ] && printf '%s' yes || printf '%s' no)" 'yes'

printf '%s\n' "" "${pass} pass, ${fail} fail"
[ "${fail}" -eq 0 ] || exit 1
