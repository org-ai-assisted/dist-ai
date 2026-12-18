#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Pins the pure decision logic of qubes-template-ingest.bsh (the RPM -> standalone-bootable qcow2
## transform's testable building blocks), sourced define-only. No loop device, no chroot, no root:
##   - qubes_ingest_image_kind: classifies the reassembled payload (GNU-tar-wrapped vs bare disk).
##   - qubes_ingest_mask_units: carries the Xen/dom0 units that MUST be masked (coupling 4).
##   - qubes_ingest_initramfs_hook_paths: the Xen-wait hooks to REMOVE (coupling 2).
##   - qubes_ingest_apt_sources_content: the local file:// mirror sources body.
##   - qubes_ingest_fstab_repoint: dmroot -> UUID + /dev/xvd* commented (coupling 3).
##   - qubes_ingest_grub_root_content: root=UUID appended LAST (coupling 3).
##   - qubes_ingest_resolve_root_uuid: blkid retry (happy + the no-UUID failure).

## style-ok: R-003 -- 3-space indent to match the image-test siblings.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

here="$(cd -- "$(dirname -- "$(readlink --canonicalize -- "$0")")" && pwd)"
lib="${here}/../../libexec/image-test/qubes-template-ingest.bsh"
[ -r "${lib}" ] || { printf '%s\n' "FAIL: qubes-template-ingest.bsh not found at ${lib}" >&2; exit 1; }
# shellcheck source=../../libexec/image-test/qubes-template-ingest.bsh
source "${lib}"

pass=0
fail=0
assert() {
   local label="$1"
   shift
   if "$@"; then
      pass=$(( pass + 1 ))
      printf '%s\n' "PASS: ${label}"
   else
      fail=$(( fail + 1 ))
      printf '%s\n' "FAIL: ${label}"
   fi
}

work="$(mktemp --directory --tmpdir qit-ingest.XXXXXX)"
# shellcheck disable=SC2317  ## runs via the EXIT trap
cleanup() { safe-rm --recursive --force -- "${work}"; }
trap cleanup EXIT

## --- qubes_ingest_image_kind ---
assert "image_kind: a GNU tar payload -> tar" \
   test "$(qubes_ingest_image_kind 'POSIX tar archive (GNU)')" = tar
assert "image_kind: a DOS/MBR boot sector -> raw" \
   test "$(qubes_ingest_image_kind 'DOS/MBR boot sector; partition 1 ...')" = raw
assert "image_kind: filesystem data -> raw" \
   test "$(qubes_ingest_image_kind 'Linux rev 1.0 ext4 filesystem data')" = raw
ik_rc=0
qubes_ingest_image_kind 'something unknown' >/dev/null 2>&1 || ik_rc=$?
assert "image_kind: an unrecognised type fails (rc 2)" test "${ik_rc}" -eq 2

## --- qubes_ingest_mask_units: the KNOWN-FATAL standalone units must be masked ---
mask="$(qubes_ingest_mask_units)"
assert "mask_units: masks qubes-db.service" grep --quiet --fixed-strings -- 'qubes-db.service' <<< "${mask}"
assert "mask_units: masks qubes-qrexec-agent.service" \
   grep --quiet --fixed-strings -- 'qubes-qrexec-agent.service' <<< "${mask}"
assert "mask_units: masks xen.service" grep --quiet --fixed-strings -- 'xen.service' <<< "${mask}"
assert "mask_units: masks qubes-mount-dirs.service (/rw out of scope)" \
   grep --quiet --fixed-strings -- 'qubes-mount-dirs.service' <<< "${mask}"
## it must NOT mask a security-misc / stock unit (those are what the test EXERCISES).
assert "mask_units: does NOT mask remount-secure.service" \
   test -z "$(grep --fixed-strings -- 'remount-secure' <<< "${mask}" || true)"

## --- qubes_ingest_initramfs_hook_paths: the Xen-wait hooks to remove ---
hooks="$(qubes_ingest_initramfs_hook_paths)"
assert "hook_paths: lists the qubes_cow_setup local-top" \
   grep --quiet --fixed-strings -- 'scripts/local-top/qubes_cow_setup' <<< "${hooks}"
assert "hook_paths: lists the qubes_vm hook" grep --quiet --fixed-strings -- 'hooks/qubes_vm' <<< "${hooks}"
assert "hook_paths: lists conf.d/qubes.conf" grep --quiet --fixed-strings -- 'conf.d/qubes.conf' <<< "${hooks}"

## --- qubes_ingest_apt_sources_content: local mirror, Trusted (unsigned by design) ---
src="$(qubes_ingest_apt_sources_content trixie)"
assert "apt_sources: points at the file:// local mirror" \
   grep --quiet --fixed-strings -- 'file:///srv/debian-mirror/debian' <<< "${src}"
assert "apt_sources: threads the suite" grep --quiet --fixed-strings -- 'Suites: trixie trixie-updates' <<< "${src}"
assert "apt_sources: the security suite" grep --quiet --fixed-strings -- 'Suites: trixie-security' <<< "${src}"
assert "apt_sources: Trusted: yes (unsigned local mirror)" \
   grep --quiet --fixed-strings -- 'Trusted: yes' <<< "${src}"

## --- qubes_ingest_fstab_repoint: dmroot -> UUID, /dev/xvd* commented ---
fstab="${work}/fstab"
printf '%s\n' \
   '/dev/mapper/dmroot / ext4 defaults 0 1' \
   '/dev/xvdb1 /rw ext4 defaults 0 2' \
   'proc /proc proc defaults 0 0' > "${fstab}"
qubes_ingest_fstab_repoint "${fstab}" 'DEAD-BEEF'
assert "fstab_repoint: dmroot rewritten to UUID=" \
   grep --quiet --fixed-strings -- 'UUID=DEAD-BEEF / ext4 defaults,noatime 0 1' "${fstab}"
assert "fstab_repoint: no live /dev/mapper/dmroot line remains" \
   test -z "$(grep --extended-regexp -- '^/dev/mapper/dmroot' "${fstab}" || true)"
assert "fstab_repoint: /dev/xvd* line commented out (boottest-disabled)" \
   grep --quiet --fixed-strings -- '# boottest-disabled: /dev/xvdb1' "${fstab}"
assert "fstab_repoint: unrelated proc line untouched" \
   grep --quiet --fixed-strings -- 'proc /proc proc defaults 0 0' "${fstab}"

## --- qubes_ingest_grub_root_content: root=UUID appended LAST on the linux line ---
grub_root="$(qubes_ingest_grub_root_content ABCD-1234)"
# shellcheck disable=SC2016  # the literal $GRUB_CMDLINE_LINUX is the EXPECTED grub.d content (fixed-strings match), not an expansion
assert "grub_root: appends root=UUID to GRUB_CMDLINE_LINUX" \
   grep --quiet --fixed-strings -- 'GRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX root=UUID=ABCD-1234"' <<< "${grub_root}"

## --- qubes_ingest_resolve_root_uuid: blkid retry ---
stub_dir="${work}/bin"
install -d -- "${stub_dir}"
cat > "${stub_dir}/blkid-ok" <<'EOF'
#!/bin/bash
printf '%s\n' 'FEED-FACE'
EOF
cat > "${stub_dir}/blkid-empty" <<'EOF'
#!/bin/bash
exit 0
EOF
## no-op sleep + udevadm so the retry path does not actually wait.
cat > "${stub_dir}/sleep" <<'EOF'
#!/bin/bash
exit 0
EOF
cat > "${stub_dir}/udevadm" <<'EOF'
#!/bin/bash
exit 0
EOF
chmod +x "${stub_dir}"/*
export PATH="${stub_dir}:${PATH}"
assert "resolve_root_uuid: returns the blkid UUID (happy path)" \
   test "$(BLKID="${stub_dir}/blkid-ok" qubes_ingest_resolve_root_uuid /dev/loop0p3)" = 'FEED-FACE'
ru_rc=0
BLKID="${stub_dir}/blkid-empty" QUBES_INGEST_UUID_RETRIES=2 UDEVADM="${stub_dir}/udevadm" \
   qubes_ingest_resolve_root_uuid /dev/loop0p3 >/dev/null 2>&1 || ru_rc=$?
assert "resolve_root_uuid: fails when blkid never yields a UUID" test "${ru_rc}" -ne 0

## --- qubes_ingest_finalize: hands ONLY the qcow2 to the VM account, never the (root-owned) run dir.
## REGRESSION for the symlink-TOCTOU: chowning the whole dir recursively would let the unprivileged
## account plant a symlink there during boot and redirect a later root write (LPE).
fin_dir="${work}/run"
install -d -- "${fin_dir}"
printf '%s\n' raw-bytes > "${fin_dir}/disk.raw"
cat > "${stub_dir}/qemu-img-rec" <<'EOF'
#!/bin/bash
## convert -f raw -O qcow2 RAW OUT -> just create OUT (the last arg).
true > "${@: -1}"
EOF
cat > "${stub_dir}/chown-rec" <<EOF
#!/bin/bash
printf '%s\n' "\$*" >> "${work}/chown.args"
EOF
chmod +x "${stub_dir}/qemu-img-rec" "${stub_dir}/chown-rec"
true > "${work}/chown.args"
QEMU_IMG="${stub_dir}/qemu-img-rec" CHOWN="${stub_dir}/chown-rec" \
   qubes_ingest_finalize "${fin_dir}/disk.raw" "${fin_dir}/template-boot.qcow2" testuser
assert "finalize: chowns the qcow2 FILE to the VM user" \
   grep --quiet --fixed-strings -- "testuser:testuser ${fin_dir}/template-boot.qcow2" "${work}/chown.args"
assert "finalize: NO recursive chown (the run dir is not handed to the account -- TOCTOU closed)" \
   test -z "$(grep --fixed-strings -- 'recursive' "${work}/chown.args" || true)"
assert "finalize: does NOT chown the run dir itself" \
   test -z "$(grep --extended-regexp -- "testuser:testuser ${fin_dir}\$" "${work}/chown.args" || true)"

printf '%s\n' "" "${pass} pass, ${fail} fail, 0 skip"
[ "${fail}" -eq 0 ] || exit 1
