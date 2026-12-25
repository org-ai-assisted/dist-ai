#!/bin/bash
## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Regression test for remount-secure --check on an ABSENT mount (audit_mount_options).
##
## An optional mount point that is legitimately absent (e.g. /boot/efi on a BIOS
## system, /run/qubes-rpc outside Qubes) has no line in the mounts file, so
## live_options is empty. The audit must treat that as N/A, NOT a deviation --
## consistent with remount_secure returning 0 for a non-existent folder. Falling
## through to the required-option loop with an empty live_options marks every
## intended option missing and fails --check on any host that lacks the mount.
##
## Drives the REAL shipped remount-secure as a whole binary (SECURITY_MISC_REPO,
## wired by dist-ai-tests-all), with a synthetic mounts file; --check neither mounts
## nor needs root, so no stubs are required. Asserts:
##   - /boot/efi absent: audit reports N/A, NO deviation, exit 0 (the fix).
##     Canary: RED on the pre-fix fall-through (DEVIATION '/boot/efi', exit 1).
##   - /boot/efi PRESENT but missing noexec: still a DEVIATION, exit 1 -- the
##     absent-mount fix must not suppress a real present-but-wrong deviation.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

rs_bin="${REMOUNT_SECURE_BIN:-${SECURITY_MISC_REPO:-}/usr/bin/remount-secure#security-misc-shared}"

if [ ! -f "${rs_bin}" ]; then
  printf '%s\n' "FAIL: remount-secure not found at '${rs_bin}'." >&2
  exit 1
fi

fail() {
  printf '%s\n' "FAIL: ${1}" >&2
  exit 1
}

assert_contains() {
  local desc="$1" haystack="$2" needle="$3"
  if [[ "${haystack}" != *"${needle}"* ]]; then
    fail "${desc}: expected output to contain '${needle}' (have: '${haystack}')"
  fi
}

assert_absent() {
  local desc="$1" haystack="$2" needle="$3"
  if [[ "${haystack}" == *"${needle}"* ]]; then
    fail "${desc}: expected output to NOT contain '${needle}' (have: '${haystack}')"
  fi
}

runtime_dir="$(mktemp --directory -t rs-audit-runtime.XXXXXX)"
tmp_cmdline="$(mktemp -t rs-audit-cmdline.XXXXXX)"
mounts_file="$(mktemp -t rs-audit-mounts.XXXXXX)"
cleanup() {
  safe-rm --recursive --force -- "${runtime_dir}"
  safe-rm --force -- "${tmp_cmdline}" "${mounts_file}"
}
trap cleanup EXIT

printf '%s\n' 'BOOT_IMAGE=/vmlinuz ro quiet' > "${tmp_cmdline}"

## Mount table where every level-3 policy folder is compliant. $1, if given, is a
## mounts line for /boot/efi; omit it to leave /boot/efi ABSENT. /run/initramfs and
## the non-noexec group are included so only /boot/efi can deviate.
write_mounts_file() {
  local path
  ## style-ok: no-tmp-hardcode -- fixture mount table entries, not temp files
  for path in /boot /run /dev /dev/shm /proc /sys /tmp /var/tmp /var/log \
    /var/cache /home /root /srv /media /mnt; do
    printf '%s\n' "none ${path} tmpfs rw,nosuid,nodev,noexec,relatime 0 0"
  done > "${mounts_file}"
  for path in /run/initramfs /var /usr /opt /etc; do
    printf '%s\n' "none ${path} tmpfs rw,nosuid,nodev,relatime 0 0"
  done >> "${mounts_file}"
  if [ -n "${1:-}" ]; then
    printf '%s\n' "none /boot/efi tmpfs ${1} 0 0" >> "${mounts_file}"
  fi
}

run_check() {
  ## A fresh runtime dir per call: --check does not write it, but keep it hermetic.
  HELPER_SCRIPTS_PATH=/nonexistent \
    remount_secure_cmdline_file="${tmp_cmdline}" \
    remount_secure_runtime_dir="${runtime_dir}" \
    remount_secure_mounts_file="${mounts_file}" \
    remount_secure_qubes_marker='/nonexistent/qubes-marker' \
    bash -- "${rs_bin}" --check 3 2>&1
}

## /boot/efi absent: N/A, no deviation, exit 0.
write_mounts_file
rc=0
out="$(run_check)" || rc=$?
assert_contains 'absent /boot/efi audited' "${out}" "N/A: '/boot/efi' no mount found"
assert_absent 'absent /boot/efi is not a deviation' "${out}" "DEVIATION: '/boot/efi'"
[ "${rc}" -eq 0 ] \
  || fail "absent optional mount must not fail --check, exit ${rc} (pre-fix fall-through bug)."

## /boot/efi present but missing noexec: the fix must not suppress a real deviation.
write_mounts_file 'rw,nosuid,nodev,relatime'
rc=0
out="$(run_check)" || rc=$?
assert_contains 'present-but-wrong /boot/efi still deviates' "${out}" \
  "DEVIATION: '/boot/efi' missing 'noexec'"
[ "${rc}" -ne 0 ] \
  || fail "a present /boot/efi missing noexec must fail --check, exited 0."

printf '%s\n' "PASS: remount-secure --check absent-mount audit (audit_mount_options)"
