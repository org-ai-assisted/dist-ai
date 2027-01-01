#!/bin/bash
## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Regression test for remount-secure's /run/initramfs exec exemption (_run_initramfs).
##
## noexec /run silently breaks systemd's shutdown pivot: systemd-shutdown switch_roots
## into /run/initramfs and execs /run/initramfs/shutdown (the dracut 'shutdown' hooks,
## including ram-wipe's cold-boot RAM wipe). /run/initramfs is a plain dir in the /run
## tmpfs, so _run()'s noexec makes the pivot non-executable and systemd skips it with no
## error. _run_initramfs BINDS /run/initramfs onto itself with exec so the pivot runs -- it
## must NOT be a fresh tmpfs: the dracut initramfs places a '.need_shutdown' marker in
## /run/initramfs at boot, and dracut-initramfs-restore early-exits unless that marker is
## present, so a fresh tmpfs would HIDE it and the exitrd restore (hence ram-wipe)
## would be silently skipped -- confirmed on a real-boot e2e. The bind preserves the marker.
##
## Drives the REAL shipped remount-secure as a whole binary (SECURITY_MISC_REPO, wired by
## dist-ai-tests-all), stubbing id/findmnt/mount for host-safe, root-free isolation and
## recording the mount invocations. Asserts:
##   - level 3 (noexec /run): /run/initramfs is bind-mounted EXEC (no noexec), and NOT a
##     fresh tmpfs (which would hide .need_shutdown)
##   - level 1 (no noexec /run): no such mount (exemption not needed)
##   - idempotent: a present status file skips the mount; --force re-applies it
##   - --check audits the exemption: noexec on /run/initramfs is a DEVIATION (non-zero
##     exit), an executable one passes.
## The real kernel mount + exec of the pivot (wipe-ram actually runs) is the image boot/e2e.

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

stub_dir="$(mktemp --directory -t rs-initramfs-stub.XXXXXX)"
mount_log="$(mktemp -t rs-initramfs-mount.XXXXXX)"
runtime_dir="$(mktemp --directory -t rs-initramfs-runtime.XXXXXX)"
initramfs_dir="$(mktemp --directory -t rs-initramfs-target.XXXXXX)"
tmp_cmdline="$(mktemp -t rs-initramfs-cmdline.XXXXXX)"
mounts_file="$(mktemp -t rs-initramfs-mounts.XXXXXX)"
cleanup() {
  safe-rm --recursive --force -- "${stub_dir}" "${runtime_dir}" "${initramfs_dir}"
  safe-rm --force -- "${mount_log}" "${tmp_cmdline}" "${mounts_file}"
}
trap cleanup EXIT

## id: root (so require_root_maybe passes).
cat > "${stub_dir}/id" <<'STUB'
#!/bin/bash
[ "${1:-}" = "-u" ] && { printf '%s\n' 0; exit 0; }
exit 0
STUB
## findmnt (stub): every path is mounted with LEVEL-3-COMPLIANT options, except the
## target (RS_STUB_TARGET_DIR), which is not its own mount. Paths come from the
## environment, so the heredoc is quoted.
cat > "${stub_dir}/findmnt" <<'STUB'
#!/bin/bash
target="${@: -1}"
[ "${target}" = "${RS_STUB_TARGET_DIR}" ] && exit 1
printf '%s\n' 'rw,nosuid,nodev,noexec,relatime'
STUB
## mount (stub): record the invocation, never touch the real mount table. mount_log path
## from the environment (quoted heredoc, TMPDIR-safe).
cat > "${stub_dir}/mount" <<'STUB'
#!/bin/bash
printf '%s\n' "$*" >> "${RS_STUB_MOUNT_LOG}"
exit 0
STUB
chmod 0755 -- "${stub_dir}/id" "${stub_dir}/findmnt" "${stub_dir}/mount"

## No drop-in config; the explicit argv level drives the run.
printf '%s\n' 'BOOT_IMAGE=/vmlinuz ro quiet' > "${tmp_cmdline}"

## Mount table for --check: every policy folder is LEVEL-3-COMPLIANT, so only the
## target can deviate. $1 = mount options of the target.
write_mounts_file() {
  local path
  ## style-ok: no-tmp-hardcode -- fixture mount table entry, not a temp file
  for path in /boot /boot/efi /run /dev /dev/shm /proc /sys /tmp /var/tmp /var/log \
    /var/cache /var /usr /home /root /srv /media /mnt /opt /etc; do
    printf '%s\n' "none ${path} tmpfs rw,nosuid,nodev,noexec,relatime 0 0"
  done > "${mounts_file}"
  printf '%s\n' "none ${initramfs_dir} tmpfs ${1} 0 0" >> "${mounts_file}"
}

run_rs() {
  ## Fresh runtime dir per call so a prior status file does not bleed across cases.
  safe-rm --recursive --force -- "${runtime_dir}"
  mkdir --parents -- "${runtime_dir}"
  printf '%s' '' > "${mount_log}"
  PATH="${stub_dir}:${PATH}" HELPER_SCRIPTS_PATH=/nonexistent \
    RS_STUB_TARGET_DIR="${initramfs_dir}" RS_STUB_MOUNT_LOG="${mount_log}" \
    remount_secure_cmdline_file="${tmp_cmdline}" \
    remount_secure_runtime_dir="${runtime_dir}" \
    remount_secure_initramfs_dir="${initramfs_dir}" \
    remount_secure_mounts_file="${mounts_file}" \
    remount_secure_qubes_marker=/nonexistent \
    remount_secure_system_mount_namespace=/proc/self/ns/mnt \
    bash -- "${rs_bin}" "$@" 2>&1
}

## The recorded mount lines touching the exitrd staging dir.
initramfs_mount_lines() {
  grep -F -- "${initramfs_dir}" "${mount_log}" || true
}

## Level 3 (noexec /run): exec bind of /run/initramfs -- NOT a fresh tmpfs, which would
## hide the boot-placed .need_shutdown marker and skip the exitrd restore (ram-wipe).
run_rs --apply 3 >/dev/null
lines="$(initramfs_mount_lines)"
assert_contains 'level 3 initramfs exec bind' "${lines}" \
  "--options exec,nosuid,nodev --rbind ${initramfs_dir} ${initramfs_dir}"
assert_absent 'level 3 initramfs must NOT be a fresh tmpfs' "${lines}" '--types tmpfs'
assert_absent 'level 3 initramfs must be exec (no noexec)' "${lines}" 'noexec'

## Level 1 (no noexec /run): the exemption is not needed, so no such mount.
run_rs --apply 1 >/dev/null
[ -z "$(initramfs_mount_lines)" ] \
  || fail "level 1: initramfs exec mount made though /run is not noexec."

## Idempotent: a present status file skips the mount on a plain re-run.
safe-rm --recursive --force -- "${runtime_dir}"
mkdir --parents -- "${runtime_dir}"
touch "${runtime_dir}/_run_initramfs"
printf '%s' '' > "${mount_log}"
PATH="${stub_dir}:${PATH}" HELPER_SCRIPTS_PATH=/nonexistent \
  RS_STUB_TARGET_DIR="${initramfs_dir}" RS_STUB_MOUNT_LOG="${mount_log}" \
  remount_secure_cmdline_file="${tmp_cmdline}" \
  remount_secure_runtime_dir="${runtime_dir}" \
  remount_secure_initramfs_dir="${initramfs_dir}" \
  remount_secure_qubes_marker=/nonexistent \
  remount_secure_system_mount_namespace=/proc/self/ns/mnt \
  bash -- "${rs_bin}" --apply 3 >/dev/null 2>&1
[ -z "$(initramfs_mount_lines)" ] \
  || fail "idempotent: status file present but initramfs mount made again."

## --force re-applies even with the status file present.
mkdir --parents -- "${runtime_dir}"
touch "${runtime_dir}/_run_initramfs"
printf '%s' '' > "${mount_log}"
PATH="${stub_dir}:${PATH}" HELPER_SCRIPTS_PATH=/nonexistent \
  RS_STUB_TARGET_DIR="${initramfs_dir}" RS_STUB_MOUNT_LOG="${mount_log}" \
  remount_secure_cmdline_file="${tmp_cmdline}" \
  remount_secure_runtime_dir="${runtime_dir}" \
  remount_secure_initramfs_dir="${initramfs_dir}" \
  remount_secure_qubes_marker=/nonexistent \
  remount_secure_system_mount_namespace=/proc/self/ns/mnt \
  bash -- "${rs_bin}" --apply --force 3 >/dev/null 2>&1
[ -n "$(initramfs_mount_lines)" ] \
  || fail "--force: status file present but initramfs mount NOT re-applied."

## --check audits the exemption: noexec on /run/initramfs is a DEVIATION and fails closed.
write_mounts_file 'rw,nosuid,nodev,noexec,relatime'
rc=0
out="$(run_rs --check 3)" || rc=$?
assert_contains '--check flags a noexec exitrd dir' "${out}" "DEVIATION: '${initramfs_dir}'"
[ "${rc}" -ne 0 ] \
  || fail "--check: a non-executable exitrd staging must fail closed, exited 0."

## An executable one passes, along with noexec on every other folder.
write_mounts_file 'rw,nosuid,nodev,relatime'
rc=0
out="$(run_rs --check 3)" || rc=$?
assert_absent '--check accepts an executable exitrd dir' "${out}" 'DEVIATION:'
[ "${rc}" -eq 0 ] || fail "--check: compliant mounts should exit 0, got ${rc}."

printf '%s\n' "PASS: remount-secure /run/initramfs exec exemption (_run_initramfs)"
