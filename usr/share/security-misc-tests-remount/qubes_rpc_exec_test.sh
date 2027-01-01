#!/bin/bash
## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Regression test for remount-secure's /run/qubes-rpc exec exemption (_run_qubes_rpc).
##
## On Qubes, user-sysmaint-split drops an executable RPC-block shim at
## /run/qubes-rpc/<service> (qrexec searches /run/qubes-rpc first), to deny dangerous
## RPCs in SYSMAINT mode. A noexec /run stops the shim from exec'ing: qrexec still DENIES
## (fail-closed), but the shim's user notification + audit log are lost. _run_qubes_rpc
## binds /run/qubes-rpc onto itself with exec (preserving the live qrexec
## contents, unlike a fresh tmpfs) so the shim runs and notifies.
##
## Drives the REAL shipped remount-secure as a whole binary (SECURITY_MISC_REPO, wired by
## dist-ai-tests-all), stubbing id/findmnt/mount for host-safe, root-free isolation and
## recording the mount invocations. Asserts:
##   - Qubes (marker present) + level 3: /run/qubes-rpc is bind-mounted EXEC
##   - non-Qubes (no marker): no such mount (Qubes-gated)
##   - level 1 (no noexec /run): no such mount (exemption not needed)
##   - --check audits it: noexec on /run/qubes-rpc is a DEVIATION (fails closed), an
##     executable one passes.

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

stub_dir="$(mktemp --directory -t rs-qrpc-stub.XXXXXX)"
mount_log="$(mktemp -t rs-qrpc-mount.XXXXXX)"
runtime_dir="$(mktemp --directory -t rs-qrpc-runtime.XXXXXX)"
qrpc_dir="$(mktemp --directory -t rs-qrpc-target.XXXXXX)"
## Not the subject here; redirected so the run never touches the host's /run/initramfs.
initramfs_dir="$(mktemp --directory -t rs-qrpc-initramfs.XXXXXX)"
marker="$(mktemp -t rs-qrpc-marker.XXXXXX)"
tmp_cmdline="$(mktemp -t rs-qrpc-cmdline.XXXXXX)"
mounts_file="$(mktemp -t rs-qrpc-mounts.XXXXXX)"
cleanup() {
  safe-rm --recursive --force -- "${stub_dir}" "${runtime_dir}" "${qrpc_dir}" "${initramfs_dir}"
  safe-rm --force -- "${mount_log}" "${marker}" "${tmp_cmdline}" "${mounts_file}"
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

printf '%s\n' 'BOOT_IMAGE=/vmlinuz ro quiet' > "${tmp_cmdline}"

## Mount table for --check: every policy folder is LEVEL-3-COMPLIANT, so only the
## target can deviate. $1 = mount options of the target.
write_mounts_file() {
  local path
  ## style-ok: no-tmp-hardcode -- fixture mount table entry, not a temp file
  for path in /boot /boot/efi /run /dev /dev/shm /proc /sys /tmp /var/tmp /var/log \
    /var/cache /var /usr /home /rw/home /root /srv /media /mnt /opt /etc; do
    printf '%s\n' "none ${path} tmpfs rw,nosuid,nodev,noexec,relatime 0 0"
  done > "${mounts_file}"
  printf '%s\n' "none ${qrpc_dir} tmpfs ${1} 0 0" >> "${mounts_file}"
  printf '%s\n' "none ${initramfs_dir} tmpfs rw,nosuid,nodev,relatime 0 0" >> "${mounts_file}"
}

## $1 = marker path (present => Qubes). Remaining args passed to remount-secure.
run_rs() {
  local mk="$1"; shift
  safe-rm --recursive --force -- "${runtime_dir}"
  mkdir --parents -- "${runtime_dir}"
  printf '%s' '' > "${mount_log}"
  PATH="${stub_dir}:${PATH}" HELPER_SCRIPTS_PATH=/nonexistent \
    RS_STUB_TARGET_DIR="${qrpc_dir}" \
    RS_STUB_MOUNT_LOG="${mount_log}" \
    remount_secure_cmdline_file="${tmp_cmdline}" \
    remount_secure_runtime_dir="${runtime_dir}" \
    remount_secure_qubes_rpc_dir="${qrpc_dir}" \
    remount_secure_initramfs_dir="${initramfs_dir}" \
    remount_secure_mounts_file="${mounts_file}" \
    remount_secure_qubes_marker="${mk}" \
    remount_secure_system_mount_namespace=/proc/self/ns/mnt \
    bash -- "${rs_bin}" "$@" 2>&1
}

## The recorded mount lines touching the qrexec target.
qrpc_mount_lines() {
  grep -F -- "${qrpc_dir}" "${mount_log}" || true
}

## Qubes (marker present) + level 3: exec bind of /run/qubes-rpc.
run_rs "${marker}" --apply 3 >/dev/null
lines="$(qrpc_mount_lines)"
assert_contains 'qubes level 3 exec bind' "${lines}" \
  "--options exec,nosuid,nodev --rbind ${qrpc_dir} ${qrpc_dir}"
assert_absent 'qubes level 3 must be exec (no noexec)' "${lines}" 'noexec'

## Non-Qubes (marker absent): no qrexec dir mount at all.
run_rs '/nonexistent/qubes-marker' --apply 3 >/dev/null
[ -z "$(qrpc_mount_lines)" ] \
  || fail "non-Qubes: qrexec dir mounted though there is no Qubes marker."

## Level 1 (no noexec /run): the exemption is not needed, so no mount.
run_rs "${marker}" --apply 1 >/dev/null
[ -z "$(qrpc_mount_lines)" ] \
  || fail "level 1: qrexec dir mounted though /run is not noexec."

## --check audits the exemption: noexec on /run/qubes-rpc is a DEVIATION and fails closed.
write_mounts_file 'rw,nosuid,nodev,noexec,relatime'
rc=0
out="$(run_rs "${marker}" --check 3)" || rc=$?
assert_contains '--check flags a noexec qrexec dir' "${out}" "DEVIATION: '${qrpc_dir}'"
[ "${rc}" -ne 0 ] \
  || fail "--check: a non-executable qrexec dir must fail closed, exited 0."

## An executable one passes, along with noexec on every other folder.
write_mounts_file 'rw,nosuid,nodev,relatime'
rc=0
out="$(run_rs "${marker}" --check 3)" || rc=$?
assert_absent '--check accepts an executable qrexec dir' "${out}" 'DEVIATION:'
[ "${rc}" -eq 0 ] || fail "--check: compliant mounts should exit 0, got ${rc}."

printf '%s\n' "PASS: remount-secure /run/qubes-rpc exec exemption (_run_qubes_rpc)"
