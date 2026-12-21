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
## error. _run_initramfs BINDS /run/initramfs onto itself and remounts it exec so the pivot
## runs -- it must NOT be a fresh tmpfs: the dracut initramfs places a '.need_shutdown'
## marker in /run/initramfs at boot, and dracut-initramfs-restore early-exits unless that
## marker is present, so a fresh tmpfs would HIDE it and the exitrd restore (hence ram-wipe)
## would be silently skipped -- confirmed on a real-boot e2e. The bind preserves the marker.
##
## Drives the REAL shipped remount-secure as a whole binary (SECURITY_MISC_REPO, wired by
## dist-ai-tests-all), stubbing id/findmnt/mount for host-safe, root-free isolation and
## recording the mount invocations. Asserts:
##   - level 3 (noexec /run): /run/initramfs is bind-mounted then remounted EXEC (no noexec),
##     and NOT a fresh tmpfs (which would hide .need_shutdown) -- the latter is the canary
##     that FAILS on the earlier fresh-tmpfs code
##   - level 1 (no noexec /run): no such mount (exemption not needed)
##   - idempotent: a present status file skips the mount; --force re-applies it
##   - --check audits the exemption: a /run/initramfs under /run's noexec is a DEVIATION
##     (non-zero exit) -- this FAILS on pre-fix code, where the exemption does not exist.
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
cleanup() {
  safe-rm --recursive --force -- "${stub_dir}" "${runtime_dir}" "${initramfs_dir}"
  safe-rm --force -- "${mount_log}" "${tmp_cmdline}"
}
trap cleanup EXIT

## id: root (so require_root_maybe passes).
cat > "${stub_dir}/id" <<'STUB'
#!/bin/bash
[ "${1:-}" = "-u" ] && { printf '%s\n' 0; exit 0; }
exit 0
STUB
## findmnt (stub): the exitrd target is NOT its own mount (bare probe exit 1); every other
## path is mounted. For --output options report LEVEL-3-COMPLIANT flags
## (nosuid,nodev,noexec) so that under `remount-secure --check` ONLY the exitrd exemption
## deviates -- a bare 'rw,relatime' makes every managed mountpoint (/run, /proc, /tmp, ...)
## deviate and force rc!=0, which would pass the fail-closed assertion VACUOUSLY (it could
## not tell a fail-closed _run_initramfs from a fail-open one). Paths come from the
## environment (RS_STUB_*), so the body is a QUOTED heredoc: literal, TMPDIR-safe (no
## $/backtick/quote interpolation baked in at creation time).
cat > "${stub_dir}/findmnt" <<'STUB'
#!/bin/bash
want=""
target=""
prev=""
for a in "$@"; do
  case "${a}" in
    --output) prev=output ;;
    options|PROPAGATION) [ "${prev}" = output ] && want="${a}" ; prev="" ;;
    --*) prev="" ;;
    *) target="${a}" ; prev="" ;;
  esac
done
[ "${want}" = options ] && { printf '%s\n' 'rw,nosuid,nodev,noexec,relatime' ; exit 0 ; }
[ "${want}" = PROPAGATION ] && { printf '%s\n' 'shared' ; exit 0 ; }
## Only the bare mountpoint-existence probe (no --output query, handled above) reports
## "not a mount" -- so the failure cannot leak into an unrelated findmnt call.
[ -z "${want}" ] && [ "${target}" = "${RS_STUB_TARGET_DIR}" ] && exit 1
exit 0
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
    remount_secure_qubes_marker=/nonexistent \
    bash -- "${rs_bin}" "$@" 2>&1
}

## The recorded mount lines touching the exitrd staging dir.
initramfs_mount_lines() {
  grep -F -- "${initramfs_dir}" "${mount_log}" || true
}

## Level 3 (noexec /run): bind + remount-exec at /run/initramfs -- NOT a fresh tmpfs, which
## would hide the boot-placed .need_shutdown marker and skip the exitrd restore (ram-wipe).
run_rs 3 >/dev/null
lines="$(initramfs_mount_lines)"
assert_contains 'level 3 initramfs bind' "${lines}" "--bind ${initramfs_dir} ${initramfs_dir}"
## Canary: a fresh tmpfs hides .need_shutdown -> the pivot is skipped. This FAILS on the
## earlier fresh-tmpfs code, which a real-boot e2e proved does not run wipe-ram.
assert_absent 'level 3 initramfs must NOT be a fresh tmpfs' "${lines}" '--types tmpfs'
remount_line="$(printf '%s\n' "${lines}" | grep -F -- 'remount' || true)"
[ -n "${remount_line}" ] \
  || fail "level 3: no exec remount of the exitrd staging dir (have: '${lines}')."
assert_contains 'level 3 initramfs remount opts' "${remount_line}" 'remount,bind,exec,nosuid,nodev'
assert_absent 'level 3 initramfs must be exec (no noexec)' "${remount_line}" 'noexec'

## Level 1 (no noexec /run): the exemption is not needed, so no such mount.
run_rs 1 >/dev/null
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
  bash -- "${rs_bin}" 3 >/dev/null 2>&1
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
  bash -- "${rs_bin}" --force 3 >/dev/null 2>&1
[ -n "$(initramfs_mount_lines)" ] \
  || fail "--force: status file present but initramfs mount NOT re-applied."

## --check audits the exemption: /run/initramfs under /run's noexec is a DEVIATION,
## and the audit fails closed (non-zero exit). This FAILS on pre-fix remount-secure.
rc=0
out="$(run_rs --check 3)" || rc=$?
assert_contains '--check flags the missing exemption' "${out}" "DEVIATION: '${initramfs_dir}'"
[ "${rc}" -ne 0 ] \
  || fail "--check: a non-executable exitrd staging must fail closed, exited 0."

printf '%s\n' "PASS: remount-secure /run/initramfs exec exemption (_run_initramfs)"
