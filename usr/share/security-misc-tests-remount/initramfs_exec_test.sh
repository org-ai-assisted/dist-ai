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
## error. _run_initramfs carves /run/initramfs as its OWN exec tmpfs so the pivot runs.
##
## Drives the REAL shipped remount-secure as a whole binary (SECURITY_MISC_REPO, wired by
## dist-ai-tests-all), stubbing id/findmnt/mount for host-safe, root-free isolation and
## recording the mount invocations. Asserts:
##   - level 3 (noexec /run): an EXEC tmpfs is mounted at /run/initramfs (no noexec)
##   - level 1 (no noexec /run): no such mount (exemption not needed)
##   - idempotent: a present status file skips the mount; --force re-applies it
##   - --check audits the exemption: a /run/initramfs under /run's noexec is a DEVIATION
##     (non-zero exit) -- this FAILS on pre-fix code, where the exemption does not exist.
## The real kernel mount + exec of the pivot is covered by the image boot/e2e test.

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
## findmnt: the initramfs target is NOT its own mount (exit 1); every other path is
## mounted (exit 0). Any --output query prints a plausible options/propagation value so
## the real remount path proceeds without touching the host mount table.
cat > "${stub_dir}/findmnt" <<STUB
#!/bin/bash
want=""
target=""
prev=""
for a in "\$@"; do
  case "\${a}" in
    --output) prev=output ;;
    options|PROPAGATION) [ "\${prev}" = output ] && want="\${a}" ; prev="" ;;
    --*) prev="" ;;
    *) target="\${a}" ; prev="" ;;
  esac
done
[ "\${want}" = options ] && { printf '%s\n' 'rw,relatime' ; exit 0 ; }
[ "\${want}" = PROPAGATION ] && { printf '%s\n' 'shared' ; exit 0 ; }
## Only the bare mountpoint-existence probe (no --output query, handled above) reports
## "not a mount" -- so the failure cannot leak into an unrelated findmnt call.
[ -z "\${want}" ] && [ "\${target}" = "${initramfs_dir}" ] && exit 1
exit 0
STUB
## mount: record the invocation, never touch the real mount table.
cat > "${stub_dir}/mount" <<STUB
#!/bin/bash
printf '%s\n' "\$*" >> "${mount_log}"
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
    remount_secure_cmdline_file="${tmp_cmdline}" \
    remount_secure_runtime_dir="${runtime_dir}" \
    remount_secure_initramfs_dir="${initramfs_dir}" \
    bash -- "${rs_bin}" "$@" 2>&1
}

## The recorded mount line for our exec tmpfs at the initramfs target.
initramfs_mount_line() {
  grep -F -- "${initramfs_dir}" "${mount_log}" | grep -F -- 'tmpfs' || true
}

## Level 3 (noexec /run): an EXEC tmpfs is mounted at /run/initramfs.
run_rs 3 >/dev/null
line="$(initramfs_mount_line)"
[ -n "${line}" ] \
  || fail "level 3: no tmpfs mounted at the initramfs target (have log: '$(cat -- "${mount_log}")')."
assert_contains 'level 3 initramfs tmpfs type' "${line}" '--types tmpfs'
assert_contains 'level 3 initramfs nosuid,nodev' "${line}" 'nosuid,nodev'
## The whole point: the exitrd staging mount must be EXECUTABLE.
assert_absent 'level 3 initramfs must be exec (no noexec)' "${line}" 'noexec'

## Level 1 (no noexec /run): the exemption is not needed, so no tmpfs there.
run_rs 1 >/dev/null
[ -z "$(initramfs_mount_line)" ] \
  || fail "level 1: initramfs exec tmpfs mounted though /run is not noexec."

## Idempotent: a present status file skips the mount on a plain re-run.
safe-rm --recursive --force -- "${runtime_dir}"
mkdir --parents -- "${runtime_dir}"
touch "${runtime_dir}/_run_initramfs"
printf '%s' '' > "${mount_log}"
PATH="${stub_dir}:${PATH}" HELPER_SCRIPTS_PATH=/nonexistent \
  remount_secure_cmdline_file="${tmp_cmdline}" \
  remount_secure_runtime_dir="${runtime_dir}" \
  remount_secure_initramfs_dir="${initramfs_dir}" \
  bash -- "${rs_bin}" 3 >/dev/null 2>&1
[ -z "$(initramfs_mount_line)" ] \
  || fail "idempotent: status file present but initramfs tmpfs mounted again."

## --force re-applies even with the status file present.
mkdir --parents -- "${runtime_dir}"
touch "${runtime_dir}/_run_initramfs"
printf '%s' '' > "${mount_log}"
PATH="${stub_dir}:${PATH}" HELPER_SCRIPTS_PATH=/nonexistent \
  remount_secure_cmdline_file="${tmp_cmdline}" \
  remount_secure_runtime_dir="${runtime_dir}" \
  remount_secure_initramfs_dir="${initramfs_dir}" \
  bash -- "${rs_bin}" --force 3 >/dev/null 2>&1
[ -n "$(initramfs_mount_line)" ] \
  || fail "--force: status file present but initramfs tmpfs NOT re-mounted."

## --check audits the exemption: /run/initramfs under /run's noexec is a DEVIATION,
## and the audit fails closed (non-zero exit). This FAILS on pre-fix remount-secure.
rc=0
out="$(run_rs --check 3)" || rc=$?
assert_contains '--check flags the missing exemption' "${out}" "DEVIATION: '${initramfs_dir}'"
[ "${rc}" -ne 0 ] \
  || fail "--check: a non-executable exitrd staging must fail closed, exited 0."

printf '%s\n' "PASS: remount-secure /run/initramfs exec exemption (_run_initramfs)"
