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
## binds /run/qubes-rpc onto itself and remounts it exec (preserving the live qrexec
## contents, unlike a fresh tmpfs) so the shim runs and notifies.
##
## Drives the REAL shipped remount-secure as a whole binary (SECURITY_MISC_REPO, wired by
## dist-ai-tests-all), stubbing id/findmnt/mount for host-safe, root-free isolation and
## recording the mount invocations. Asserts:
##   - Qubes (marker present) + level 3: /run/qubes-rpc is bind-mounted then remounted EXEC
##   - non-Qubes (no marker): no such mount (Qubes-gated)
##   - level 1 (no noexec /run): no such mount (exemption not needed)
##   - --check audits it: a /run/qubes-rpc under /run's noexec is a DEVIATION (fails closed).
## FAILS on pre-fix remount-secure, which has no _run_qubes_rpc.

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
## The exitrd exemption is NOT the subject here; it must read exec-compliant under --check
## so ONLY _run_qubes_rpc drives the deviation (else _run_initramfs also deviates and the
## fail-closed assertion passes vacuously).
initramfs_dir="$(mktemp --directory -t rs-qrpc-initramfs.XXXXXX)"
marker="$(mktemp -t rs-qrpc-marker.XXXXXX)"
tmp_cmdline="$(mktemp -t rs-qrpc-cmdline.XXXXXX)"
cleanup() {
  safe-rm --recursive --force -- "${stub_dir}" "${runtime_dir}" "${qrpc_dir}" "${initramfs_dir}"
  safe-rm --force -- "${mount_log}" "${marker}" "${tmp_cmdline}"
}
trap cleanup EXIT

## id: root (so require_root_maybe passes).
cat > "${stub_dir}/id" <<'STUB'
#!/bin/bash
[ "${1:-}" = "-u" ] && { printf '%s\n' 0; exit 0; }
exit 0
STUB
## findmnt (stub): the qrexec target is NOT its own mount (bare probe exit 1); every other
## path is mounted. For --output options report LEVEL-3-COMPLIANT flags
## (nosuid,nodev,noexec) EXCEPT the exitrd dir (RS_STUB_EXEC_DIR), which reports EXEC so
## that under `remount-secure --check` ONLY _run_qubes_rpc deviates. A bare 'rw,relatime'
## would make every managed mountpoint deviate and force rc!=0, passing the fail-closed
## assertion VACUOUSLY; letting the exitrd read noexec would make _run_initramfs deviate too.
## Paths come from the environment (RS_STUB_*), so the body is a QUOTED heredoc: literal,
## TMPDIR-safe (no $/backtick/quote interpolation baked in at creation time).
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
if [ "${want}" = options ]; then
  case "${target}" in
    "${RS_STUB_EXEC_DIR}") printf '%s\n' 'rw,nosuid,nodev,relatime' ;;
    *) printf '%s\n' 'rw,nosuid,nodev,noexec,relatime' ;;
  esac
  exit 0
fi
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

printf '%s\n' 'BOOT_IMAGE=/vmlinuz ro quiet' > "${tmp_cmdline}"

## $1 = marker path (present => Qubes). Remaining args passed to remount-secure.
run_rs() {
  local mk="$1"; shift
  safe-rm --recursive --force -- "${runtime_dir}"
  mkdir --parents -- "${runtime_dir}"
  printf '%s' '' > "${mount_log}"
  PATH="${stub_dir}:${PATH}" HELPER_SCRIPTS_PATH=/nonexistent \
    RS_STUB_TARGET_DIR="${qrpc_dir}" RS_STUB_EXEC_DIR="${initramfs_dir}" \
    RS_STUB_MOUNT_LOG="${mount_log}" \
    remount_secure_cmdline_file="${tmp_cmdline}" \
    remount_secure_runtime_dir="${runtime_dir}" \
    remount_secure_qubes_rpc_dir="${qrpc_dir}" \
    remount_secure_initramfs_dir="${initramfs_dir}" \
    remount_secure_qubes_marker="${mk}" \
    bash -- "${rs_bin}" "$@" 2>&1
}

## The recorded mount lines touching the qrexec target.
qrpc_mount_lines() {
  grep -F -- "${qrpc_dir}" "${mount_log}" || true
}

## Qubes (marker present) + level 3: bind + remount-exec on /run/qubes-rpc.
run_rs "${marker}" 3 >/dev/null
lines="$(qrpc_mount_lines)"
assert_contains 'qubes level 3 bind' "${lines}" "--bind ${qrpc_dir} ${qrpc_dir}"
remount_line="$(printf '%s\n' "${lines}" | grep -F -- 'remount' || true)"
[ -n "${remount_line}" ] \
  || fail "qubes level 3: no exec remount of the qrexec dir (have: '${lines}')."
assert_contains 'qubes level 3 remount opts' "${remount_line}" 'remount,bind,exec,nosuid,nodev'
assert_absent 'qubes level 3 remount must be exec (no noexec)' "${remount_line}" 'noexec'

## Non-Qubes (marker absent): no qrexec dir mount at all.
run_rs '/nonexistent/qubes-marker' 3 >/dev/null
[ -z "$(qrpc_mount_lines)" ] \
  || fail "non-Qubes: qrexec dir mounted though there is no Qubes marker."

## Level 1 (no noexec /run): the exemption is not needed, so no mount.
run_rs "${marker}" 1 >/dev/null
[ -z "$(qrpc_mount_lines)" ] \
  || fail "level 1: qrexec dir mounted though /run is not noexec."

## --check audits the exemption: /run/qubes-rpc under /run's noexec is a DEVIATION and
## the audit fails closed. This FAILS on pre-fix remount-secure.
rc=0
out="$(run_rs "${marker}" --check 3)" || rc=$?
assert_contains '--check flags the missing qrexec exemption' "${out}" "DEVIATION: '${qrpc_dir}'"
[ "${rc}" -ne 0 ] \
  || fail "--check: a non-executable qrexec dir must fail closed, exited 0."

printf '%s\n' "PASS: remount-secure /run/qubes-rpc exec exemption (_run_qubes_rpc)"
