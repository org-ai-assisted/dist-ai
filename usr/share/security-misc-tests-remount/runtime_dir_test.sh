#!/bin/bash
## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Regression test for 'remount-secure --runtime-dir-uid <uid>' -- the per-login
## /run/user/<uid> noexec hardening invoked from the user-runtime-dir@.service
## ExecStartPost drop-in (logind mounts that tmpfs nosuid,nodev but never noexec).
##
## Asserts (with 'id'/'findmnt'/'mount' stubbed, and the /run/user base + the
## status dir redirected into a temp tree, so the logic runs without root or real
## mounts):
##   - a non-numeric / empty / injection uid fails closed in the PARSER, before any
##     mount path is built ("not an integer")
##   - level gating: noexec is added only at effective level >= 2; level 1 remounts
##     nosuid,nodev only
##   - the exact remount invocation (remount,nosuid,nodev,noexec /run/user/<uid>),
##     with mount propagation left UNTOUCHED (no --make-private / --make-shared)
##   - the 'noremountsecure' off-switch (-> level 0) is a no-op (exit 0, no mount)
##   - a /run/user/<uid> that exists but is not yet mounted is bind-mounted with the
##     same hardened options (not an error), so hardening still applies
##   - non-root fails closed
## The real kernel remount + exec-block is covered by the image boot test.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

## Hermeticity: the subject reads 'option_force' via bash dynamic scope and prefixes
## audited paths with NEWROOT. An inherited value from the caller's environment (e.g.
## a CI runner that exports either) would leak into every subject invocation below --
## option_force=true forces past the completion marker, which would FALSE-PASS the
## marker-collision canary against pre-fix code, and NEWROOT would shift the audited
## paths. Clear both once here so every invocation drives the subject's own defaults.
unset option_force NEWROOT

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
    fail "${desc}: expected output to contain '${needle}'"
  fi
}

assert_absent() {
  local desc="$1" haystack="$2" needle="$3"
  if [[ "${haystack}" == *"${needle}"* ]]; then
    fail "${desc}: expected output to NOT contain '${needle}'"
  fi
}

test_dir="$(mktemp --directory -t rs-runtime-test.XXXXXX)"
stub_dir="${test_dir}/stub"
mount_log="${test_dir}/mount.log"
tmp_cmdline="${test_dir}/cmdline"
## The remount target must EXIST: remount_secure short-circuits (no mount) when
## 'test -d "${mount_folder}"' is false, and 'test -d' is a builtin the PATH stubs
## cannot intercept. remount_secure_user_runtime_dir_base redirects /run/user into
## this tree so the test is hermetic (no dependency on a real /run/user/<uid>).
uid=1000
run_user_base="${test_dir}/run-user"
mkdir --parents -- "${stub_dir}" "${run_user_base}/${uid}"
cleanup() {
  safe-rm --recursive --force -- "${test_dir}"
}
trap cleanup EXIT

## id: report RS_TEST_UID (default 0 = root) for 'id -u'.
cat > "${stub_dir}/id" <<'STUB'
#!/bin/bash
[ "${1:-}" = "-u" ] && { printf '%s\n' "${RS_TEST_UID:-0}"; exit 0; }
exit 0
STUB
## findmnt: mounted unless RS_TEST_MOUNTED=0; no option output (so the
## already-has-intended-options short-circuit never fires).
cat > "${stub_dir}/findmnt" <<'STUB'
#!/bin/bash
[ "${RS_TEST_MOUNTED:-1}" = "1" ] && exit 0
exit 1
STUB
## mount: record the invocation, never touch the real mount table.
cat > "${stub_dir}/mount" <<STUB
#!/bin/bash
printf '%s\n' "\$*" >> "${mount_log}"
exit 0
STUB
chmod 0755 -- "${stub_dir}/id" "${stub_dir}/findmnt" "${stub_dir}/mount"

## No drop-in config (HELPER_SCRIPTS_PATH points nowhere) -> the hardcoded default
## level 3, i.e. the noexec-applying path, unless the cmdline opts out.
printf '%s\n' 'BOOT_IMAGE=/vmlinuz ro quiet' > "${tmp_cmdline}"

run_rtd() {
  ## $1 uid; $2 optional positional level token; honors RS_TEST_UID /
  ## RS_TEST_MOUNTED / the cmdline file from the env. A FRESH status dir per call so
  ## the 'already remounted earlier' status-file short-circuit never suppresses a
  ## later invocation's mount.
  local rsrun rc
  ## Staged under ${test_dir} (swept by the EXIT trap) and errexit-GUARDED: the
  ## fail-closed cases exit non-zero, and without the '|| rc=$?' guard errexit
  ## would abort the function BEFORE the safe-rm below, leaking the status dir.
  rsrun="$(mktemp --directory -p "${test_dir}" rs-runtime-run.XXXXXX)"
  rc=0
  PATH="${stub_dir}:${PATH}" HELPER_SCRIPTS_PATH=/nonexistent \
    remount_secure_cmdline_file="${tmp_cmdline}" \
    remount_secure_runtime_dir="${rsrun}" \
    remount_secure_user_runtime_dir_base="${run_user_base}" \
    bash -- "${rs_bin}" ${2:+"${2}"} --runtime-dir-uid "${1}" 2>&1 || rc=$?
  safe-rm --recursive --force -- "${rsrun}"
  return "${rc}"
}

## A non-numeric / empty / injection uid must fail closed in the PARSER, before any
## mount path is built.
for bad in 'abc' '' '10; rm -rf /' '../0'; do
  printf '%s' '' > "${mount_log}"
  rc=0
  out="$(run_rtd "${bad}")" || rc=$?
  [ "${rc}" -ne 0 ] || fail "non-numeric uid '${bad}' should fail but exited 0."
  assert_contains "bad uid '${bad}'" "${out}" 'not an integer'
  [ ! -s "${mount_log}" ] || fail "bad uid '${bad}' must not invoke mount."
done

## Default level 3 + mounted + root: noexec IS applied with the exact options, and
## propagation is left UNTOUCHED. --runtime-dir-uid only ADDS noexec to /run/user/<uid>
## in whatever mount namespace it runs in: the init namespace (user-runtime-dir@.service
## ExecStartPost) and, via the pam_exec hook, each login session's own namespace.
## /run/user/<uid> reaches sessions because /run is MS_SHARED (stock systemd), not by
## anything here. A --make-* would disturb that: --make-private severs propagation
## (empty XDG, autologin dies); --make-shared is a redundant no-op. So neither appears.
printf '%s' '' > "${mount_log}"
out="$(run_rtd "${uid}")"
log="$(cat -- "${mount_log}")"
assert_contains 'level 3 remount opts' "${log}" 'remount,nosuid,nodev,noexec'
assert_contains 'level 3 remount target' "${log}" "${run_user_base}/${uid}"
assert_absent 'level 3 no --make-private (would break XDG)' "${log}" '--make-private'
assert_absent 'level 3 no --make-shared (misleading no-op)' "${log}" '--make-shared'

## Level gating: at level 1 (passed positionally), only nosuid,nodev -- NO noexec.
## noexec starts at level 2, matching /run's own gating.
printf '%s' '' > "${mount_log}"
out="$(run_rtd "${uid}" 1)"
log="$(cat -- "${mount_log}")"
assert_contains 'level 1 remount opts' "${log}" 'remount,nosuid,nodev'
assert_absent 'level 1 no noexec' "${log}" 'noexec'

## 'noremountsecure' kernel-cmdline off-switch (-> effective level 0): no-op, no
## mount, exit 0.
printf '%s\n' 'BOOT_IMAGE=/vmlinuz noremountsecure ro quiet' > "${tmp_cmdline}"
printf '%s' '' > "${mount_log}"
rc=0
out="$(run_rtd "${uid}")" || rc=$?
[ "${rc}" -eq 0 ] || fail "noremountsecure --runtime-dir-uid should exit 0, got ${rc}."
[ ! -s "${mount_log}" ] || fail "level 0 must not invoke mount."
assert_contains 'level 0 no-op' "${out}" 'Not using remount-secure'
printf '%s\n' 'BOOT_IMAGE=/vmlinuz ro quiet' > "${tmp_cmdline}"

## A /run/user/<uid> that exists but is not yet mounted is bind-mounted with the same
## hardened options (fail-safe: hardening still applies), not an error.
printf '%s' '' > "${mount_log}"
rc=0
out="$(RS_TEST_MOUNTED=0 run_rtd "${uid}")" || rc=$?
[ "${rc}" -eq 0 ] || fail "not-mounted --runtime-dir-uid should exit 0, got ${rc}."
log="$(cat -- "${mount_log}")"
assert_contains 'not-mounted bind opts' "${log}" 'nosuid,nodev,noexec'
assert_contains 'not-mounted bind rbind' "${log}" '--rbind'
## Pin the target and forbid propagation changes, same as the mounted case: a
## bind of the wrong path, or a --make-private that severs /run propagation, must
## not pass loose whole-log substring checks.
assert_contains 'not-mounted bind target' "${log}" "${run_user_base}/${uid}"
assert_absent 'not-mounted no --make-private (would break XDG)' "${log}" '--make-private'
assert_absent 'not-mounted no --make-shared (misleading no-op)' "${log}" '--make-shared'

## Non-root must fail closed (the remount needs CAP_SYS_ADMIN).
printf '%s' '' > "${mount_log}"
rc=0
out="$(RS_TEST_UID=1000 run_rtd "${uid}")" || rc=$?
[ "${rc}" -ne 0 ] || fail "non-root --runtime-dir-uid should fail but exited 0."
assert_contains 'non-root' "${out}" 'must be run as root'
[ ! -s "${mount_log}" ] || fail "non-root must not invoke mount."

## Regression: the per-UID completion marker must not suppress a SECOND UID, nor a
## re-login recreation of the same UID. The marker is named after the calling
## function (handle_runtime_dir_uid), identical for every UID, so against ONE shared
## status dir the first invocation's marker would block the rest unless the handler
## forces past it. Assert all three invocations remount against a shared status dir.
## Canary: RED on the pre-fix marker collision (only the first invocation mounts).
uid_b=1001
mkdir --parents -- "${run_user_base}/${uid_b}"
shared_rsrun="$(mktemp --directory -p "${test_dir}" rs-shared-status.XXXXXX)"
run_rtd_shared() {
  ## Like run_rtd but with a FIXED (shared, persistent) status dir, to exercise the
  ## marker across invocations. Default level 3, mounted, root.
  PATH="${stub_dir}:${PATH}" HELPER_SCRIPTS_PATH=/nonexistent \
    remount_secure_cmdline_file="${tmp_cmdline}" \
    remount_secure_runtime_dir="${shared_rsrun}" \
    remount_secure_user_runtime_dir_base="${run_user_base}" \
    bash -- "${rs_bin}" --runtime-dir-uid "${1}" 2>&1
}
printf '%s' '' > "${mount_log}"
run_rtd_shared "${uid}" >/dev/null     ## first UID: creates the shared marker
run_rtd_shared "${uid_b}" >/dev/null   ## second UID: must not be suppressed
run_rtd_shared "${uid}" >/dev/null     ## same UID again (re-login): must not be suppressed
log="$(cat -- "${mount_log}")"
assert_contains 'shared marker: first UID hardened' "${log}" "${run_user_base}/${uid}"
assert_contains 'shared marker: second UID hardened' "${log}" "${run_user_base}/${uid_b}"
## Count by the newline-free relative tail ('run-user/<uid>'), not the full
## "${run_user_base}/..." path: run_user_base lives under mktemp's TMPDIR, and a
## newline in TMPDIR would make 'grep -F' treat the pattern as several OR'd fixed
## strings and miscount. The tail still distinguishes 1000 from 1001.
mounts_uid="$(grep -c -F -- "run-user/${uid}" "${mount_log}" || true)"
mounts_uid_b="$(grep -c -F -- "run-user/${uid_b}" "${mount_log}" || true)"
[ "${mounts_uid}" -eq 2 ] \
  || fail "UID ${uid} should remount on both invocations (got ${mounts_uid}); the shared per-UID marker suppressed the re-login."
[ "${mounts_uid_b}" -eq 1 ] \
  || fail "second UID ${uid_b} should remount (got ${mounts_uid_b}); the shared per-UID marker suppressed it."

printf '%s\n' "PASS: remount-secure --runtime-dir-uid /run/user hardening"
