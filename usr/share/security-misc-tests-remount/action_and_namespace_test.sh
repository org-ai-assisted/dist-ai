#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## remount-secure needs an explicit action, and '--apply' refuses outside of the mount
## namespace of the system. pam_namespace gives 'sudo' its own one: the mounts of the
## system would stay unprotected, and the shared markers would make
## remount-secure.service skip every folder.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

rs_bin="${REMOUNT_SECURE_BIN:-${SECURITY_MISC_REPO:?}/usr/bin/remount-secure#security-misc-shared}"
unset option_check option_force NEWROOT

fail() {
  printf '%s\n' "FAIL: ${1}" >&2
  exit 1
}

test_dir="$(mktemp --directory -t rs-action.XXXXXX)"
cleanup() {
  safe-rm --recursive --force -- "${test_dir}"
}
trap cleanup EXIT

stub_dir="${test_dir}/stub"
run_dir="${test_dir}/run-remount-secure"
mount_log="${test_dir}/mount.log"
mkdir -- "${stub_dir}" "${test_dir}/user" "${test_dir}/user/1000"
touch -- "${mount_log}"

## id: root unless RS_TEST_UID is set. findmnt: mounted, without options. mount: log only.
cat > "${stub_dir}/id" <<'STUB'
#!/bin/bash
printf '%s\n' "${RS_TEST_UID:-0}"
STUB
cat > "${stub_dir}/findmnt" <<'STUB'
#!/bin/bash
exit 0
STUB
cat > "${stub_dir}/mount" <<'STUB'
#!/bin/bash
printf '%s\n' "$*" >> "${RS_MOUNT_LOG}"
STUB
chmod 0755 -- "${stub_dir}/id" "${stub_dir}/findmnt" "${stub_dir}/mount"

## Sets 'out' (stdout and stderr) and 'rc'. $1: what stands for the namespace of PID 1.
run_rs() {
  local namespace
  namespace="${1}"
  shift
  rc=0
  out="$(PATH="${stub_dir}:${PATH}" HELPER_SCRIPTS_PATH=/nonexistent \
    RS_MOUNT_LOG="${mount_log}" \
    remount_secure_cmdline_file=/dev/null \
    remount_secure_mounts_file=/proc/self/mounts \
    remount_secure_runtime_dir="${run_dir}" \
    remount_secure_user_runtime_dir_base="${test_dir}/user" \
    remount_secure_qubes_marker=/nonexistent \
    remount_secure_system_mount_namespace="${namespace}" \
    bash -- "${rs_bin}" "$@" 2>&1)" || rc=$?
}

assert_refused() {
  [ "${rc}" -eq 1 ] || fail "${1}: expected exit 1, got ${rc}. Output: ${out}"
  [[ "${out}" == *"${2}"* ]] || fail "${1}: output does not contain '${2}': ${out}"
  [ ! -s "${mount_log}" ] || fail "${1}: mount was called."
  [ ! -e "${run_dir}" ] || fail "${1}: the folder for the markers was created."
}

same='/proc/self/ns/mnt'
## Another namespace file never is the same one as the mount namespace.
other='/proc/self/ns/net'
enable_command='sudo systemctl enable --now remount-secure.service'

run_rs "${same}"
assert_refused 'no argument' 'No action given'
[[ "${out}" == *"${enable_command}"* ]] || fail "no argument: the error does not name the command to use."
for arguments in '3' '--force' '--force 3'; do
  read -r -a argument_list <<< "${arguments}"
  run_rs "${same}" "${argument_list[@]}"
  assert_refused "'${arguments}' without an action" 'No action given'
done

for arguments in '--apply --check' '--apply --runtime-dir-uid 1000' '--print-config-level --force'; do
  read -r -a argument_list <<< "${arguments}"
  run_rs "${same}" "${argument_list[@]}"
  assert_refused "'${arguments}'" 'mutually exclusive'
done

for namespace in "${other}" '/nonexistent'; do
  for arguments in '--apply' '--apply --force'; do
    read -r -a argument_list <<< "${arguments}"
    run_rs "${namespace}" "${argument_list[@]}"
    assert_refused "'${arguments}' in another mount namespace (${namespace})" "${enable_command}"
  done
done

## 'sudo remount-secure --apply' would be refused next.
RS_TEST_UID=1000 run_rs "${same}" --apply
assert_refused '--apply as non-root' "${enable_command}"

## A PAM hook runs this for a login, in the mount namespace of that login.
run_rs "${other}" --runtime-dir-uid 1000
[ "${rc}" -eq 0 ] || fail "--runtime-dir-uid in another mount namespace: exit ${rc}: ${out}"
grep --quiet -- 'noexec --target .*/user/1000$' "${mount_log}" \
  || fail '--runtime-dir-uid in another mount namespace did not remount.'

printf '%s' '' > "${mount_log}"
run_rs "${same}" --apply
[ "${rc}" -eq 0 ] || fail "--apply in the namespace of the system: exit ${rc}: ${out}"
[ -s "${mount_log}" ] || fail '--apply in the namespace of the system did not mount.'

## Only reads, so it is allowed everywhere.
run_rs "${other}" --check
[[ "${out}" == *'INFO: END'* ]] || fail "--check did not finish: ${out}"

printf '%s\n' 'PASS: remount-secure explicit action and mount namespace'
