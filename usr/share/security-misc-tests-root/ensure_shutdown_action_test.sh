#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## 'emerg-shutdown --ensure-shutdown=ACTION' must do the requested action, not
## always power off, and must survive SIGTERM until its time is up.
##
## Runs it in a private PID namespace. There, the kernel turns reboot(2) into the
## end of the namespace: SIGHUP for reboot, SIGINT for poweroff and halt. kexec is
## refused, so the namespace must survive it. The real machine is not affected.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

source_file="${SECURITY_MISC_REPO:?}/usr/src/security-misc/emerg-shutdown.c#security-misc-shared"
compile="${SECURITY_MISC_REPO:?}/usr/libexec/security-misc/compile-emerg-shutdown#security-misc-shared"

work_dir="$(mktemp --directory --tmpdir ensure-shutdown-test.XXXXXX)"
## invoked indirectly via 'trap ... EXIT'
# shellcheck disable=SC2317
cleanup() {
  safe-rm -rf -- "${work_dir}"
}
trap cleanup EXIT

ln -s -- "$(realpath -- "${source_file}")" "${work_dir}/emerg-shutdown.c"
binary="${work_dir}/emerg-shutdown"
if ! bash -- "${compile}" "${work_dir}/emerg-shutdown.c" "${binary}" \
  > "${work_dir}/compile.log" 2>&1; then
  printf '%s\n' "FAIL: emerg-shutdown does not compile:" >&2
  cat -- "${work_dir}/compile.log" >&2
  exit 1
fi

test_status=0

check() {
  if [ "$2" = "$3" ]; then
    printf '%s\n' "PASS: $1"
    return 0
  fi
  printf '%s\n' "FAIL: $1: got '$2', expected '$3'." >&2
  test_status=1
}

## Exits with 42 if the namespace is still there after the action.
# shellcheck disable=SC2016
namespace_script='
[ "$$" = "1" ] || exit 99
for sysctl_name in panic_on_oops panic_on_warn; do
  mount --bind /dev/null "/proc/sys/kernel/${sysctl_name}" || exit 98
done
"$1" "--ensure-shutdown=$2" --timeout=2 &
sleep 1
kill -TERM "$!"
kill -0 "$!" || exit 97
echo "survived SIGTERM"
sleep 3
exit 42
'

## $1: action, $2: expected exit code.
run_action() {
  local return_code
  return_code=0
  unshare --pid --fork --mount --mount-proc -- \
    bash -c "${namespace_script}" bash "${binary}" "$1" \
    > "${work_dir}/output" 2>&1 || return_code="$?"
  check "'$1' does the right action" "${return_code}" "$2"
  check "'$1' ignores SIGTERM" \
    "$(grep --count -- 'survived SIGTERM' "${work_dir}/output")" '1'
  check "'$1' waits, then acts" \
    "$(grep --count -- 'Shutdown is stuck' "${work_dir}/output")" '1'
}

run_action poweroff 130
run_action halt 130
run_action reboot 129
run_action kexec 42

for bad_arguments in '--ensure-shutdown=soft-reboot --timeout=2' \
  '--ensure-shutdown= --timeout=2' '--ensure-shutdown=reboot --timeout=0' \
  '--ensure-shutdown=reboot --timeout=' '--ensure-shutdown=reboot --timeout=2x' \
  '--ensure-shutdown=reboot'; do
  return_code=0
  read -r -a argument_list <<< "${bad_arguments}"
  unshare --pid --fork --mount --mount-proc -- \
    timeout 5 "${binary}" "${argument_list[@]}" >/dev/null 2>&1 || return_code="$?"
  check "'${bad_arguments}' is refused" "${return_code}" '1'
done

exit "${test_status}"
