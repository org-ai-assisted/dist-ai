#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## 'emerg-shutdown --ensure-shutdown=ACTION' must do the requested action, not
## always power off, and must survive SIGTERM until its time is up.
##
## Runs it in a private PID namespace. There, the kernel turns reboot(2) into the
## end of the namespace: SIGHUP for reboot, SIGINT for poweroff and halt. kexec is
## refused there, so it must fall back to a reboot. The real machine is not
## affected.
##
## A second build records the reboot(2) commands instead, because the namespace
## cannot tell poweroff from halt.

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
cat > "${work_dir}/recorder.c" <<'EOF'
#define _GNU_SOURCE
#include <stdio.h>
#include <unistd.h>
#include <sys/syscall.h>
static long record_reboot(unsigned int reboot_cmd) {
  dprintf(1, "reboot_cmd=%x\n", reboot_cmd);
  return -1;
}
#define syscall(number, magic1, magic2, reboot_cmd, arg) \
  record_reboot(reboot_cmd)
#undef _GNU_SOURCE
#include "emerg-shutdown.c"
EOF
for program in emerg-shutdown recorder; do
  if ! bash -- "${compile}" "${work_dir}/${program}.c" "${work_dir}/${program}" \
    > "${work_dir}/compile.log" 2>&1; then
    printf '%s\n' "FAIL: ${program} does not compile:" >&2
    cat -- "${work_dir}/compile.log" >&2
    exit 1
  fi
done

test_status=0

check() {
  if [ "$2" = "$3" ]; then
    printf '%s\n' "PASS: $1"
    return 0
  fi
  printf '%s\n' "FAIL: $1: got '$2', expected '$3'." >&2
  test_status=1
}

## Every run needs this, as the program turns off these settings of the machine.
# shellcheck disable=SC2016
protect_sysctls='
for sysctl_name in panic_on_oops panic_on_warn; do
  mount --bind /dev/null "/proc/sys/kernel/${sysctl_name}" || exit 98
done
'

## Exits with 42 if the namespace is still there after the action.
# shellcheck disable=SC2016
namespace_script='
[ "$$" = "1" ] || exit 99
"$1" "--ensure-shutdown=$2" --timeout=2 &
sleep 1
kill -TERM "$!"
## Not "kill -0": it also succeeds for a process that has just been killed.
sleep 0.3
grep --quiet "^State:[[:space:]]*[^ZX[:space:]]" "/proc/$!/status" || exit 97
echo "survived SIGTERM"
sleep 3
exit 42
'

# shellcheck disable=SC2016
recorder_script='
timeout --signal=KILL 3 "$1" "--ensure-shutdown=$2" --timeout=1
'

## $1: action, $2: expected exit code, $3: expected reboot(2) commands.
run_action() {
  local return_code commands
  return_code=0
  unshare --pid --fork --mount --mount-proc -- \
    bash -c "${protect_sysctls}${namespace_script}" bash "${binary}" "$1" \
    > "${work_dir}/output" 2>&1 || return_code="$?"
  check "'$1' does the right action" "${return_code}" "$2"
  check "'$1' ignores SIGTERM" \
    "$(grep --count -- 'survived SIGTERM' "${work_dir}/output")" '1'
  check "'$1' waits, then acts" \
    "$(grep --count -- 'Shutdown is stuck' "${work_dir}/output")" '1'
  ## Always killed here, as a returning reboot(2) makes it wait 60 seconds.
  commands="$(unshare --pid --fork --mount --mount-proc -- \
    bash -c "${protect_sysctls}${recorder_script}" bash "${work_dir}/recorder" "$1" 2>/dev/null \
    | sed --quiet 's/^reboot_cmd=//p' | paste --serial --delimiters=' ')" || true
  check "'$1' sends the right command" "${commands}" "$3"
}

run_action poweroff 130 4321fedc
run_action halt 130 cdef0123
run_action reboot 129 1234567
run_action kexec 129 '45584543 1234567'

for bad_arguments in '--ensure-shutdown=soft-reboot --timeout=2' \
  '--ensure-shutdown= --timeout=2' '--ensure-shutdown=reboot --timeout=0' \
  '--ensure-shutdown=reboot --timeout=' '--ensure-shutdown=reboot --timeout=2x' \
  '--ensure-shutdown=reboot'; do
  return_code=0
  read -r -a argument_list <<< "${bad_arguments}"
  unshare --pid --fork --mount --mount-proc -- \
    bash -c "${protect_sysctls}"'timeout 5 "$@"' bash \
    "${binary}" "${argument_list[@]}" >/dev/null 2>&1 || return_code="$?"
  check "'${bad_arguments}' is refused" "${return_code}" '1'
done

exit "${test_status}"
