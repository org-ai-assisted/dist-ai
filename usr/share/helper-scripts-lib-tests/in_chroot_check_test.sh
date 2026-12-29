#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## in-chroot-check must pass on the verdict of systemd-detect-virt, and must not
## ask ischroot, which takes a pam_namespace session for a chroot. It must be
## silent: systemd-detect-virt logs an error for an ordinary user.
##
## Drives the real script. systemd-detect-virt and ischroot are stubbed, with
## ischroot always giving the opposite answer. No root, no real chroot.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

subject="${HELPER_SCRIPTS_REPO:-}/usr/bin/in-chroot-check"
if [ ! -x "${subject}" ]; then
  printf '%s\n' "FATAL: not executable: '${subject}'; set HELPER_SCRIPTS_REPO or install helper-scripts." >&2
  exit 1
fi

work_dir="$(mktemp --directory)"

# shellcheck disable=SC2317  # invoked via the EXIT trap
cleanup() {
  safe-rm --recursive --force -- "${work_dir}"
}
trap cleanup EXIT

# shellcheck disable=SC2016  # literal stub body
printf '%s\n' '#!/bin/bash' \
  '[ "$*" = "--chroot --quiet" ] || exit 99' \
  '[ "${SYSTEMD_LOG_TARGET:-}" = "null" ] || printf "%s\n" "Permission denied" >&2' \
  'exit "${TEST_DETECT_RC}"' > "${work_dir}/systemd-detect-virt"
# shellcheck disable=SC2016  # literal stub body
printf '%s\n' '#!/bin/bash' \
  'exit "$(( 1 - TEST_DETECT_RC ))"' > "${work_dir}/ischroot"
chmod 0755 -- "${work_dir}/systemd-detect-virt" "${work_dir}/ischroot"

fail=0
for expected in 0 1; do
  actual=0
  output="$(SYSTEMD_LOG_TARGET=console PATH="${work_dir}:${PATH}" TEST_DETECT_RC="${expected}" "${subject}" 2>&1)" || actual="$?"
  if [ "${actual}" = "${expected}" ] && [ -z "${output}" ]; then
    printf '%s\n' "PASS: exit code ${expected}, no output"
  else
    printf '%s\n' "FAIL: expected exit code ${expected} and no output, got ${actual}: '${output}'" >&2
    fail=1
  fi
done

exit "${fail}"
