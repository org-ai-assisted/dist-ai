#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Runs the real dracut module setup with dracut's functions stubbed.
##
## - Each program the module requires is also installed into the initramfs, and the
##   other way around. One that is missing there fails only at shutdown.
## - Each file it installs exists in the checkout.
## - Each hook is valid for dash.
## - The system returns to the initramfs at shutdown, unless wiperam=skip.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

if [ -z "${RAM_WIPE_REPO:-}" ]; then
  printf '%s\n' "${0##*/}: SKIP: no RAM_WIPE_REPO checkout" >&2
  ## style-ok: allow-skip: ram-wipe not checked out -- optional target
  exit 77
fi
module="${RAM_WIPE_REPO}/usr/lib/dracut/modules.d/40ram-wipe"
failed=0

report() {
  local description expected actual
  description="$1"
  expected="$2"
  actual="$3"
  if [ "${actual}" = "${expected}" ]; then
    printf '%s\n' "PASS: ${description}"
  else
    printf '%s\n' "FAIL: ${description}: expected '${expected}', got '${actual}'" >&2
    failed=1
  fi
}

# shellcheck disable=SC2317
print_lines() {
  local kind item
  kind="$1"
  shift
  for item in "$@"; do
    printf '%s\n' "${kind} ${item}"
  done
}

## Prints 'required NAME', 'program NAME' and 'file PATH DESTINATION' lines.
# shellcheck disable=SC2317
trace_module() (
  require_binaries() { print_lines required "$@"; }
  inst_multiple() { print_lines program "$@"; }
  inst_simple() { print_lines file "${RAM_WIPE_REPO}$1 ${2:-$1}"; }
  inst_hook() { print_lines file "$3 $1"; }
  export moddir="${module}"
  # shellcheck disable=SC1091
  source "${module}/module-setup.sh"
  check
  install
)

trace="$(trace_module)"
select_lines() {
  sed --quiet "s/^$1 //p" <<< "${trace}" | sort
}

required="$(select_lines required)"
report 'the module requires keyctl' 1 "$(grep --count --line-regexp keyctl <<< "${required}" || true)"
report 'required and installed programs are the same' "${required}" "$(select_lines program)"

files="$(select_lines file)"
report 'library and two hooks are installed' "\
${module}/wipe-ram-needshutdown.sh cleanup
${module}/wipe-ram.sh shutdown
${RAM_WIPE_REPO}/usr/libexec/ram-wipe/ram-wipe-lib.sh /lib/ram-wipe-lib.sh" "${files}"
while IFS= read -r line; do
  file="${line% *}"
  rc=0
  dash -n -- "${file}" || rc="$?"
  report "valid for dash: ${file##*/}" 0 "${rc}"
done <<< "${files}"

## The library is at its initramfs path only inside the initramfs, so it is read from
## the checkout here.
work_dir="$(mktemp --directory)"
# shellcheck disable=SC2317
cleanup() {
  safe-rm --recursive --force -- "${work_dir}"
}
trap cleanup EXIT
ln --symbolic -- "$(realpath -- "${RAM_WIPE_REPO}/usr/libexec/ram-wipe/ram-wipe-lib.sh")" "${work_dir}/lib.sh"
{
  cat <<'STUB'
getarg() { printf '%s' "${TEST_WIPERAM}"; }
need_shutdown() { printf '%s\n' returns; }
cd -- "${TEST_DIR}"
STUB
  sed 's|^\. /lib/ram-wipe-lib.sh$|. ./lib.sh|' -- "${module}/wipe-ram-needshutdown.sh"
} > "${work_dir}/hook.sh"
for setting in '' skip; do
  output="$(TEST_WIPERAM="${setting}" TEST_DIR="${work_dir}" DRACUT_SYSTEMD=1 \
    dash -- "${work_dir}/hook.sh" 2>/dev/null)"
  wanted='returns'
  [ "${setting}" != 'skip' ] || wanted=''
  report "return to the initramfs with wiperam='${setting}'" "${wanted}" "${output}"
done

exit "${failed}"
