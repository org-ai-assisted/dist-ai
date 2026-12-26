#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## terminal-wrapper-helper runs a command in a terminal window, reports its exit
## code and keeps the window open. A failing command must not end the helper
## early (the window would close with no message), and the echoed command line
## must not carry control characters.
##
## 'sleep infinity', which keeps the window open, is replaced by a stub on PATH
## that records being reached. No root, no network.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

## Settings of the subject that must not leak in from the caller.
unset TERMINAL_WRAPPER_NO_COMMAND_ECHO TERMINAL_WRAPPER_NO_FINISH_MSG log_level \
  LOG_MAX_LEN NO_COLOR

[ -v HELPER_SCRIPTS_REPO ] || HELPER_SCRIPTS_REPO=""
helper="${HELPER_SCRIPTS_REPO}/usr/libexec/helper-scripts/terminal-wrapper-helper"
if [ ! -x "${helper}" ]; then
  printf '%s\n' "FATAL: not executable: '${helper}'" >&2
  exit 1
fi
export HELPER_SCRIPTS_PATH="${HELPER_SCRIPTS_REPO}"
if [ -n "${HELPER_SCRIPTS_REPO}" ]; then
  export PATH="${HELPER_SCRIPTS_REPO}/usr/bin:${PATH}"
  export PYTHONPATH="${HELPER_SCRIPTS_REPO}/usr/lib/python3/dist-packages"
fi

work_dir="$(mktemp --directory)"
# shellcheck disable=SC2317
cleanup() {
  safe-rm --recursive --force -- "${work_dir}" || true
}
trap cleanup EXIT

mkdir -- "${work_dir}/bin"
cat > "${work_dir}/bin/sleep" <<'STUB'
#!/bin/bash
printf '%s\n' "window-kept-open"
STUB
chmod +x -- "${work_dir}/bin/sleep"
export PATH="${work_dir}/bin:${PATH}"

pass_count=0
fail_count=0

check_contains() {
  local label output wanted

  label="$1"
  output="$2"
  wanted="$3"

  if [[ "${output}" == *"${wanted}"* ]]; then
    pass_count=$(( pass_count + 1 ))
    printf '%s\n' "PASS: ${label}"
  else
    fail_count=$(( fail_count + 1 ))
    printf '%s\n' "FAIL: ${label}: '${wanted}' not in $(printf '%q' "${output}")"
  fi
}

output="$("${helper}" bash -c 'exit 7' 2>&1)" || true
check_contains 'failing command: exit code reported' "${output}" "exit code '7'"
check_contains 'failing command: window kept open' "${output}" 'window-kept-open'

output="$("${helper}" true 2>&1)" || true
check_contains 'successful command: exit code reported' "${output}" "exit code '0'"
check_contains 'successful command: window kept open' "${output}" 'window-kept-open'

output="$(COLORTERM=truecolor TERMINAL_WRAPPER_NO_FINISH_MSG=true \
  "${helper}" true $'a\e]0;title\ab' $'\e[30;40mhidden' 2>&1)" || true
check_contains 'echoed command line: control characters and colours replaced' \
  "${output}" $'true a_]0;title_b _[30;40mhidden\nwindow-kept-open'

## One argument may not exceed 128 KiB, but the joined command line can.
printf -v long_argument '%*s' 80000 ''
output="$(TERMINAL_WRAPPER_NO_FINISH_MSG=true \
  "${helper}" true "${long_argument}" "${long_argument}" 2>&1)" || true
check_contains 'long command line: command still runs' "${output}" 'window-kept-open'

printf '%s\n' ""
printf '%s\n' "${pass_count} pass, ${fail_count} fail"
[ "${fail_count}" -eq 0 ]
