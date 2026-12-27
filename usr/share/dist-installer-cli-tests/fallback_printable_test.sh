#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## The standalone runs on systems without helper-scripts, where functions stand
## in for stcat, sanitize-string and sanitize-echo. They must not let control
## characters from outside text reach the terminal.
##
## SUBJECT: the fallback block of the shipped dist-installer-cli-standalone, run
## with a 'has' that finds none of the tools. No root, no network.
##
## Exit: 0 pass | 1 fail. A missing subject is FATAL (exit 1), never a skip.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

repo="${USABILITY_MISC_REPO:-}"
if [ -z "${repo}" ]; then
  repo="${HOME}/derivative-maker/packages/kicksecure/usability-misc"
fi
standalone="${repo}/usr/share/usability-misc/dist-installer-cli-standalone"
if [ ! -r "${standalone}" ]; then
  printf '%s\n' "FATAL: not readable: '${standalone}'" >&2
  exit 1
fi

work="$(mktemp --directory)"
# shellcheck disable=SC2317  # reached only via the EXIT trap
cleanup() {
  safe-rm --recursive --force -- "${work}"
}
trap cleanup EXIT

sed --quiet '/^## {{{ stecho sanitize-string fallbacks$/,/^## }}}$/p' \
  -- "${standalone}" > "${work}/fallbacks.bsh"

# shellcheck disable=SC2317  # called by the fallback block
has() {
  return 1
}
# shellcheck disable=SC1091
source "${work}/fallbacks.bsh"

for name in stecho stcat sanitize-string sanitize-echo; do
  if ! declare -F -- "${name}" >/dev/null; then
    printf '%s\n' "FATAL: no fallback for '${name}' in '${standalone}'" >&2
    exit 1
  fi
done

pass_count=0
fail_count=0
check() {
  local label actual expected

  label="$1"
  actual="$2"
  expected="$3"
  if [ "${actual}" = "${expected}" ]; then
    pass_count=$(( pass_count + 1 ))
    printf '%s\n' "PASS: ${label}"
  else
    fail_count=$(( fail_count + 1 ))
    printf '%s\n' "FAIL: ${label}: $(printf '%q' "${actual}") (want $(printf '%q' "${expected}"))"
  fi
}

hostile=$'one\ttab\n\e[30;40mtwo\e]0;title\a\r'
clean=$'one\ttab\n_[30;40mtwo_]0;title__'
printf '%s\n' "${hostile}" > "${work}/file"

check 'stcat: file' "$(stcat -- "${work}/file")" "${clean}"
check 'stcat: stdin' "$(printf '%s\n' "${hostile}" | stcat)" "${clean}"
check 'sanitize-string: stdin' "$(printf '%s' "${hostile}" | sanitize-string -- nolimit)" "${clean}"
check 'sanitize-echo: message only' "$(sanitize-echo --max-length 100 -- "${hostile}")" "${clean}"

## A script that sources the installer may not use pipefail.
set +o pipefail
rc=0
stcat -- "${work}/missing" >/dev/null 2>&1 || rc="$?"
set -o pipefail
check 'stcat: missing file fails' "$(( rc != 0 ))" '1'

## log() adds its colors after sanitizing the text.
check 'stecho: keeps colors' "$(stecho $'\e[31mred\e[0m')" $'\e[31mred\e[0m'

printf '%s\n' ""
printf '%s\n' "===== dist-installer-cli fallbacks: ${pass_count} pass, ${fail_count} fail ====="
[ "${fail_count}" -eq 0 ]
