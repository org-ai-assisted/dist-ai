#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## parse_opt.sh: only the first '=' separates an option from its value. A lone '-' is a
## value (stdin), but something that looks like an option is not.
##
## No root, no network.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

[ -v HELPER_SCRIPTS_REPO ] || HELPER_SCRIPTS_REPO=""
export HELPER_SCRIPTS_PATH="${HELPER_SCRIPTS_REPO}"
if [ -n "${HELPER_SCRIPTS_REPO}" ]; then
  export PATH="${HELPER_SCRIPTS_REPO}/usr/bin:${PATH}"
  export PYTHONPATH="${HELPER_SCRIPTS_REPO}/usr/lib/python3/dist-packages"
fi
libexec_dir="${HELPER_SCRIPTS_REPO}/usr/libexec/helper-scripts"

pass_count=0
fail_count=0
check_eq() {
  if [ "$2" = "$3" ]; then
    pass_count=$(( pass_count + 1 ))
    printf '%s\n' "PASS: $1"
  else
    fail_count=$(( fail_count + 1 ))
    printf '%s\n' "FAIL: $1: got $(printf '%q' "$2"), want $(printf '%q' "$3")"
  fi
}

# shellcheck disable=SC1091
source "${libexec_dir}/parse_opt.sh"

for argument in '--url=http://example.com/?a=1&b=2' '-u=http://example.com/?a=1&b=2'; do
  opt=''
  arg=''
  begin_optparse "${argument}" ''
  check_eq "name of '${argument%%=*}'" "${opt}" "$(printf '%s' "${argument%%=*}" | tr --delete '-')"
  check_eq "value of '${argument%%=*}'" "${arg}" 'http://example.com/?a=1&b=2'
done

## Prints the value that get_arg accepts, or 'refused'.
# shellcheck disable=SC2154  # 'arg' is set by the sourced library
accepted_value() {
  ( begin_optparse "$1" "$2"; get_arg; printf '%s' "${arg}" ) 2>/dev/null || printf '%s' 'refused'
}
check_eq "lone '-' as separate value" "$(accepted_value '--file' '-')" '-'
check_eq "lone '-' after '='" "$(accepted_value '--file=-' '')" '-'
check_eq 'an option is not a value' "$(accepted_value '--file' '--other')" 'refused'
check_eq 'a short option is not a value' "$(accepted_value '--file' '-o')" 'refused'
check_eq 'a missing value is refused' "$(accepted_value '--file' '')" 'refused'

printf '%s\n' "" "${pass_count} pass, ${fail_count} fail"
[ "${fail_count}" -eq 0 ]
