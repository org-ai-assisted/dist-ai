#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## derivative-maker --local-apt-repository-base / local_apt_repository_base: the
## folder of the local APT repository. Drives the real parse-cmd. The variable must
## also survive sudo: a step that lost it would use the default folder silently.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

test_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

# shellcheck source=./help_steps_test_lib.bsh
source "${test_dir}/help_steps_test_lib.bsh"

parse_cmd="${dm_checkout}/help-steps/parse-cmd"
[ -x "${parse_cmd}" ] || { printf '%s\n' "FATAL: ${parse_cmd} not found (set DERIVATIVE_MAKER_DIR)." >&2; exit 1; }

export bold='' cyan='' eunder='' red='' reset='' under=''
error() {
  printf '%s\n' "$*"
  exit 1
}
export -f error

## parsed ENVIRONMENT_VALUE ARG...: the value after parsing.
parsed() {
  local environment_value="$1"
  shift
  "${test_dir}/parse_cmd_source_driver.sh" "${parse_cmd}" local_apt_repository_base "${environment_value}" "$@"
}

check() {
  local description="$1" expected="$2" got="$3"
  if [ "${got}" = "${expected}" ]; then
    pass "${description}"
  else
    fail "${description}: got '${got}', expected '${expected}'"
  fi
}

check "the option sets the folder" "/srv/one" \
  "$(parsed "" --local-apt-repository-base /srv/one)"
check "the option wins over the environment" "/srv/one" \
  "$(parsed /srv/two --local-apt-repository-base /srv/one)"
check "the environment is kept without the option" "/srv/two" \
  "$(parsed /srv/two --build-slot lane)"

for arguments in "" "relative/path" "--build-slot"; do
  argument_list=( --local-apt-repository-base )
  [ -z "${arguments}" ] || argument_list+=( "${arguments}" )
  output="$("${parse_cmd}" "${argument_list[@]}" 2>&1 || true)"
  case "${output}" in
    *"--local-apt-repository-base requires an absolute path"*)
      pass "rejected: '${arguments}'"
      ;;
    *)
      fail "not rejected: '${arguments}': ${output}"
      ;;
  esac
done

if grep --quiet --line-regexp --fixed-strings '   local_apt_repository_base' "${dm_checkout}/variables.d/95_env-vars-keep.bsh"; then
  pass "the variable is kept across sudo"
else
  fail "the variable is lost across sudo"
fi

if [ "${test_failures}" -ne 0 ]; then
  printf '%s\n' "FAILED: ${test_failures} assertion(s)." >&2
  exit 1
fi
printf '%s\n' "OK: --local-apt-repository-base."
