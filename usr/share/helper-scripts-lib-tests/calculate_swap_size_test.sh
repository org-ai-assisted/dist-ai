#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## calculate-swap-size takes hibernation as 'true' or 'false' only. swap-file-creator
## passes its HIBERNATION setting through unchanged, so a different vocabulary here
## makes swap-file-creator.service fail on every auto-sized install.
## https://github.com/Kicksecure/swap-file-creator/issues/5

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

subject="${HELPER_SCRIPTS_REPO:-}/usr/bin/calculate-swap-size"

if [ ! -r "${subject}" ]; then
  printf '%s\n' "FATAL: calculate-swap-size not readable at '${subject}'" >&2
  exit 1
fi

fail_count=0

## $1 = RAM in MB, $2 = disk in MB, $3 = hibernation, $4 = expected last output line
check_size() {
  local output rc
  rc=0
  output="$(bash -- "${subject}" "$1" "$2" "$3" 2>&1)" || rc="$?"
  if [ "${rc}" = '0' ] && [ "${output##*$'\n'}" = "Calculated Swap Size in MB: $4" ]; then
    printf '%s\n' "PASS: $1 $2 $3 -> $4"
  else
    fail_count=$(( fail_count + 1 ))
    printf '%s\n' "FAIL: $1 $2 $3: expected $4, got rc=${rc}: ${output}"
  fi
}

check_size 4096 4194304 false 4096
check_size 4096 4194304 true 8192
check_size 16384 4194304 false 3276
check_size 16384 4194304 true 24576
check_size 16384 65536 true 6553

for hibernation in yes no treu ''; do
  rc=0
  bash -- "${subject}" 4096 4194304 "${hibernation}" >/dev/null 2>&1 || rc="$?"
  if [ "${rc}" = '1' ]; then
    printf '%s\n' "PASS: rejects hibernation '${hibernation}'"
  else
    fail_count=$(( fail_count + 1 ))
    printf '%s\n' "FAIL: hibernation '${hibernation}': expected exit 1, got ${rc}"
  fi
done

[ "${fail_count}" = '0' ] || exit 1
