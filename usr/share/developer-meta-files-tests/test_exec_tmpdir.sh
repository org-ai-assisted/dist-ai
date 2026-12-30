#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## use_exec_tmpdir must leave a usable temporary folder alone, replace one that programs cannot run
## from, and fail if there is no usable one.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

test_dir="$(cd -- "$(dirname -- "$(readlink --canonicalize -- "$0")")" && pwd)"
# shellcheck source=../dist-ai-tests-common/exec-tmpdir.bash
source "${test_dir}/../dist-ai-tests-common/exec-tmpdir.bash"
use_exec_tmpdir
work="$(mktemp --directory)"
cleanup() {
  safe-rm --recursive --force -- "${work}"
}
trap cleanup EXIT

failures=0
check() {
  if [ "$2" = "$3" ]; then
    printf '%s\n' "PASS: $1"
  else
    printf '%s\n' "FAIL: $1: got '$2', want '$3'" >&2
    failures=$((failures + 1))
  fi
}

## A noexec mount needs privileges. A program that never gets its execute permission fails with the
## same exit 126.
denied=()
chmod() {
  local folder
  for folder in "${denied[@]}"; do
    [[ "${*: -1}" != "${folder}"/* ]] || return 0
  done
  command chmod "$@"
}

## resolve <TMPDIR>: '<exit code> <TMPDIR> <TMP>' after use_exec_tmpdir.
resolve() {
  local rc=0
  (
    export TMPDIR="$1" TMP="$1" XDG_CACHE_HOME="${work}/cache"
    use_exec_tmpdir 2>"${work}/stderr" || rc=$?
    printf '%s\n' "${rc} ${TMPDIR} ${TMP}"
  )
}

mkdir -- "${work}/good" "${work}/bad"
fallback="${work}/cache/dist-ai-tests-tmp"

check 'a usable folder is kept' "$(resolve "${work}/good")" "0 ${work}/good ${work}/good"
check 'keeping it creates no fallback' "$(find "${work}/cache" 2>/dev/null | wc -l)" '0'

denied=("${work}/bad")
check 'a folder that refuses programs is replaced' \
  "$(resolve "${work}/bad")" "0 ${fallback} ${fallback}"
check 'the notice names the refused folder' \
  "$(grep --count --fixed-strings -- "${work}/bad" "${work}/stderr")" '1'
check 'a missing folder is replaced' "$(resolve "${work}/absent")" "0 ${fallback} ${fallback}"
check 'no probe is left behind' "$(find "${work}/bad" "${work}/good" "${fallback}" -type f | wc -l)" '0'

denied=("${work}/bad" "${fallback}")
check 'no usable folder at all fails' "$(resolve "${work}/bad")" "1 ${work}/bad ${work}/bad"

if [ "${failures}" -ne 0 ]; then
  printf '%s\n' "test_exec_tmpdir: ${failures} assertion(s) FAILED." >&2
  exit 1
fi
printf '%s\n' 'test_exec_tmpdir: OK'
