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
## A full disk leaves the program empty.
full=()
chmod() {
  local folder
  for folder in "${denied[@]}"; do
    [[ "${*: -1}" != "${folder}"/* ]] || return 0
  done
  command chmod "$@"
  for folder in "${full[@]}"; do
    [[ "${*: -1}" != "${folder}"/* ]] || truncate --size=0 -- "${*: -1}"
  done
}

## resolve <NAME=VALUE>...: '<exit code> <TMPDIR> <TMP>' of use_exec_tmpdir in just this environment,
## without the folders if it failed. Reported from the EXIT trap, because a '||' would turn off
## errexit, which is on in the consumers.
resolve() {
  (
    # shellcheck disable=SC2317  # reached only via the EXIT trap
    report() {
      local rc=$?
      [ "${rc}" -ne 0 ] || rc="0 ${TMPDIR} ${TMP}"
      printf '%s\n' "${rc}"
    }
    trap report EXIT
    unset TMPDIR TMP XDG_CACHE_HOME HOME
    for pair in "$@"; do
      export "${pair?}"
    done
    exec 2>"${work}/stderr"
    use_exec_tmpdir
  )
}
fatal_count() {
  grep --count -- '^FATAL: programs can be run neither' "${work}/stderr" || true
}

mkdir -- "${work}/good" "${work}/bad"
cache="${work}/cache"
fallback="${cache}/dist-ai-tests-tmp"
good="0 ${work}/good ${work}/good"
replaced="0 ${fallback} ${fallback}"
denied=("${work}/bad")

check 'a usable folder is kept' "$(resolve "TMPDIR=${work}/good" "XDG_CACHE_HOME=${cache}")" "${good}"
check 'TMP follows TMPDIR' \
  "$(resolve "TMPDIR=${work}/good" "TMP=${work}/bad" "XDG_CACHE_HOME=${cache}")" "${good}"
check 'TMPDIR follows TMP' "$(resolve "TMP=${work}/good" "XDG_CACHE_HOME=${cache}")" "${good}"
check 'keeping a folder creates no fallback' "$(find "${work}" -name 'cache')" ''

check 'a folder that refuses programs is replaced' \
  "$(resolve "TMPDIR=${work}/bad" "XDG_CACHE_HOME=${cache}")" "${replaced}"
check 'the notice names the refused folder' \
  "$(grep --count --fixed-strings -- "${work}/bad" "${work}/stderr")" '1'
check 'a missing folder is replaced' \
  "$(resolve "TMPDIR=${work}/absent" "XDG_CACHE_HOME=${cache}")" "${replaced}"
safe-rm --recursive --force -- "${cache}"
check 'an inherited fallback that was cleaned up is created again' \
  "$(resolve "TMPDIR=${fallback}" "XDG_CACHE_HOME=${cache}")" "${replaced}"
check 'noclobber does not matter' \
  "$(set -o noclobber; safe-rm --force -- "${work}/stderr"; resolve "TMPDIR=${work}/good")" "${good}"
check 'a relative cache folder is ignored' \
  "$(resolve "TMPDIR=${work}/bad" 'XDG_CACHE_HOME=relative' "HOME=${work}")" \
  "0 ${work}/.cache/dist-ai-tests-tmp ${work}/.cache/dist-ai-tests-tmp"
check 'no probe is left behind' "$(find "${work}/bad" "${work}/good" "${fallback}" -type f | wc -l)" '0'

denied=("${work}/bad" "${fallback}")
check 'no usable folder at all fails' \
  "$(resolve "TMPDIR=${work}/bad" "XDG_CACHE_HOME=${cache}") $(fatal_count)" '1 1'
check 'an unset HOME fails with the message' "$(resolve "TMPDIR=${work}/bad") $(fatal_count)" '1 1'
check 'an empty HOME fails with the message' "$(resolve "TMPDIR=${work}/bad" 'HOME=') $(fatal_count)" '1 1'
printf '%s\n' 'a file' > "${work}/file"
check 'a cache folder that cannot be created fails with the message' \
  "$(resolve "TMPDIR=${work}/bad" "XDG_CACHE_HOME=${work}/file") $(fatal_count)" '1 1'

denied=()
full=("${work}/good")
check 'a folder on a full disk is replaced' \
  "$(resolve "TMPDIR=${work}/good" "XDG_CACHE_HOME=${cache}")" "${replaced}"

## The orchestrator: found through a symlink, and listing neither needs nor creates a folder.
ln --symbolic -- "$(readlink --canonicalize -- "${test_dir}/../../bin/dist-ai-tests-all")" "${work}/all"
rc=0
components="$(
  unset XDG_CACHE_HOME
  export DIST_AI_TESTS_LOG_DIR="${work}/logs" HOME="${work}/file"
  TMPDIR="${work}/absent" TMP="${work}/absent" "${work}/all" --list-components
)" || rc=$?
check 'dist-ai-tests-all lists through a symlink, without a usable folder' "${rc}" '0'
check 'and names its components' "$(grep --count --line-regexp -- 'developer-meta-files' <<< "${components}")" '1'
check 'and creates no log folder' "$(find "${work}" -name 'logs')" ''

## Running, with every suite skipped: the log folder follows TMPDIR, not an unusable TMP.
rc=0
output="$(
  unset XDG_CACHE_HOME DIST_AI_TESTS_LOG_DIR
  export DIST_AI_IN_SANDBOX=1
  TMPDIR="${work}/good" TMP="${work}/absent" "${work}/all" --component pyte --skip pyte-tests 2>&1
)" || rc=$?
check 'a run puts its logs below TMPDIR' \
  "$(grep --count --fixed-strings -- "per-suite output: ${work}/good/dist-ai-tests-all." <<< "${output}")" '1'
check 'and says that nothing ran' "${rc}" '2'

if [ "${failures}" -ne 0 ]; then
  printf '%s\n' "test_exec_tmpdir: ${failures} assertion(s) FAILED." >&2
  exit 1
fi
printf '%s\n' 'test_exec_tmpdir: OK'
