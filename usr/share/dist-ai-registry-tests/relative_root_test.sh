#!/bin/bash

## Copyright (C) 2027 - 2027 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## dist-ai-tests-all makes a relative --repo-root absolute. Suites change the
## directory, so a relative one named nothing and failed unrelated tests.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

test_dir="$(cd -- "$(dirname -- "$(readlink --canonicalize -- "$0")")" && pwd)"
runner="${test_dir}/../../bin/dist-ai-tests-all"
if [ ! -x "${runner}" ]; then
  runner='/usr/bin/dist-ai-tests-all'
fi

work_dir="$(mktemp --directory)"
cleanup() {
  safe-rm --recursive --force -- "${work_dir}"
}
trap cleanup EXIT
mkdir -- "${work_dir}/tree"
ln --symbolic -- tree "${work_dir}/link"

pass=0
fail=0
## $1: directory to start in, $2: --repo-root, $3: wanted path
check_root() {
  local output
  cd -- "$1"
  ## The only suite is skipped by request: nothing runs, which is a failure exit.
  output="$(DIST_AI_IN_SANDBOX=1 "${runner}" --core --component desktop-config-dist \
    --repo-root "$2" --skip desktop-config-dist-tests 2>&1)" || true
  if grep --quiet --fixed-strings --line-regexp \
    -- "== repo-root: $3 ==" <<< "${output}"; then
    printf '%s\n' "PASS: --repo-root $2 in $1"
    pass=$((pass + 1))
  else
    printf '%s\n' "FAIL: --repo-root $2 in $1: ${output}"
    fail=$((fail + 1))
  fi
}

check_root "${work_dir}" tree "${work_dir}/tree"
check_root "${work_dir}" link "${work_dir}/link"
check_root "${work_dir}/link" . "${work_dir}/link"

## '..' after a symlink is the parent of its target, also if the parent of the
## symlink has a directory of the same name.
mkdir --parents -- "${work_dir}/far/sub" "${work_dir}/far/only-far" \
  "${work_dir}/far/both" "${work_dir}/both"
ln --symbolic -- far/sub "${work_dir}/jump"
far="$(realpath -- "${work_dir}/far")"
check_root "${work_dir}" jump/../both "${far}/both"
check_root "${work_dir}" jump/../only-far "${far}/only-far"
check_root / "${work_dir}/jump/../both" "${far}/both"
## In POSIX mode 'cd' fails here instead of trying the physical path.
POSIXLY_CORRECT=1 check_root "${work_dir}" jump/../only-far "${far}/only-far"

printf '%s\n' "relative_root_test: ${pass} pass, ${fail} fail, 0 skip"
[ "${fail}" = 0 ]
