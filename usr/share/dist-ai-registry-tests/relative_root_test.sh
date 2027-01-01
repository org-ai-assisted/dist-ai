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
cd -- "${work_dir}"

pass=0
fail=0
for root in tree link; do
  ## The only suite is skipped by request: nothing runs, which is a failure exit.
  output="$(DIST_AI_IN_SANDBOX=1 "${runner}" --core --component desktop-config-dist \
    --repo-root "${root}" --skip desktop-config-dist-tests 2>&1)" || true
  if grep --quiet --fixed-strings --line-regexp \
    -- "== repo-root: ${work_dir}/${root} ==" <<< "${output}"; then
    printf '%s\n' "PASS: relative --repo-root ${root}"
    pass=$((pass + 1))
  else
    printf '%s\n' "FAIL: relative --repo-root ${root}: ${output}"
    fail=$((fail + 1))
  fi
done

printf '%s\n' "relative_root_test: ${pass} pass, ${fail} fail, 0 skip"
[ "${fail}" = 0 ]
