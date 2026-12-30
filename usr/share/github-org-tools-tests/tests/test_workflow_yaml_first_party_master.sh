#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## W-010 (FIRST-PARTY-MASTER): CI must use the 'ai' branch of our repos.
## 'master' lags, so a workflow pinned to it runs tests against a shared
## workflow that does not support them yet.
##
## Fixtures are static repo roots under ../fixtures/first-party-master/.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

if [ "${CI:-}" != "true" ]; then
  printf '%s\n' \
    'error: this script must run with CI=true (GitHub Actions or equivalent).' >&2
  exit 1
fi

SCRIPT_DIR="$( cd -- "$( dirname -- "${BASH_SOURCE[0]}" )" && pwd )"
FIXTURES="$(cd -- "${SCRIPT_DIR}/../fixtures/first-party-master" && pwd)"
VALIDATOR="${SCRIPT_DIR}/test_workflow_yaml.py"

pass_count=0
fail_count=0

## Args: $1 = fixture dir, $2 = expected number of W-010 findings.
check_case() {
  local out rc count

  rc=0
  out="$("${VALIDATOR}" "${FIXTURES}/$1" 2>&1)" || rc=$?
  ## 2 = the validator itself failed. A Python crash exits 1, like a finding does.
  if [[ "${out}" == *'Traceback (most recent call last)'* ]]; then
    rc=2
  fi
  count="$(grep --count -- ':W-010 FIRST-PARTY-MASTER:' <<< "${out}")" || true

  if [ "${rc}" -le 1 ] && [ "${count}" = "$2" ]; then
    pass_count=$(( pass_count + 1 ))
    printf '%s\n' "PASS: $1"
  else
    fail_count=$(( fail_count + 1 ))
    printf '%s\n' "FAIL: $1 (W-010 findings: ${count}, expected: $2, rc: ${rc})" "${out}" >&2
  fi
}

check_case 'flag-uses' '1'
check_case 'flag-checkout' '1'
check_case 'flag-checkout-no-ref' '3'
check_case 'flag-beside-malformed' '1'
check_case 'clean' '0'

printf '%s\n' "" "${pass_count} pass, ${fail_count} fail, 0 skip"
[ "${fail_count}" -eq 0 ]
