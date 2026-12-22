#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Regression test for developer-meta-files 'dm-reproducible-verify': a standalone
## artifact must be REBUILT standalone, or the local rebuild produces a different
## (unified) image and verification falsely reports NOT reproducible.
##
## The verifier must (a) read the 'Standalone' buildinfo field and (b) pass the
## RECORDED value to the rebuild -- explicitly for both true and false, so an
## inherited dist_build_standalone in the verifier's environment cannot flip a
## unified record into a standalone rebuild (a false reproducibility failure);
## omit only for an absent/unknown field (older buildinfo). Paired with
## test_reproducible_buildinfo_contract.sh, which proves the field is emitted.
##
## Drives the REAL append block from the shipped script (no drift). No root, no
## network, no build.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

if [ -n "${DERIVATIVE_MAKER_DIR:-}" ]; then
  dm_checkout="${DERIVATIVE_MAKER_DIR}"
else
  dm_checkout="${HOME}/derivative-maker"
fi

pass() {
  printf '%s\n' "PASS: $*"
}
test_failures=0
fail() {
  printf '%s\n' "FAIL: $*" >&2
  test_failures=$((test_failures + 1))
}

subject=""
for candidate in "${DM_REPRODUCIBLE_VERIFY:-}" \
  "${DEVELOPER_META_FILES_DIR:+${DEVELOPER_META_FILES_DIR}/usr/bin/dm-reproducible-verify}" \
  "${dm_checkout}/packages/kicksecure/developer-meta-files/usr/bin/dm-reproducible-verify" \
  "/usr/bin/dm-reproducible-verify"; do
  [ -n "${candidate}" ] || continue
  if [ -r "${candidate}" ]; then
    subject="${candidate}"
    break
  fi
done
if [ -z "${subject}" ]; then
  printf '%s\n' "FATAL: dm-reproducible-verify not found (set DM_REPRODUCIBLE_VERIFY)." >&2
  exit 1
fi

## (a) The Standalone field is parsed into a variable.
if grep --quiet --extended-regexp 'bi_standalone="\$\(bi_field Standalone\)"' -- "${subject}"; then
  pass "reads the Standalone buildinfo field (bi_standalone)"
else
  fail "does not parse the Standalone buildinfo field; a standalone rebuild would run unified"
fi

## (b) Behavioral: drive the REAL case block that appends --standalone, with no
## drift. It must pass the RECORDED value for both true and false (an inherited
## dist_build_standalone must not flip the rebuild) and omit for absent/unknown.
# shellcheck disable=SC2016  # the pattern matches the literal source text, not an expansion
block="$(sed -n '/case "${bi_standalone}" in/,/esac/p' -- "${subject}")"
if [ -z "${block}" ]; then
  fail "could not extract the bi_standalone case block; the assertions below would prove nothing"
  printf '%s\n' "FAILED: extraction" >&2
  exit 1
fi

## Run the extracted block under a given bi_standalone; print the resulting
## build command tail.
run_block() {
  # shellcheck disable=SC2034  # bi_standalone is consumed by the eval'd block
  local bi_standalone="$1"
  local build_cmd=( base )
  # shellcheck disable=SC1090
  eval "${block}"
  printf '%s' "${build_cmd[*]}"
}

## $1 desc, $2 bi_standalone, $3 expected tail.
check_block() {
  local desc="$1" value="$2" want="$3" got
  got="$(run_block "${value}")"
  if [ "${got}" = "${want}" ]; then
    pass "${desc}: '${got}'"
  else
    fail "${desc}: got '${got}', want '${want}'"
  fi
}

check_block "records true -> --standalone true"   true    "base --standalone true"
check_block "records false -> --standalone false" false   "base --standalone false"
check_block "absent -> no flag (build default)"   ""      "base"
check_block "unknown -> no flag (build default)"  unknown "base"

if [ "${test_failures}" -ne 0 ]; then
  printf '%s\n' "FAILED: ${test_failures} assertion(s)." >&2
  exit 1
fi
printf '%s\n' "OK: dm-reproducible-verify restores --standalone for a standalone rebuild."
