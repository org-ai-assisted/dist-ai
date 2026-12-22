#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Regression test for developer-meta-files 'dm-reproducible-verify': a standalone
## artifact must be REBUILT standalone, or the local rebuild produces a different
## (unified) image and verification falsely reports NOT reproducible.
##
## The verifier must (a) read the 'Standalone' buildinfo field and (b) append
## '--standalone true' to the rebuild command, GUARDED by that field (an
## unconditional append would wrongly force --standalone onto every unified
## rebuild). Paired with test_reproducible_buildinfo_contract.sh, which proves the
## field is emitted.
##
## Static wiring check against the shipped script (no drift): the field is parsed
## and the append is governed by it. No root, no network, no build.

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

## (b) The rebuild command appends --standalone true ...
if grep --quiet --fixed-strings -- 'build_cmd+=( --standalone true )' "${subject}"; then
  pass "appends --standalone true to the rebuild command"
else
  fail "rebuild command never appends --standalone true"
fi

## ... GUARDED by bi_standalone (not unconditional, which would break every
## unified rebuild). The guard must sit just above the append.
region="$(grep -B3 --fixed-strings -- 'build_cmd+=( --standalone true )' "${subject}" || true)"
# shellcheck disable=SC2016  # the pattern matches the literal source text, not an expansion
case "${region}" in
  *'"${bi_standalone}" = "true"'*)
    pass "the --standalone append is guarded by bi_standalone=true"
    ;;
  *)
    fail "the --standalone append is not guarded by bi_standalone (would force --standalone onto unified rebuilds)"
    ;;
esac

if [ "${test_failures}" -ne 0 ]; then
  printf '%s\n' "FAILED: ${test_failures} assertion(s)." >&2
  exit 1
fi
printf '%s\n' "OK: dm-reproducible-verify restores --standalone for a standalone rebuild."
