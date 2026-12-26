#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Regression test for developer-meta-files 'dm-prepare-release': the gateway
## release-preparation skip.
##
## A unified (non-standalone) gateway ships inside the unified
## Whonix-Gateway+Workstation archive, prepared once via the workstation flavor,
## so its own release prep is skipped. A --standalone gateway is its OWN artifact
## and must be prepared. The discriminator MUST be dist_build_standalone, NOT
## vm_multiple: vm_multiple is false for EVERY gateway (gateway is never the
## unified-workstation case), so a vm_multiple-keyed skip never fires for a
## gateway -- a normal gateway build would then be finalized as standalone,
## deleting the Gateway inputs the sibling Workstation build needs.
##
##   unified  gateway     (standalone=false) -> SKIP
##   standalone gateway   (standalone=true)  -> prepare
##   workstation (either)                    -> prepare
##
## Behavioral: extracts the REAL skip condition from the shipped script (no
## drift) and evaluates it per case. No root, no network, no build.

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
for candidate in "${DM_PREPARE_RELEASE:-}" \
  "${DEVELOPER_META_FILES_DIR:+${DEVELOPER_META_FILES_DIR}/usr/bin/dm-prepare-release}" \
  "${dm_checkout}/packages/kicksecure/developer-meta-files/usr/bin/dm-prepare-release" \
  "/usr/bin/dm-prepare-release"; do
  [ -n "${candidate}" ] || continue
  if [ -r "${candidate}" ]; then
    subject="${candidate}"
    break
  fi
done
if [ -z "${subject}" ]; then
  printf '%s\n' "FATAL: dm-prepare-release not found (set DM_PREPARE_RELEASE)." >&2
  exit 1
fi

## The gateway skip condition, reduced to the expression between 'if ' and
## '; then'. It is the only 'dist_build_type_long' = 'gateway' guard with a
## return in its body.
gate_line="$(grep -E '^[[:space:]]*if .*"\$\{dist_build_type_long\}" = "gateway"' -- "${subject}" | head -1 || true)"
cond="$(printf '%s\n' "${gate_line}" | sed -E 's/^[[:space:]]*if (.*); then[[:space:]]*$/\1/')"

if [ -z "${cond}" ] || [ "${cond}" = "${gate_line}" ]; then
  fail "could not extract the gateway skip condition; the assertions below would prove nothing"
  printf '%s\n' "FAILED: extraction" >&2
  exit 1
fi

case "${cond}" in
  *dist_build_standalone*)
    pass "gateway skip discriminates on dist_build_standalone"
    ;;
  *)
    fail "gateway skip does not reference dist_build_standalone: '${cond}'"
    ;;
esac

## Does the skip (return 0) fire for this (type_long, standalone)?
## The guarded body is only an INFO line and 'return 0', so the condition alone
## decides the skip.
skip_fires() {
  # shellcheck disable=SC2034  # both are consumed by the eval'd condition below
  local dist_build_type_long="$1" dist_build_standalone="$2"
  if eval "${cond}" >/dev/null; then
    printf '%s' yes
  else
    printf '%s' no
  fi
}

## $1 desc, $2 want(yes|no), $3 type_long, $4 standalone.
check_skip() {
  local desc="$1" want="$2" type_long="$3" standalone="$4" got
  got="$(skip_fires "${type_long}" "${standalone}")"
  if [ "${got}" = "${want}" ]; then
    pass "${desc}: skip=${got}"
  else
    fail "${desc}: skip=${got}, want ${want}"
  fi
}

check_skip "unified gateway skips its own release prep" yes gateway     false
check_skip "standalone gateway is prepared"             no  gateway     true
check_skip "unified workstation is prepared"            no  workstation false
check_skip "standalone workstation is prepared"         no  workstation true

if [ "${test_failures}" -ne 0 ]; then
  printf '%s\n' "FAILED: ${test_failures} assertion(s)." >&2
  exit 1
fi
printf '%s\n' "OK: dm-prepare-release skips only a unified gateway; a standalone gateway is prepared."
