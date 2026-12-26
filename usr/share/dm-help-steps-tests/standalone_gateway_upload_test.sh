#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Regression test for help-steps/dm-build-official-one Phase 4: the gateway
## upload-skip gate.
##
## The orchestrator never sources help-steps/variables, so vm_multiple is NEVER
## set here -- gating the skip on '${vm_multiple:-true}' made it always true and
## silently dropped a --standalone gateway upload. The gate MUST discriminate on
## dist_build_standalone (the orchestrator-parsed knob) instead:
##
##   unified  gateway     (standalone=false) -> SKIP  (ships in the unified archive)
##   standalone gateway   (standalone=true)  -> UPLOAD (its own named artifact)
##   workstation (either)                    -> UPLOAD
##
## Behavioral: extracts the REAL gate condition from the shipped script (no
## drift) and evaluates it per case. No root, no network, no build.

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

subject="$(locate_help_step dm-build-official-one "${DM_BUILD_OFFICIAL_ONE:-}" "${test_dir}")" \
  || exit 1

## The exact gate line (the only 'grep -- "gateway"' in the upload loop), reduced
## to the condition between 'if ' and '; then'.
gate_line="$(grep -E '^[[:space:]]*if .*grep -- "gateway"' -- "${subject}" | head -1 || true)"
cond="$(printf '%s\n' "${gate_line}" | sed -E 's/^[[:space:]]*if (.*); then[[:space:]]*$/\1/')"

if [ -z "${cond}" ] || [ "${cond}" = "${gate_line}" ]; then
  fail "could not extract the gateway upload-skip condition; the assertions below would prove nothing"
  printf '%s\n' "FAILED: extraction" >&2
  exit 1
fi

## The gate must key on dist_build_standalone, NOT vm_multiple (never set here).
case "${cond}" in
  *dist_build_standalone*)
    pass "gate discriminates on dist_build_standalone"
    ;;
  *)
    fail "gate does not reference dist_build_standalone: '${cond}'"
    ;;
esac
case "${cond}" in
  *vm_multiple*)
    fail "gate still references vm_multiple (never set in the orchestrator -> skip always fires)"
    ;;
  *)
    pass "gate does not reference vm_multiple"
    ;;
esac

## Does the skip (continue) fire for this (standalone, flavor)?
## The guarded body is a bare 'continue', so the condition alone decides the skip.
skip_fires() {
  # shellcheck disable=SC2034  # both are consumed by the eval'd condition below
  local dist_build_standalone="$1" flavor_item="$2"
  if eval "${cond}" >/dev/null; then
    printf '%s' yes
  else
    printf '%s' no
  fi
}

## $1 desc, $2 want(yes|no), $3 standalone, $4 flavor_item.
check_skip() {
  local desc="$1" want="$2" standalone="$3" flavor="$4" got
  got="$(skip_fires "${standalone}" "${flavor}")"
  if [ "${got}" = "${want}" ]; then
    pass "${desc}: skip=${got}"
  else
    fail "${desc}: skip=${got}, want ${want}"
  fi
}

check_skip "unified gateway is skipped (ships in unified archive)" yes false whonix-gateway-lxqt
check_skip "standalone gateway is uploaded (own artifact)"         no  true  whonix-gateway-lxqt
check_skip "unified workstation is uploaded"                       no  false whonix-workstation-lxqt
check_skip "standalone workstation is uploaded"                    no  true  whonix-workstation-lxqt

if [ "${test_failures}" -ne 0 ]; then
  printf '%s\n' "FAILED: ${test_failures} assertion(s)." >&2
  exit 1
fi
printf '%s\n' "OK: dm-build-official-one uploads a standalone gateway and skips only the unified gateway."
