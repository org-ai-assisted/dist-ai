#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Regression test for derivative-maker 'help-steps/dm-build-official-one': a
## 'flavors_list' arriving as a space-separated SCALAR (an env var, e.g. from CI
## selecting 'whonix-gateway-lxqt whonix-workstation-lxqt') must be split into the
## bash ARRAY the per-flavor loops iterate.
##
## THE BUG: the resolution was 'flavors_list=( ... )' guarded only by
## '[ -n "${flavors_list:-}" ] ||', so a set scalar env var was left as-is and
## "${flavors_list[@]}" iterated it as ONE element -- passing the whole string as a
## single '--flavor', which parse-cmd rejects. Building the Whonix VirtualBox pair
## (gateway first, then workstation, for the unified .ova export) was therefore
## impossible from a single env-driven invocation.
##
## Behavioral: extracts the real resolution block from the shipped script (no
## drift) and evaluates it per input. No root, no network, no build.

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

## The flavor resolution is two consecutive blocks: the selection ('if
## [ "${#cli_flavors[@]}" -gt 0 ]' ... 'fi', which does the scalar split) and the
## FAIL-CLOSED guard that follows ('if [ "${#flavors_list[@]}" -eq 0 ]' ... 'fi', which
## dies on the RESOLVED empty array -- a whitespace-only value too). Extract BOTH so the
## sourced block both splits a scalar and dies on no flavor. The '${...}' here are
## LITERALS in the sed regexes matching the script text, not shell expansions.
# shellcheck disable=SC2016
resolution="$(sed -n '/^if \[ "${#cli_flavors\[@\]}" -gt 0 \]; then$/,/^fi$/p' -- "${subject}")"
# shellcheck disable=SC2016
guard="$(sed -n '/^if \[ "${#flavors_list\[@\]}" -eq 0 \]; then$/,/^fi$/p' -- "${subject}")"
block="$(printf '%s\n' "${resolution}" "${guard}")"
if [ -z "${resolution}" ] || [ -z "${guard}" ]; then
   fail "could not extract the flavor resolution (${resolution:+have-resolution}${guard:+ have-guard}); the assertions below would prove nothing"
   printf '%s\n' "FAILED: extraction" >&2
   exit 1
fi
## Pin the fail-closed die structurally: the guard block must call 'die' on the empty
## resolved array, or the unset case below would prove nothing.
case "${guard}" in
   *'die '*'No flavor selected'*)
      true
      ;;
   *)
      fail "the fail-closed guard no longer dies on an empty flavors_list"
      printf '%s\n' "FAILED: guard" >&2
      exit 1
      ;;
esac

## Guard against sed over-reading past the block's closing 'fi' (the '^fi$' end
## anchor only matches a column-0 'fi', so an indented one would extend the range
## to the next column-0 'fi' and pull in later code the driver would then source).
## 'build_upload_noninteractive' is the construct immediately after the block, so its
## presence means the extraction over-read.
case "${block}" in
   *build_upload_noninteractive*)
      fail "extraction over-read past the flavor block (indented 'fi'?); tighten the sed range"
      printf '%s\n' "FAILED: over-read" >&2
      exit 1
      ;;
esac

## Guard the guard: a silent revert that dropped the split would restore the '[ -n ] ||'
## one-liner and lose the 'read ... -a flavors_list' array split. Match the read-into-array
## form-agnostically -- the multiline-safe NUL-delimited 'read -r -d '' -a' variant counts;
## the behavioral cases below pin the SPLIT itself, including the newline case.
case "${block}" in
   *'read -r'*'-a flavors_list'*)
      true
      ;;
   *)
      fail "the resolution no longer splits a scalar flavors_list (no 'read ... -a flavors_list'); a space-separated env value would be treated as one flavor"
      ;;
esac

work="$(mktemp --directory)"
cleanup_handler() {
   safe-rm --recursive --force -- "${work}"
}
trap cleanup_handler EXIT

printf '%s\n' "${block}" > "${work}/block.bash"
## HERMETIC driver: sets ONLY the one input the block reads (flavors_list), from
## its arg, or UNSETS it for the default-set case. Prints the resolved array's
## element count and its space-joined values so a caller asserts both.
cat > "${work}/driver.bash" <<'DRIVER'
## FULL strict mode -- the SAME options dm-build-official-one runs under. This is load-bearing:
## a resolution that split with an UNGUARDED 'read -r -d '' -a' (no '|| true') returns 1 at EOF
## (no NUL in a here-string / process-sub), which under errexit ABORTS the real script on every
## env-driven flavors_list. Running the extracted block under the same options makes that
## omission FAIL the behavioral cases here instead of passing a build-breaking form.
set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
block="$1"
## The block's first branch reads cli_flavors (the repeatable --flavor CLI path); this
## driver exercises the ENV-var path, so keep it empty. 'die' is derivative-maker's
## fatal-exit helper, which the no-flavor fallback now calls -- stub it to print + exit.
cli_flavors=()
die() { printf 'die %s: %s\n' "$1" "$2" >&2; exit "$1"; }
if [ "$2" = "__UNSET__" ]; then
   unset flavors_list 2>/dev/null || true
else
   flavors_list="$2"
fi
# shellcheck disable=SC1090
source "${block}"
printf '%s\n' "${#flavors_list[@]}"
printf '%s\n' "${flavors_list[*]}"
DRIVER

## $1 label, $2 expected count, $3 expected joined values, $4 input (omit -> unset).
check_case() {
   local label="$1" want_count="$2" want_values="$3" input="${4:-__UNSET__}"
   local out got_count got_values
   ## stdin from /dev/null: a malformed subject whose then-branch did a BARE
   ## 'read -r -a flavors_list' (no here-string) would otherwise consume the
   ## test's stdin instead of splitting the scalar, masking the bug.
   out="$(bash "${work}/driver.bash" "${work}/block.bash" "${input}" < /dev/null)"
   got_count="$(printf '%s\n' "${out}" | sed -n '1p')"
   got_values="$(printf '%s\n' "${out}" | sed -n '2p')"
   if [ "${got_count}" = "${want_count}" ] && [ "${got_values}" = "${want_values}" ]; then
      pass "${label}: ${got_count} item(s) [${got_values}]"
   else
      fail "${label}: got ${got_count} item(s) [${got_values}], want ${want_count} [${want_values}]"
   fi
}

## THE REGRESSION: a two-flavor scalar splits into two elements (old code: one).
check_case 'gateway+workstation pair splits into two flavors' \
   2 'whonix-gateway-lxqt whonix-workstation-lxqt' \
   'whonix-gateway-lxqt whonix-workstation-lxqt'

## A single flavor stays a single element.
check_case 'single flavor stays one flavor' \
   1 'kicksecure-ci-tiny-do-not-use' \
   'kicksecure-ci-tiny-do-not-use'

## A NEWLINE-separated scalar (a CI heredoc / multi-line env value) splits too: the
## NUL-delimited read (-d '') consumes the whole value and splits on IFS incl. newline.
## THE round-2 regression this pins: a plain 'read -r -a' stops at the first newline and
## would yield only 'whonix-gateway-lxqt' (1 element), silently dropping the workstation leg.
## Two args through a single '%s\n' yields "F1\nF2\n"; the command-sub strips the trailing
## newline, leaving the newline-SEPARATED scalar the case needs (R-030: format is '%s\n' only).
check_case 'newline-separated scalar splits into separate flavors (multiline-safe)' \
   2 'whonix-gateway-lxqt whonix-workstation-lxqt' \
   "$(printf '%s\n' whonix-gateway-lxqt whonix-workstation-lxqt)"

## CANARY: with no --flavor and no flavors_list the resolution is FAIL-CLOSED -- it must
## die (exit 1) with the "No flavor selected" message, NOT fall back to an implicit set. A
## silent revert to a default flavor array would build a full release from a bare invocation;
## this pins the explicit-selection contract.
unset_rc=0
unset_out="$(bash "${work}/driver.bash" "${work}/block.bash" '__UNSET__' < /dev/null 2>&1)" || unset_rc="$?"
if [ "${unset_rc}" -eq 1 ] && grep --quiet --fixed-strings -- 'No flavor selected' <<< "${unset_out}"; then
   pass "unset flavors_list is fail-closed (die 1, no implicit default set)"
else
   fail "unset flavors_list did not fail closed; rc=${unset_rc} out=<<<${unset_out}>>>"
fi

if [ "${test_failures}" -ne 0 ]; then
   printf '%s\n' "FAILED: ${test_failures} assertion(s)." >&2
   exit 1
fi
printf '%s\n' "OK: dm-build-official-one splits a scalar flavors_list into the flavor array."
