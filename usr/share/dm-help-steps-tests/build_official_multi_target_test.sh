#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Regression test for derivative-maker 'help-steps/dm-build-official-one': the target
## set is EXPLICIT and REQUIRED (repeatable '--target', or the space-separated
## 'dist_build_multi_target_list' env var) and splits into two outputs the build phases
## consume:
##   - iso_requested (true/false): 'iso' is an ordinary target, but it is flavor-gated
##     and routed to its own build, so it is split OUT of the VM-image call;
##   - multi_target_args: the NON-iso targets as '--target X' pairs (the VM-image set).
## No implicit arch default -- with no target AND no packages-only waiver the resolution
## is fail-closed (die 1 "No target selected"). A packages-only build
## ('dist_build_only_packages' set) waives the target requirement.
##
## Behavioral: extracts the real target computation from the shipped script (no drift)
## and evaluates it per request. No root, no network, no build.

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

## The whole target computation: from the top-level 'target_set=()' through the
## iso_requested / multi_target_args derivation and the packages_only waiver, up to the
## next section separator ('####...').
block="$(sed -n '/^target_set=()$/,/^####/p' -- "${subject}")"
if [ -z "${block}" ] || [[ "${block}" != *dist_build_multi_target_list* ]]; then
   fail "could not extract the multi_target_args computation; the assertions below would prove nothing"
   printf '%s\n' "FAILED: extraction" >&2
   exit 1
fi

## Guard the guard: the computation must consult 'dist_build_multi_target_list'. A
## silent revert that hard-wired the target set would drop it.
case "${block}" in
   *'dist_build_multi_target_list:-'*)
      true
      ;;
   *)
      fail "the VM-target set is no longer override-aware -- dm-build-official-one dropped the dist_build_multi_target_list override"
      ;;
esac

work="$(mktemp --directory)"
cleanup_handler() {
   safe-rm --recursive --force -- "${work}"
}
trap cleanup_handler EXIT

printf '%s\n' "${block}" > "${work}/block.bash"
## HERMETIC driver: the block reads the target set only from cli_targets (the --target
## CLI path, kept EMPTY here) or dist_build_multi_target_list (the ENV path this driver
## exercises), with dist_build_only_packages the fail-closed waiver -- all set EXPLICITLY
## from args so an ambient build/CI value can never skew the result. 'die' is
## derivative-maker's fatal-exit helper, called by the no-target fallback. Prints the two
## derived outputs: iso_requested, then the VM-image set (multi_target_args).
cat > "${work}/driver.bash" <<'DRIVER'
set -o nounset
block="$1"
cli_targets=()
die() { printf 'die %s: %s\n' "$1" "$2" >&2; exit "$1"; }
if [ "$2" = "__UNSET__" ]; then
   unset dist_build_multi_target_list 2>/dev/null || true
else
   dist_build_multi_target_list="$2"
fi
if [ "$3" = "__PKGS__" ]; then
   dist_build_only_packages="tb-updater"
else
   unset dist_build_only_packages 2>/dev/null || true
fi
# shellcheck disable=SC1090
source "${block}"
printf '%s\n' "${iso_requested}"
printf '%s\n' "${multi_target_args[*]}"
DRIVER

## $1 label, $2 expected iso_requested, $3 expected VM set, $4 override list (omit ->
## unset), $5 packages-only flag (__PKGS__ to set dist_build_only_packages; omit -> not).
check_case() {
   local label="$1" want_iso="$2" want_mta="$3" mtl="${4:-__UNSET__}" pkgs="${5:-__NOPKGS__}"
   local out got_iso got_mta
   out="$(bash "${work}/driver.bash" "${work}/block.bash" "${mtl}" "${pkgs}" < /dev/null)"
   got_iso="$(printf '%s\n' "${out}" | sed -n '1p')"
   got_mta="$(printf '%s\n' "${out}" | sed -n '2p')"
   if [ "${got_iso}" = "${want_iso}" ] && [ "${got_mta}" = "${want_mta}" ]; then
      pass "${label}: iso_requested=${got_iso} multi_target_args=[${got_mta}]"
   else
      fail "${label}: got iso=${got_iso} mta=[${got_mta}], want iso=${want_iso} mta=[${want_mta}]"
   fi
}

## iso alone -> iso split out, no VM targets.
check_case 'iso only: iso_requested, no VM targets' true '' iso

## iso + qcow2 -> iso split out, qcow2 the lone VM target.
check_case 'iso + qcow2: iso_requested, qcow2 VM target' true '--target qcow2' 'iso qcow2'

## qcow2-only -> no iso, qcow2 VM target.
check_case 'qcow2-only: no iso, qcow2 VM target' false '--target qcow2' qcow2

## explicit virtualbox+qcow2 -> no iso, both VM targets, order preserved.
check_case 'virtualbox+qcow2: no iso, both VM targets' \
   false '--target virtualbox --target qcow2' 'virtualbox qcow2'

## the full amd64 release set iso+virtualbox+qcow2 -> iso split out, both VM targets.
check_case 'iso+virtualbox+qcow2 release set: iso_requested + both VM targets' \
   true '--target virtualbox --target qcow2' 'iso virtualbox qcow2'

## packages-only WAIVES the target requirement: empty set, no iso, no die.
check_case 'packages-only waiver: no target required (no die, empty set)' \
   false '' '__UNSET__' '__PKGS__'

## FAIL-CLOSED: no target and not packages-only must die (exit 1) with "No target selected",
## NOT fall back to an implicit arch default. Pins the explicit-selection contract.
no_target_rc=0
no_target_out="$(bash "${work}/driver.bash" "${work}/block.bash" '__UNSET__' '__NOPKGS__' < /dev/null 2>&1)" || no_target_rc="$?"
if [ "${no_target_rc}" -eq 1 ] && grep --quiet --fixed-strings -- 'No target selected' <<< "${no_target_out}"; then
   pass "no target + not packages-only is fail-closed (die 1, no implicit arch default)"
else
   fail "no target did not fail closed; rc=${no_target_rc} out=<<<${no_target_out}>>>"
fi

if [ "${test_failures}" -ne 0 ]; then
   printf '%s\n' "FAILED: ${test_failures} assertion(s)." >&2
   exit 1
fi
printf '%s\n' "OK: dm-build-official-one splits the explicit target set into iso_requested + the VM-image set, fail-closed with no target."
