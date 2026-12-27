#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003 -- 3-space indent matches the dm-help-steps-tests suite + help_steps_test_lib.bsh.

## Regression for derivative-maker 'help-steps/dm-build-official-one' packages-only fast-iteration
## gate (driven by `dm-image-build --only-packages`, which exports dist_build_only_packages):
##   - dist_build_only_packages SET -> packages_only path:
##       * create-raw-image (the slow grml-debootstrap base, Phase 2) is SKIPPED
##       * create-debian-packages (the actual package build) STILL runs
##       * per-flavor image assembly (Phase 3, dispatched via ./derivative-maker) is SKIPPED
##       * source release + upload (Phase 4, dm-prepare-release/dm-upload-images) is SKIPPED
##   - dist_build_only_packages UNSET (normal build, with an explicit target set) -> still
##     dispatches create-raw-image + the image upload (CANARY).
##
## Drives the REAL shipped script via its OWN '--show-steps' test hook (TESTING_MODE=1 makes the
## script's run_cmd PRINT each dispatched command instead of running it) -- no monkey-patching, no
## block extraction, no build/root/network. dm-build-official-one hard-wires HELPER_SCRIPTS_PATH to
## its own '../packages/kicksecure/helper-scripts', so the subject must be the real in-checkout
## path (what locate_help_step returns); the build-step globs are expanded from that checkout.
## CANARY: pre-change dm-build-official-one has no packages_only gate, so create-raw-image is
## dispatched even in packages-only mode -> the "SKIPPED" assertion FAILS on the old code.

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

## drive ONLYPKG [MTL] -> captures the printed step list into OUT and the exit code into RC.
## The target set is passed via dist_build_multi_target_list (MTL): the packages-only case exports it SET-EMPTY (as
## `dm-image-build --only-packages` does -- only-packages WAIVES the target requirement, no die),
## while a normal build must pass an EXPLICIT target set (the contract is fail-closed: an empty
## set with no only-packages dies "No target selected"). dm-build-official-one tests the var with
## +x, so set-empty yields an empty multi_target_args array (nounset-safe), not a crash.
## cwd = the checkout so the './build-steps.d/*_X' globs expand to real filenames.
OUT=""
RC=0
drive() {
   local onlypkg="$1" mtl="${2:-}"
   ## flavors_list=kicksecure-lxqt (an ISO flavor) so the Phase 3 image build + the Phase 4
   ## image-upload loop WOULD fire if their packages_only gate were missing -- the gate must hold
   ## for any flavors_list, not only the 'source' pseudo-flavor dm-image-build --only-packages sets.
   local -a envset=(dist_build_target_arch=amd64 dist_build_multi_target_list="${mtl}" flavors_list=kicksecure-lxqt)
   if [ -n "${onlypkg}" ]; then
      envset+=("dist_build_only_packages=${onlypkg}")
   fi
   ## -u: the control (drive "") must see dist_build_only_packages UNSET whatever the caller's
   ## env holds -- an inherited export would force packages-only and defeat the create-raw-image
   ## canary. envset re-sets it for the packages-only case.
   OUT="$(cd -- "${dm_checkout}" && env -u dist_build_only_packages "${envset[@]}" bash "${subject}" --show-steps 2>/dev/null)" && RC=0 || RC="$?"
}

## grep -c prints the count (0 on no match) but EXITS 1 on no match; swallow that exit without a
## second 0 (a `|| printf 0` would make a no-match read "00").
countin() { local n; n="$(printf '%s\n' "${OUT}" | grep -c -- "$1")" || true; printf '%s' "${n:-0}"; }

## --- packages-only: raw base skipped, packages still built, Phases 3+4 skipped ----------------
drive tb-updater
## A script that dies after the package build also dispatches none of the later steps.
if [ "${RC}" = "0" ]; then pass "packages-only -> exits 0"; else fail "packages-only -> exit code ${RC}"; fi
if [ "$(countin create-raw-image)" = "0" ]; then pass "packages-only -> create-raw-image SKIPPED"; else fail "packages-only -> create-raw-image dispatched (gate not applied)"; fi
if [ "$(countin create-debian-packages)" != "0" ]; then pass "packages-only -> create-debian-packages still built"; else fail "packages-only -> create-debian-packages missing"; fi
if [ "$(countin 'derivative-maker ')" = "0" ]; then pass "packages-only -> per-flavor image build (Phase 3) SKIPPED"; else fail "packages-only -> Phase 3 image build dispatched"; fi
if [ "$(countin dm-prepare-release)" = "0" ]; then pass "packages-only -> source release (Phase 4) SKIPPED"; else fail "packages-only -> Phase 4 source release dispatched"; fi
## The image-upload loop is a SECOND half of Phase 4 (separate from the source release above); it
## must be gated too, or packages-only aborts uploading a never-built image.
if [ "$(countin dm-upload-images)" = "0" ]; then pass "packages-only -> image upload loop (Phase 4) SKIPPED"; else fail "packages-only -> dm-upload-images dispatched on unbuilt images"; fi

## --- the '--only-packages' option selects the same behavior as the variable, with or without a target
for target_args in '' '--target qcow2'; do
   # shellcheck disable=SC2086  ## split into option and value on purpose
   OUT="$(cd -- "${dm_checkout}" && env -u dist_build_only_packages -u dist_build_multi_target_list -u flavors_list \
      dist_build_target_arch=amd64 bash "${subject}" --show-steps --flavor kicksecure-lxqt ${target_args} --only-packages tb-updater 2>/dev/null)" && RC=0 || RC="$?"
   if [ "${RC}" = "0" ] && [ "$(countin create-debian-packages)" != "0" ] && [ "$(countin create-raw-image)" = "0" ] \
      && [ "$(countin 'derivative-maker ')" = "0" ] && [ "$(countin dm-prepare-release)" = "0" ] \
      && [ "$(countin dm-upload-images)" = "0" ]; then
      pass "--only-packages ${target_args:-without a target} -> builds packages only"
   else
      fail "--only-packages ${target_args:-without a target} -> exit code ${RC}, steps: <<<${OUT}>>>"
   fi
done

## --- normal build (CANARY): create-raw-image AND the image upload ARE dispatched --------------
## A normal build needs an EXPLICIT target set ('iso qcow2'): a bare empty set is now fail-closed
## (dies "No target selected"), so the canary passes the release-like set that makes both
## create-raw-image (Phase 2) and the qcow2 image upload (Phase 4) fire.
drive "" "iso qcow2"
if [ "$(countin create-raw-image)" != "0" ]; then pass "normal build -> create-raw-image dispatched (canary)"; else fail "normal build -> create-raw-image missing"; fi
if [ "$(countin dm-upload-images)" != "0" ]; then pass "normal build -> image upload dispatched (canary)"; else fail "normal build -> dm-upload-images missing"; fi

if [ "${test_failures}" -ne 0 ]; then
   printf '%s\n' "FAILED: ${test_failures} assertion(s)." >&2
   exit 1
fi
printf '%s\n' "OK: dm-build-official-one packages-only gate skips create-raw-image + Phases 3/4, keeps the package build."
