#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Meta-regression test for iso_build_test.sh -- it guards the GUARD, so two
## quality defects in the suite itself cannot come back:
##
## 1. Honest summary: when the end-to-end case (the only one proving the REAL
##    official path emits '--repo true') is SKIPPED for want of a derivative-maker
##    checkout, the final 'OK:' summary must NOT claim that property. A skipped
##    assertion read as verified is a fabricated green.
##
## 2. Env isolation: iso_build_test.sh's run_iso must strip the caller's ambient
##    DM_* so a stray DM_ARCH/etc. in the environment cannot FALSELY fail the
##    default-value assertions.
##
## Both cases drive the REAL iso_build_test.sh with an EMPTY derivative-maker
## checkout, so the e2e case deterministically skips and the behaviour under test
## is isolated. Needs no root, no network, no build (iso_build_test.sh drives the
## real dm-iso-build against its own recording stub).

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

## Test seam (mirrors iso_build_test.sh's DM_ISO_BUILD_BIN): point the meta-test
## at a pre-fix copy to confirm these assertions FAIL on the old suite.
subject="${DM_ISO_BUILD_TEST_SH:-${test_dir}/iso_build_test.sh}"
if [ ! -r "${subject}" ]; then
   printf '%s\n' "FATAL: iso_build_test.sh not found/readable at '${subject}'." >&2
   exit 1
fi

## An empty directory has no help-steps/dm-build-official-one, so iso_build_test.sh's
## e2e case skips -- giving the first two assertions a deterministic skipped-e2e run.
empty_checkout="$(mktemp --directory)"
## Register cleanup BEFORE allocating the second temp dir: a failure in its
## mktemp/mkdir/write would otherwise exit under errexit and leak empty_checkout.
fake_checkout=""
cleanup() {
   safe-rm --recursive --force -- "${empty_checkout}"
   [ -z "${fake_checkout}" ] || safe-rm --recursive --force -- "${fake_checkout}"
}
trap cleanup EXIT

## A fake derivative-maker checkout whose dm-build-official-one stub dry-plans like the real
## official path: it emits one per-flavor per-target build line, with 'iso' an ordinary member
## of dist_build_multi_target_list. Under the explicit-target contract dm-iso-build ALWAYS
## includes iso in the set, so the ISO leg (carrying '--repo true', -one's own default) is
## always planned for kicksecure-lxqt; only --only-packages omits every image target. Present
## (not empty) so iso_build_test.sh's e2e case RUNS against it.
fake_checkout="$(mktemp --directory)"
mkdir --parents -- "${fake_checkout}/help-steps"
## The stub RECORDS the target set dm-iso-build actually exported, so Case 3 can assert the plan
## is iso-only DIRECTLY (not by trusting the subject's own PASS line). Absolute path fixed now;
## the dist_build_multi_target_list it writes stays literal, expanding when the stub RUNS.
record="${fake_checkout}/mtl.record"
## literal stub body: ${dist_build_multi_target_list} expands when the stub RUNS; the record
## path is fixed NOW via ${record@Q} (safely shell-quoted).
mtl_record_line="printf '%s\n' \"\${dist_build_multi_target_list:-}\" > ${record@Q}"
{
   printf '%s\n' '#!/bin/bash'
   # shellcheck disable=SC2016  ## stub body emitted verbatim; expands when the stub runs
   printf '%s\n' "${mtl_record_line}"
   # shellcheck disable=SC2016  ## literal stub body: expand in the stub, not here
   printf '%s\n' 'if [ -n "${dist_build_only_packages:-}" ]; then'
   printf '%s\n' '   printf "%s\n" "dm-build-official-one: packages-only (no image target)"; exit 0'
   printf '%s\n' 'fi'
   # shellcheck disable=SC2016  ## word-split over the target set is intentional in the stub
   printf '%s\n' 'for dm_target in ${dist_build_multi_target_list:-iso}; do'
   # shellcheck disable=SC2016
   printf '%s\n' '   printf "%s\n" "./derivative-maker --arch ${dist_build_target_arch:-amd64} --repo true --target ${dm_target} --flavor ${flavors_list:-kicksecure-lxqt} --freshness frozen"'
   printf '%s\n' 'done'
} > "${fake_checkout}/help-steps/dm-build-official-one"
chmod +x -- "${fake_checkout}/help-steps/dm-build-official-one"

## --- Case 1 (finding 1): a skipped e2e is never summarised as verified -----------
## Run with no derivative-maker checkout; the suite must still pass its stub cases
## (exit 0), REPORT the skip, and NOT claim 'real path emits --repo true'.
rc1=0
out1="$(DERIVATIVE_MAKER_DIR="${empty_checkout}" bash -- "${subject}" 2>&1)" || rc1="$?"
if [ "${rc1}" -eq 0 ] \
   && grep --quiet --fixed-strings -- 'SKIP (end-to-end)' <<< "${out1}" \
   && grep --quiet --fixed-strings -- 'OK: dm-iso-build' <<< "${out1}" \
   && ! grep --quiet --fixed-strings -- 'real path emits --repo true' <<< "${out1}"; then
   pass "a skipped e2e is reported and NOT summarised as verified '--repo true'"
else
   fail "skipped-e2e summary is dishonest or the run did not pass; rc=${rc1} out=<<<${out1}>>>"
fi

## --- Case 2 (finding 2): ambient DM_* cannot falsely fail a default-value case ---
## DM_ARCH=arm64 in the environment must not reach the wrapper's default-value
## assertions; run_iso strips it, so the suite still passes (exit 0).
rc2=0
out2="$(DM_ARCH=arm64 DERIVATIVE_MAKER_DIR="${empty_checkout}" bash -- "${subject}" 2>&1)" || rc2="$?"
if [ "${rc2}" -eq 0 ]; then
   pass "ambient DM_ARCH does not contaminate the default-value assertions"
else
   fail "ambient DM_ARCH leaked into the suite and falsely failed it; rc=${rc2} out=<<<${out2}>>>"
fi

## --- Case 3 (finding 2, e2e invocation): ambient DM_* cannot contaminate case 8 -------
## DM_TARGET=qcow2 in the environment must not reach the e2e official-path invocation. Under
## the explicit-target contract 'iso' is always a set member so an ambient DM_TARGET cannot
## drop the ISO leg, but it still interpolates into dm-iso-build's status line and would add a
## stray VM-target leg to the plan; iso_build_test.sh strips it so the plan stays iso-only.
## With the fake checkout present, case 8 RUNS and must still verify '--repo true' (exit 0).
rc3=0
out3="$(DM_TARGET=qcow2 DERIVATIVE_MAKER_DIR="${fake_checkout}" bash -- "${subject}" 2>&1)" || rc3="$?"
## The e2e case must verify the ISO leg AND report NO stray VM leg. iso_build_test.sh Case 8
## asserts the plan is iso-ONLY, so a subject whose 'env -u DM_TARGET' strip was removed re-plans
## a qcow2 leg, fails Case 8 (nonzero rc + the 'stray VM leg leaked' message), and fails HERE --
## proving the strip is load-bearing, not that an always-present iso line merely still prints.
## DIRECT, subject-independent proof: the stub recorded the target set dm-iso-build exported on
## the e2e invocation. With Case 8's 'env -u DM_TARGET' strip load-bearing it is iso-only even
## under ambient DM_TARGET=qcow2; a subject that dropped the strip records 'iso qcow2' here.
mtl_rec="$(cat -- "${record}" 2>/dev/null || true)"
if [ "${rc3}" -eq 0 ] \
   && [ "${mtl_rec}" = "iso" ] \
   && grep --quiet --fixed-strings -- 'PASS: the real official path dry-plans the ISO build with --repo true' <<< "${out3}" \
   && ! grep --quiet --fixed-strings -- 'stray VM leg leaked into the ISO-only e2e plan' <<< "${out3}"; then
   pass "ambient DM_TARGET does not contaminate the e2e official-path assertion (recorded target set iso-only)"
else
   fail "ambient DM_TARGET leaked into the e2e assertion; rc=${rc3} recorded_target_set=<<<${mtl_rec}>>> out=<<<${out3}>>>"
fi

if [ "${test_failures}" -ne 0 ]; then
   printf '%s\n' "FAILED: ${test_failures} assertion(s)." >&2
   exit 1
fi
printf '%s\n' "OK: iso_build_test.sh reports a skipped e2e honestly and isolates ambient DM_* from its default-value and e2e assertions."
