#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Regression guard for the core-lane gating of the image-free dm-smbios-reader
## pytests. The integration runner dm-smbios-reader-boot-tests SKIPs (exit 77)
## without a built image, so it only runs under --integration/--all and never
## gates a PR. The pytests must instead run via dm-smbios-reader-unit-tests, a
## --core suite that runs them on every push with no image and NO exit-77 path.
## This drives the REAL dm-smbios-reader-unit-tests (the exact entrypoint CI
## runs) with no args and asserts it runs the pytests and exits 0 -- not 77.
## Re-running the pytests here is intentional: a cheaper copy would not prove the
## registered runner gates. FAILS on the old tree (no such runner), so it is a
## genuine regression test.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

script_dir="$(dirname -- "$(readlink --canonicalize -- "${BASH_SOURCE[0]}")")"
## dist-ai repo root: this file is at usr/share/dm-smbios-reader-boot-test-tests/<f>.
repo_root="$(dirname -- "$(dirname -- "$(dirname -- "${script_dir}")")")"
unit_runner="${repo_root}/usr/bin/dm-smbios-reader-unit-tests"

if [ ! -x "${unit_runner}" ]; then
  printf '%s\n' "FAIL: ${unit_runner} is missing or not executable -- the image-free pytests have no core-lane runner to gate on" >&2
  exit 1
fi

pass=0
fail=0
pass() { pass=$(( pass + 1 )); printf '%s\n' "PASS  ${1}"; }
fail() { fail=$(( fail + 1 )); printf '%s\n' "FAIL  ${1}" >&2; }

rc=0
out="$(timeout --kill-after=30 600 "${unit_runner}" 2>&1)" || rc=$?

if [ "${rc}" -eq 77 ]; then
  fail "dm-smbios-reader-unit-tests with no args exited 77 (SKIP) -- it must gate the core lane, not skip:"$'\n'"${out}"
elif [ "${rc}" -ne 0 ]; then
  fail "dm-smbios-reader-unit-tests with no args exited ${rc} (expected 0):"$'\n'"${out}"
else
  pass "dm-smbios-reader-unit-tests with no args exits 0 (gates --core, no exit-77 skip path)"
fi

## A bare exit 0 is not enough: prove pytest actually collected and ran the
## image-free tests, so the gate cannot be a vacuous pass.
case "${out}" in
  *passed*)
    pass "dm-smbios-reader-unit-tests actually ran the image-free pytests (pytest reported 'passed')"
    ;;
  *)
    fail "dm-smbios-reader-unit-tests exited 0 but produced no pytest 'passed' summary -- it may not be running the tests:"$'\n'"${out}"
    ;;
esac

printf '%s\n' "unit_runner_core_gate_test: ${pass} pass, ${fail} fail, 0 skip"
[ "${fail}" -eq 0 ]
