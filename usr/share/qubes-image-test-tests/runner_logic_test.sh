#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Pins the pure logic of the qubes-image-test runner, sourced define-only (the main guard keeps
## sourcing from running a boot test): segment validation, the login OCR marker, the worst-wins rc
## merge, and the newest-RPM resolver.

## style-ok: R-003 -- 3-space indent to match the image-test siblings.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

here="$(cd -- "$(dirname -- "$(readlink --canonicalize -- "$0")")" && pwd)"
tool="${here}/../../bin/qubes-image-test"
[ -r "${tool}" ] || { printf '%s\n' "FAIL: qubes-image-test not found at ${tool}" >&2; exit 1; }
# shellcheck source=../../bin/qubes-image-test
source "${tool}"

pass=0
fail=0
assert() {
   local label="$1"
   shift
   if "$@"; then
      pass=$(( pass + 1 ))
      printf '%s\n' "PASS: ${label}"
   else
      fail=$(( fail + 1 ))
      printf '%s\n' "FAIL: ${label}"
   fi
}

work="$(mktemp --directory --tmpdir qit-runner.XXXXXX)"
# shellcheck disable=SC2317  ## runs via the EXIT trap
cleanup() { safe-rm --recursive --force -- "${work}"; }
trap cleanup EXIT

## --- qit_validate_segment: die (exit 2) on an unsafe segment; a subshell contains the exit ---
assert "validate_segment: accepts a plain flavor" qit_validate_segment kicksecure-18
vs_rc=0; ( qit_validate_segment 'a/b' ) >/dev/null 2>&1 || vs_rc=$?
assert "validate_segment: rejects a path separator (exit 2)" test "${vs_rc}" -eq 2
vs_dot=0; ( qit_validate_segment '..' ) >/dev/null 2>&1 || vs_dot=$?
assert "validate_segment: rejects '..' (exit 2)" test "${vs_dot}" -eq 2
vs_dash=0; ( qit_validate_segment '-x' ) >/dev/null 2>&1 || vs_dash=$?
assert "validate_segment: rejects a leading dash (exit 2)" test "${vs_dash}" -eq 2
vs_empty=0; ( qit_validate_segment '' ) >/dev/null 2>&1 || vs_empty=$?
assert "validate_segment: rejects empty (exit 2)" test "${vs_empty}" -eq 2
vs_glob=0; ( qit_validate_segment 'kicksecure-*' ) >/dev/null 2>&1 || vs_glob=$?
assert "validate_segment: rejects a glob metachar (exit 2)" test "${vs_glob}" -eq 2
vs_comma=0; ( qit_validate_segment 'a,b' ) >/dev/null 2>&1 || vs_comma=$?
assert "validate_segment: rejects a comma (exit 2)" test "${vs_comma}" -eq 2

## --- qit_boot_marker: a lowercase login ERE ---
assert "boot_marker: the login milestone ERE" test "$(qit_boot_marker)" = 'login:|log ?in:'

## --- qit_rc_worst: FAIL > INCONCLUSIVE(2) > PASS; a non-5 FAIL is not downgraded ---
assert "rc_worst: PASS then PASS -> 0" test "$(qit_rc_worst 0 0)" = 0
assert "rc_worst: PASS then INCONCLUSIVE(2) -> 2" test "$(qit_rc_worst 0 2)" = 2
assert "rc_worst: PASS then FAIL(5) -> 5" test "$(qit_rc_worst 0 5)" = 5
assert "rc_worst: INCONCLUSIVE(2) then FAIL(1) -> 1 (a non-5 fail is NOT downgraded)" \
   test "$(qit_rc_worst 2 1)" = 1
assert "rc_worst: FAIL(5) then INCONCLUSIVE(2) -> 5 (sticky)" test "$(qit_rc_worst 5 2)" = 5
assert "rc_worst: INCONCLUSIVE(2) then PASS(0) -> 2" test "$(qit_rc_worst 2 0)" = 2

## --- qit_resolve_rpm: newest qubes-template-FLAVOR-*.noarch.rpm by mtime ---
rpmdir="${work}/rpm"
install -d -- "${rpmdir}"
true > "${rpmdir}/qubes-template-kicksecure-18-4.3.0-1.noarch.rpm"
true > "${rpmdir}/qubes-template-kicksecure-18-4.3.0-2.noarch.rpm"
true > "${rpmdir}/qubes-template-whonix-gateway-18-4.3.0-1.noarch.rpm"
## other-flavor + non-matching files must be ignored.
true > "${rpmdir}/qubes-template-kicksecure-17-4.3.0-9.noarch.rpm"
true > "${rpmdir}/README"
touch --date='2026-01-01' "${rpmdir}/qubes-template-kicksecure-18-4.3.0-1.noarch.rpm"
touch --date='2026-06-01' "${rpmdir}/qubes-template-kicksecure-18-4.3.0-2.noarch.rpm"
assert "resolve_rpm: picks the NEWEST matching kicksecure-18 RPM" \
   test "$(qit_resolve_rpm "${rpmdir}" kicksecure-18)" = "${rpmdir}/qubes-template-kicksecure-18-4.3.0-2.noarch.rpm"
assert "resolve_rpm: resolves a different flavor" \
   test "$(qit_resolve_rpm "${rpmdir}" whonix-gateway-18)" = "${rpmdir}/qubes-template-whonix-gateway-18-4.3.0-1.noarch.rpm"
rr_rc=0; qit_resolve_rpm "${rpmdir}" whonix-workstation-18 >/dev/null 2>&1 || rr_rc=$?
assert "resolve_rpm: fails when no RPM matches the flavor" test "${rr_rc}" -ne 0

printf '%s\n' "" "${pass} pass, ${fail} fail, 0 skip"
[ "${fail}" -eq 0 ] || exit 1
