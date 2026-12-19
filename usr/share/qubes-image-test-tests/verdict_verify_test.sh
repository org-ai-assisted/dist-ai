#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Pins the serial-sentinel verdict reader qubes-verdict-verify.bsh, sourced define-only. The guest
## emits one QUBES_BOOTTEST_VERDICT line to its serial console; these tests feed controlled serial
## logs (boot noise + the sentinel, with and without ANSI colour) and assert the field parse, the
## last-line selection, and the full pass/fail verdict (systemcheck exit, remount-secure Result,
## pam_namespace), including the no-sentinel (boot hung) case.

## style-ok: R-003 -- 3-space indent to match the image-test siblings.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

here="$(cd -- "$(dirname -- "$(readlink --canonicalize -- "$0")")" && pwd)"
lib="${here}/../../libexec/image-test/qubes-verdict-verify.bsh"
[ -r "${lib}" ] || { printf '%s\n' "FAIL: qubes-verdict-verify.bsh not found at ${lib}" >&2; exit 1; }
# shellcheck source=../../libexec/image-test/qubes-verdict-verify.bsh
source "${lib}"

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

work="$(mktemp --directory --tmpdir qit-verdict.XXXXXX)"
# shellcheck disable=SC2317  ## runs via the EXIT trap
cleanup() { safe-rm --recursive --force -- "${work}"; }
trap cleanup EXIT

esc=$'\033'

## A realistic serial log: boot noise, then the end-of-boot sentinel. $1 = the sentinel's field
## tail (after "QUBES_BOOTTEST_VERDICT "); further args are extra lines appended after it.
make_serial() {
   local path="$1" fields="$2"
   shift 2
   {
      printf '%s\n' "[    0.000000] Linux version 6.x"
      printf '%s\n' "[    3.120000] systemd[1]: Reached target multi-user.target."
      printf '%s\n' "QUBES_BOOTTEST_VERDICT ${fields}"
      local extra
      for extra in "$@"; do
         printf '%s\n' "${extra}"
      done
   } > "${path}"
}

## --- qubes_verdict_field: value extraction ---
line='QUBES_BOOTTEST_VERDICT systemcheck=0 remount_secure=success pam_namespace=ok'
assert "field: systemcheck=0" test "$(qubes_verdict_field "${line}" systemcheck)" = 0
assert "field: remount_secure=success" test "$(qubes_verdict_field "${line}" remount_secure)" = success
assert "field: pam_namespace=ok" test "$(qubes_verdict_field "${line}" pam_namespace)" = ok
assert "field: absent key -> empty" test -z "$(qubes_verdict_field "${line}" nope)"
## a prefix key must not match a longer one (systemcheck vs systemcheck_foo ordering)
line2='QUBES_BOOTTEST_VERDICT remount_secure=failed systemcheck=3'
assert "field: picks exact key regardless of order" test "$(qubes_verdict_field "${line2}" systemcheck)" = 3

## --- qubes_verdict_line: last sentinel, ANSI-stripped, empty when absent/unreadable ---
S="${work}/clean.log"
make_serial "${S}" 'systemcheck=0 remount_secure=success pam_namespace=ok'
assert "line: finds the sentinel" test \
   "$(qubes_verdict_line "${S}")" = 'QUBES_BOOTTEST_VERDICT systemcheck=0 remount_secure=success pam_namespace=ok'

S_ANSI="${work}/ansi.log"
printf '%s\n' "${esc}[0;32msome colour${esc}[0m" > "${S_ANSI}"
printf '%s\n' "${esc}[1;31mQUBES_BOOTTEST_VERDICT systemcheck=0 remount_secure=success pam_namespace=ok" >> "${S_ANSI}"
assert "line: strips ANSI around the sentinel" test \
   "$(qubes_verdict_line "${S_ANSI}")" = 'QUBES_BOOTTEST_VERDICT systemcheck=0 remount_secure=success pam_namespace=ok'

S_TWO="${work}/two.log"
make_serial "${S_TWO}" 'systemcheck=1 remount_secure=failed pam_namespace=absent' \
   'QUBES_BOOTTEST_VERDICT systemcheck=0 remount_secure=success pam_namespace=ok'
assert "line: picks the LAST sentinel" test \
   "$(qubes_verdict_line "${S_TWO}")" = 'QUBES_BOOTTEST_VERDICT systemcheck=0 remount_secure=success pam_namespace=ok'

assert "line: missing file -> empty" test -z "$(qubes_verdict_line "${work}/no-such.log")"

## --- qubes_verdict_verify: full verdict ---
assert "verify: all-good -> rc 0" qubes_verdict_verify "${S}"

NOSENT="${work}/nosentinel.log"
printf '%s\n' "[    3.120000] systemd[1]: Reached target multi-user.target." > "${NOSENT}"
rc=0; qubes_verdict_verify "${NOSENT}" >/dev/null 2>&1 || rc=$?
assert "verify: no sentinel (boot hung) -> rc 1" test "${rc}" = 1
assert "verify: no sentinel report names the sentinel" \
   grep --quiet -- 'no QUBES_BOOTTEST_VERDICT sentinel' <(qubes_verdict_verify "${NOSENT}" 2>&1 || true)

SCFAIL="${work}/scfail.log"
make_serial "${SCFAIL}" 'systemcheck=1 remount_secure=success pam_namespace=ok' \
   '[ERROR] [systemcheck] check_services: unit foo.service failed'
rc=0; qubes_verdict_verify "${SCFAIL}" >/dev/null 2>&1 || rc=$?
assert "verify: systemcheck!=0 -> rc 1" test "${rc}" = 1
assert "verify: systemcheck failure surfaces the [ERROR] diagnostic" \
   grep --quiet -- 'check_services: unit foo.service failed' <(qubes_verdict_verify "${SCFAIL}" 2>&1 || true)

RSFAIL="${work}/rsfail.log"
make_serial "${RSFAIL}" 'systemcheck=0 remount_secure=failed pam_namespace=ok'
rc=0; qubes_verdict_verify "${RSFAIL}" >/dev/null 2>&1 || rc=$?
assert "verify: remount-secure not success -> rc 1" test "${rc}" = 1

PAMFAIL="${work}/pamfail.log"
make_serial "${PAMFAIL}" 'systemcheck=0 remount_secure=success pam_namespace=absent'
rc=0; qubes_verdict_verify "${PAMFAIL}" >/dev/null 2>&1 || rc=$?
assert "verify: pam_namespace absent -> rc 1" test "${rc}" = 1

printf '%s\n' "" "verdict_verify_test: ${pass} pass, ${fail} fail"
[ "${fail}" -eq 0 ]
