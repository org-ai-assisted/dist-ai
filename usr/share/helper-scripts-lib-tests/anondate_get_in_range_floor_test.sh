#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003 - 3-space indent matches the helper-scripts-lib-tests siblings.

## Regression canary: when the local clock is ALREADY within the Tor consensus
## valid range, anondate-get must flow through to the build-date minimum-time
## floor (emit it, exit 0), NOT short-circuit with an empty-stdout exit 4.
##
## Two bugs this guards, both from the cert-drop refactor:
##  1. anondate-set reads anondate-get's stdout and requires it non-empty; an
##     exit-4-with-empty-stdout made the normal steady state (clock already valid)
##     abort under errexit and report a spurious exit 1 "error" every run.
##  2. The exit-4 shortcut skipped the floor: a clock in-range but BELOW the
##     build-date floor was left unraised. Emitting the floor (exit 0) lets
##     anondate-set raise it (forward-only, so an already-above clock is a no-op).
##
## FAILS on the exit-4 tree (empty stdout, rc 4); PASSES once the in-range path
## emits the minimum-time floor at exit 0.
##
## Drives the REAL anondate-get from the checkout (dist-ai convention: no copy).
## External collaborators are shadowed on PATH; tor_bootstrap_check.bsh is stubbed
## via HELPER_SCRIPTS_PATH. No root, no network.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

[ -n "${TMP:-}" ] || TMP=/tmp
[ -v HELPER_SCRIPTS_REPO ] || HELPER_SCRIPTS_REPO=""
repo="${HELPER_SCRIPTS_REPO}"
anondate_get_subject="${repo}/usr/sbin/anondate-get"
[ -n "${repo}" ] || anondate_get_subject='/usr/sbin/anondate-get'

if [ ! -r "${anondate_get_subject}" ]; then
   printf '%s\n' "FATAL: anondate-get not readable at '${anondate_get_subject}'; set HELPER_SCRIPTS_REPO or install helper-scripts." >&2
   exit 1
fi
if ! type -P safe-rm >/dev/null 2>&1; then
   printf '%s\n' "FATAL: safe-rm not on PATH" >&2
   exit 1
fi

real_hs="${repo:-}/usr/libexec/helper-scripts"
[ -n "${repo}" ] || real_hs="/usr/libexec/helper-scripts"
if [ ! -r "${real_hs}/check_runtime.bsh" ]; then
   printf '%s\n' "FATAL: real check_runtime.bsh not readable at '${real_hs}'." >&2
   exit 1
fi

work_dir="$(mktemp --directory -- "${TMP}/anondate-get-in-range-test.XXXXXX")"
test_cleanup_handler() {
   safe-rm --recursive --force -- "${work_dir}" || true
}
trap test_cleanup_handler EXIT

test_failures=0
pass() { printf '%s\n' "PASS: $*"; }
fail() { printf '%s\n' "FAIL: $*" >&2; test_failures=$((test_failures + 1)); }

bin_dir="${work_dir}/bin"
mkdir -- "${bin_dir}"

## anondate stub: the clock IS within the consensus valid range
## (--current-time-in-valid-range exits 0).
cat >"${bin_dir}/anondate" <<'STUB'
#!/bin/bash
case "$1" in
   --show-middle-range) printf '%s\n' "${STUB_MIDDLE}" ;;
   --show-valid-after) printf '%s\n' "${STUB_VALID_AFTER}" ;;
   --show-valid-until) printf '%s\n' "${STUB_VALID_UNTIL}" ;;
   --current-time-in-valid-range) exit 0 ;;
   --has-consensus) exit 0 ;;
   *) exit 0 ;;
esac
STUB

## Middle range passes the floor, so the in-range "valid (A)" sub-branch runs --
## the exact path that used to exit 4.
cat >"${bin_dir}/minimum-time-check" <<'STUB'
#!/bin/bash
exit 0
STUB

## stdout = floor unixtime, stderr = floor human-readable (the value anondate-get
## must emit in the in-range case).
cat >"${bin_dir}/minimum-unixtime-show" <<'STUB'
#!/bin/bash
printf '%s\n' '1600000000'
printf '%s\n' '2020-09-13 12:26:40' >&2
STUB

cat >"${bin_dir}/whoami" <<'STUB'
#!/bin/bash
printf 'sdwdate\n'
STUB

chmod +x -- "${bin_dir}/anondate" "${bin_dir}/minimum-time-check" "${bin_dir}/minimum-unixtime-show" "${bin_dir}/whoami"

## Stub hs dir: network-querying tor_bootstrap_check.bsh is stubbed; the REAL
## check_runtime.bsh is provided (anondate-get sources was_executed from it).
hs_dir="${work_dir}/hs"
mkdir -p -- "${hs_dir}/usr/libexec/helper-scripts"
cat >"${hs_dir}/usr/libexec/helper-scripts/tor_bootstrap_check.bsh" <<'STUB'
check_tor_bootstrap_helper() { tor_bootstrap_percent=0; }
STUB
cp -- "${real_hs}/check_runtime.bsh" "${hs_dir}/usr/libexec/helper-scripts/check_runtime.bsh"

floor_human='2020-09-13 12:26:40'
STUB_MIDDLE='2025-06-01 12:30:00'
STUB_VALID_AFTER='2025-06-01 11:00:00'
STUB_VALID_UNTIL='2025-06-01 14:00:00'
export STUB_MIDDLE STUB_VALID_AFTER STUB_VALID_UNTIL

get_rc=0
get_out="$(PATH="${bin_dir}:${PATH}" HELPER_SCRIPTS_PATH="${hs_dir}" \
   bash "${anondate_get_subject}" 2>/dev/null)" || get_rc=$?

if [ "${get_out}" = "${floor_human}" ] && [ "${get_rc}" -eq 0 ]; then
   pass "in-range: anondate-get flowed through to the minimum-time floor (rc 0), not exit-4-empty"
elif [ "${get_out}" = "" ]; then
   fail "in-range: anondate-get emitted EMPTY stdout (rc ${get_rc}) -- exit-4 shortcut skips the floor and breaks anondate-set"
elif [ "${get_out}" = "${STUB_MIDDLE}" ]; then
   fail "in-range: anondate-get wrongly emitted the middle range '${STUB_MIDDLE}' (rc ${get_rc}) instead of the floor"
else
   fail "in-range: expected floor '${floor_human}' rc 0, got '${get_out}' rc ${get_rc}"
fi

if [ "${test_failures}" -ne 0 ]; then
   printf '%s\n' "FAILED: ${test_failures} assertion(s)." >&2
   exit 1
fi
printf '%s\n' "OK: anondate-get emits the minimum-time floor when the clock is already in-range."
