#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003 - 3-space indent matches the helper-scripts-lib-tests siblings.

## Regression canary for the REMOVAL of anondate's Tor-log certificate-lifetime
## path (and the cert_postdates_consensus cross-check that depended on it).
##
## The Tor-log "certificate lifetime runs from <not-before>" date is
## attacker-influenceable: an on-path MITM of a directory-authority dial (WARN,
## lands in the shipped `Log notice` /run/tor/log sink), or any peer under a
## non-default `Log info`, can make Tor log a far-FUTURE cert not-before. The old
## code adopted it as a forward clock jump (directly, and via the cross-check that
## false-rejected an honest consensus first). The new contract: anondate never
## derives a clock from the Tor log; a stale/replayed consensus is bounded by
## consensus-only emission + anondate-set's forward-only + minimum-time floor +
## sdwdate's precise correction.
##
## This canary FAILS on the pre-drop tree (which emits the future cert date at
## exit 2) and PASSES on the patched tree (which never emits a cert date).
##
## Drives the REAL anondate / anondate-get from the checkout (dist-ai convention:
## no copy, no function extraction). External collaborators are shadowed on PATH;
## the network-querying tor_bootstrap_check.bsh is stubbed via HELPER_SCRIPTS_PATH.
## No root, no network.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

[ -v TMP ] || TMP=/tmp
[ -v HELPER_SCRIPTS_REPO ] || HELPER_SCRIPTS_REPO=""
if [ -n "${HELPER_SCRIPTS_REPO}" ]; then
   repo="${HELPER_SCRIPTS_REPO}"
else
   repo=""
fi
anondate_subject="${repo}/usr/sbin/anondate"
anondate_get_subject="${repo}/usr/sbin/anondate-get"
[ -n "${repo}" ] || { anondate_subject='/usr/sbin/anondate'; anondate_get_subject='/usr/sbin/anondate-get'; }

for s in "${anondate_subject}" "${anondate_get_subject}"; do
   if [ ! -r "${s}" ]; then
      printf '%s\n' "FATAL: subject not readable at '${s}'; set HELPER_SCRIPTS_REPO or install helper-scripts." >&2
      exit 1
   fi
done
if ! type -P safe-rm >/dev/null 2>&1; then
   printf '%s\n' "FATAL: safe-rm not on PATH" >&2
   exit 1
fi

## check_runtime.bsh (provides was_executed) is sourced by the patched subjects
## from HELPER_SCRIPTS_PATH; it must be the REAL one.
real_hs="${repo:-}/usr/libexec/helper-scripts"
[ -n "${repo}" ] || real_hs="/usr/libexec/helper-scripts"
if [ ! -r "${real_hs}/check_runtime.bsh" ]; then
   printf '%s\n' "FATAL: real check_runtime.bsh not readable at '${real_hs}'." >&2
   exit 1
fi
if [ ! -r "${real_hs}/strings.bsh" ]; then
   printf '%s\n' "FATAL: real strings.bsh not readable at '${real_hs}'." >&2
   exit 1
fi

work_dir="$(mktemp --directory -- "${TMP}/anondate-cert-removed-test.XXXXXX")"
test_cleanup_handler() {
   safe-rm --recursive --force -- "${work_dir}" || true
}
trap test_cleanup_handler EXIT

test_failures=0
pass() { printf '%s\n' "PASS: $*"; }
fail() { printf '%s\n' "FAIL: $*" >&2; test_failures=$((test_failures + 1)); }

bin_dir="${work_dir}/bin"
mkdir -- "${bin_dir}"

## anondate stub for the anondate-get end-to-end case. It also answers the cert
## queries, so the canary covers both outcomes: the patched anondate-get never
## calls them, while a regressed tree that reaches the cert path emits a cert date
## and fails here.
cat >"${bin_dir}/anondate" <<'STUB'
#!/bin/bash
case "$1" in
   --show-middle-range) printf '%s\n' "${STUB_MIDDLE}" ;;
   --show-valid-after) printf '%s\n' "${STUB_VALID_AFTER}" ;;
   --show-valid-until) printf '%s\n' "${STUB_VALID_UNTIL}" ;;
   --current-time-in-valid-range) exit "${STUB_IN_RANGE}" ;;
   --tor-cert-lifetime-valid) exit "${STUB_CERT_LIFETIME_VALID}" ;;
   --tor-cert-valid-after)
      if [ -n "${STUB_CERT_AFTER}" ]; then
         printf '%s\n' "${STUB_CERT_AFTER}"
      else
         exit 3
      fi
      ;;
   --has-consensus) exit 0 ;;
   *) exit 0 ;;
esac
STUB

cat >"${bin_dir}/minimum-time-check" <<'STUB'
#!/bin/bash
exit 0
STUB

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

## Stub hs dir: the network-querying tor_bootstrap_check.bsh is stubbed; the REAL
## check_runtime.bsh is provided (the patched anondate-get sources was_executed).
hs_dir="${work_dir}/hs"
mkdir -p -- "${hs_dir}/usr/libexec/helper-scripts"
cat >"${hs_dir}/usr/libexec/helper-scripts/tor_bootstrap_check.bsh" <<'STUB'
check_tor_bootstrap_helper() { tor_bootstrap_percent=0; }
STUB
cp -- "${real_hs}/check_runtime.bsh" "${hs_dir}/usr/libexec/helper-scripts/check_runtime.bsh"
cp -- "${real_hs}/strings.bsh" "${hs_dir}/usr/libexec/helper-scripts/strings.bsh"

#####################################################################
## Case 1 (anondate): the cert-lifetime query options are REMOVED.
## A crafted Tor log carrying an attacker far-future not-before must NOT yield a
## date. Pre-drop: the option is accepted and the future date is printed.
## Post-drop: the option is unknown -> exit 111, no date.
#####################################################################
craft_log="${work_dir}/tor.log"
cat >"${craft_log}" <<'LOG'
Nov 28 12:00:01.000 [info] Certificate not yet valid. Either their clock is set wrong, or your clock is wrong.
Nov 28 12:00:01.000 [info] (certificate lifetime runs from Jan  1 00:00:00 2035 GMT through Jan  1 00:00:00 2036 GMT. Your time is Nov 28 12:00:00 2026 UTC.)
LOG

for opt in --tor-cert-valid-after --tor-cert-lifetime-valid; do
   rc=0
   out="$(PATH="${bin_dir}:${PATH}" HELPER_SCRIPTS_PATH="${repo:-}" \
      TOR_LOG="cat ${craft_log}" \
      bash "${anondate_subject}" "${opt}" 2>/dev/null)" || rc=$?
   if grep --quiet '2035' <<< "${out}"; then
      fail "anondate ${opt}: emitted the attacker future date '2035' (cert path still present)"
   elif [ "${rc}" -eq 111 ]; then
      pass "anondate ${opt}: rejected as unknown option (rc 111), cert path removed"
   else
      fail "anondate ${opt}: expected rc 111 and no date, got rc ${rc} out '${out}'"
   fi
done

#####################################################################
## Case 2 (anondate-get): a REPLAYED stale consensus plus a live FUTURE cert.
## Pre-drop: cross-check rejects the stale middle, flows through to the cert path,
## emits the FUTURE cert date at exit 2 (the attack / removed behavior).
## Post-drop: no cross-check, no cert path -> emits the consensus middle range at
## exit 0, NEVER the future cert date. (A past middle is bounded by anondate-set's
## forward-only + floor + sdwdate.)
#####################################################################
STUB_MIDDLE='2024-06-01 12:30:00'
STUB_VALID_AFTER='2024-06-01 11:00:00'
STUB_VALID_UNTIL='2024-06-01 14:00:00'
STUB_IN_RANGE='1'
STUB_CERT_LIFETIME_VALID='1'
STUB_CERT_AFTER='2035-01-01 00:00:00'
export STUB_MIDDLE STUB_VALID_AFTER STUB_VALID_UNTIL STUB_IN_RANGE \
   STUB_CERT_LIFETIME_VALID STUB_CERT_AFTER

get_rc=0
get_out="$(PATH="${bin_dir}:${PATH}" HELPER_SCRIPTS_PATH="${hs_dir}" \
   bash "${anondate_get_subject}" 2>/dev/null)" || get_rc=$?

if [ "${get_out}" = "${STUB_CERT_AFTER}" ] || [ "${get_rc}" -eq 2 ]; then
   fail "anondate-get: emitted a Tor-log cert date ('${get_out}' rc ${get_rc}) -- cert path/cross-check still present"
elif [ "${get_out}" = "${STUB_MIDDLE}" ] && [ "${get_rc}" -eq 0 ]; then
   pass "anondate-get: emitted the consensus middle range (rc 0), never a cert date"
else
   fail "anondate-get: expected middle '${STUB_MIDDLE}' rc 0, got '${get_out}' rc ${get_rc}"
fi

#####################################################################
## Case 3 (anondate-get, IN-RANGE): clock within the consensus window, with the
## Tor log reporting the cert lifetime INVALID and a future not-before. Pre-drop
## the in-range path fell through to the cert block and ADOPTED that future date
## (exit 2); the later exit-4 shortcut left stdout empty. Post-drop the in-range
## path flows to the build-date minimum-time floor (exit 0), never a cert date.
## Guards the in-range path that Case 2's not-in-range input does not exercise.
#####################################################################
STUB_IN_RANGE='0'
export STUB_IN_RANGE

get_in_range_rc=0
get_in_range_out="$(PATH="${bin_dir}:${PATH}" HELPER_SCRIPTS_PATH="${hs_dir}" \
   bash "${anondate_get_subject}" 2>/dev/null)" || get_in_range_rc=$?

if [ "${get_in_range_out}" = "${STUB_CERT_AFTER}" ] || [ "${get_in_range_rc}" -eq 2 ]; then
   fail "anondate-get in-range: adopted the Tor-log cert date ('${get_in_range_out}' rc ${get_in_range_rc}) -- cert block still present on the in-range path"
elif [ "${get_in_range_rc}" -eq 0 ]; then
   pass "anondate-get in-range: no cert date adopted, flows to the floor (rc 0)"
else
   fail "anondate-get in-range: expected rc 0 and no cert date, got '${get_in_range_out}' rc ${get_in_range_rc}"
fi

if [ "${test_failures}" -ne 0 ]; then
   printf '%s\n' "FAILED: ${test_failures} assertion(s)." >&2
   exit 1
fi
printf '%s\n' "OK: anondate no longer derives a clock from the attacker-influenceable Tor log."
