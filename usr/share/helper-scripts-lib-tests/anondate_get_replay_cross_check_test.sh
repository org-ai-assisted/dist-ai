#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Regression test for anondate-get's consensus-replay cross-check
## (cert_postdates_consensus).
##
## A Tor consensus is authority-signed (un-forgeable) but REPLAYABLE: an on-path
## attacker can serve an OLD genuinely-signed consensus so, under a behind clock,
## anondate-get would set the clock forward to the stale middle range. A LIVE Tor
## TLS link certificate cannot be replayed, so when its not-before post-dates the
## consensus valid-until the consensus is stale/replayed and its middle range must
## NOT be emitted -- anondate-get flows through to the certificate lifetime path
## instead. Honest fresh consensus (cert not-before <= now < valid-until) must
## still be emitted (no false reject), and absent any cert date the middle range
## must still be emitted (do not withhold a legitimate time).
##
## Drives the REAL anondate-get end to end (dist-ai convention: no copy, no
## function extraction). Its external collaborators are shadowed on PATH --
## 'anondate' (the Tor queries), 'minimum-time-check', 'minimum-unixtime-show',
## 'whoami' -- and the sourced, network-querying 'tor_bootstrap_check.bsh' is
## stubbed via HELPER_SCRIPTS_PATH. Each is a root/network action, which the
## dist-ai rules permit stubbing for unit-test isolation. No root, no network.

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
   subject="${HELPER_SCRIPTS_REPO}/usr/sbin/anondate-get"
else
   subject='/usr/sbin/anondate-get'
fi
if [ ! -r "${subject}" ]; then
   printf '%s\n' "FATAL: anondate-get not readable at '${subject}'; set HELPER_SCRIPTS_REPO or install helper-scripts." >&2
   exit 1
fi
if ! type -P safe-rm >/dev/null 2>&1; then
   printf '%s\n' "FATAL: safe-rm not on PATH" >&2
   exit 1
fi

work_dir="$(mktemp --directory -- "${TMP}/anondate-get-replay-test.XXXXXX")"

test_cleanup_handler() {
   ## Best-effort: a cleanup failure must not fire errexit in the trap and flip a
   ## passing case to a non-zero exit (the suite runner keys on the exit code).
   safe-rm --recursive --force -- "${work_dir}" || true
}
trap test_cleanup_handler EXIT

test_failures=0
pass() { printf '%s\n' "PASS: $*"; }
fail() { printf '%s\n' "FAIL: $*" >&2; test_failures=$((test_failures + 1)); }

## Shadow anondate-get's external collaborators. The 'anondate' stub answers each
## Tor query from STUB_* env; the others are deterministic so the consensus
## decision logic is what runs.
bin_dir="${work_dir}/bin"
mkdir -- "${bin_dir}"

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

## All candidate times in the scenarios are above the floor, so the real
## minimum-time gate is not what is under test here; keep it permissive.
cat >"${bin_dir}/minimum-time-check" <<'STUB'
#!/bin/bash
exit 0
STUB

## stdout = floor unixtime, stderr = human-readable: anondate-get captures each
## stream separately.
cat >"${bin_dir}/minimum-unixtime-show" <<'STUB'
#!/bin/bash
printf '%s\n' '1600000000'
printf '%s\n' '2020-09-13 12:26:40' >&2
STUB

## anondate-get requires root OR user 'sdwdate'; present as sdwdate so the test
## needs no privilege (anondate-get does not write under that folder).
cat >"${bin_dir}/whoami" <<'STUB'
#!/bin/bash
printf 'sdwdate\n'
STUB

chmod +x -- "${bin_dir}/anondate" "${bin_dir}/minimum-time-check" "${bin_dir}/minimum-unixtime-show" "${bin_dir}/whoami"

## Stub the sourced tor_bootstrap_check.bsh (its check queries Tor). A non-100
## percent makes anondate-get skip the circuit-established path and run the
## consensus logic the test targets.
hs_dir="${work_dir}/hs"
mkdir -p -- "${hs_dir}/usr/libexec/helper-scripts"
cat >"${hs_dir}/usr/libexec/helper-scripts/tor_bootstrap_check.bsh" <<'STUB'
check_tor_bootstrap_helper() { tor_bootstrap_percent=0; }
STUB

## Scenario inputs; reset before each case so nounset never trips in the stub.
reset_stubs() {
   STUB_MIDDLE=''
   STUB_VALID_AFTER=''
   STUB_VALID_UNTIL=''
   STUB_IN_RANGE='1'
   STUB_CERT_LIFETIME_VALID='1'
   STUB_CERT_AFTER=''
}

run_get() {
   export STUB_MIDDLE STUB_VALID_AFTER STUB_VALID_UNTIL STUB_IN_RANGE \
      STUB_CERT_LIFETIME_VALID STUB_CERT_AFTER
   run_rc=0
   run_stdout="$(PATH="${bin_dir}:${PATH}" HELPER_SCRIPTS_PATH="${hs_dir}" \
      bash "${subject}" 2>/dev/null)" || run_rc=$?
}

## Case 1: fresh consensus, clock not in range, a live cert whose not-before is
## BEFORE valid-until. The cross-check must NOT reject -- the middle range is
## emitted (exit 0). Guards against a false reject that would withhold a
## legitimate bootstrap time.
reset_stubs
STUB_MIDDLE='2025-06-01 12:30:00'
STUB_VALID_AFTER='2025-06-01 11:00:00'
STUB_VALID_UNTIL='2025-06-01 14:00:00'
STUB_CERT_AFTER='2025-05-15 00:00:00'
run_get
if [ "${run_stdout}" = '2025-06-01 12:30:00' ] && [ "${run_rc}" -eq 0 ]; then
   pass "fresh consensus: middle range emitted, not falsely rejected (rc 0)"
else
   fail "fresh consensus: expected middle '2025-06-01 12:30:00' rc 0, got '${run_stdout}' rc ${run_rc}"
fi

## Case 2 (the canary): REPLAYED stale consensus -- valid-until long past, but a
## live cert's not-before is fresh (post-dates valid-until). The cross-check must
## reject the stale middle range and flow through to the certificate lifetime
## path, which emits the (fresh) cert date at exit 2. Pre-cross-check code emits
## the stale middle range at exit 0 -- so this FAILS against the old anondate-get.
reset_stubs
STUB_MIDDLE='2024-01-01 01:30:00'
STUB_VALID_AFTER='2024-01-01 00:00:00'
STUB_VALID_UNTIL='2024-01-01 03:00:00'
STUB_CERT_AFTER='2025-05-15 00:00:00'
run_get
if [ "${run_stdout}" = '2024-01-01 01:30:00' ]; then
   fail "replayed consensus: stale middle range was emitted (cross-check did not fire) -- got rc ${run_rc}"
elif [ "${run_stdout}" = '2025-05-15 00:00:00' ] && [ "${run_rc}" -eq 2 ]; then
   pass "replayed consensus: stale middle rejected, fell through to cert lifetime (rc 2)"
else
   fail "replayed consensus: expected cert date '2025-05-15 00:00:00' rc 2, got '${run_stdout}' rc ${run_rc}"
fi

## Case 3: no live cert date available (Tor logged no certificate lifetime). The
## cross-check cannot run and must NOT reject -- the middle range is still
## emitted. Guards against over-rejection when there is nothing to cross-check.
reset_stubs
STUB_MIDDLE='2025-06-01 12:30:00'
STUB_VALID_AFTER='2025-06-01 11:00:00'
STUB_VALID_UNTIL='2025-06-01 14:00:00'
STUB_CERT_AFTER=''
run_get
if [ "${run_stdout}" = '2025-06-01 12:30:00' ] && [ "${run_rc}" -eq 0 ]; then
   pass "no cert date: middle range emitted, cross-check did not over-reject (rc 0)"
else
   fail "no cert date: expected middle '2025-06-01 12:30:00' rc 0, got '${run_stdout}' rc ${run_rc}"
fi

if [ "${test_failures}" -ne 0 ]; then
   printf '%s\n' "FAILED: ${test_failures} assertion(s)." >&2
   exit 1
fi
printf '%s\n' "OK: anondate-get rejects a replayed consensus post-dated by a live cert, without false rejects."
