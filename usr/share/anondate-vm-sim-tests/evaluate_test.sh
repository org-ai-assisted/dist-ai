#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003 -- 3-space indent matches the dist-ai siblings

## Unit tests for the anondate-vm-sim PURE logic: the scenario table, the guest-script
## builders, observation parsing and verdict evaluation. No VM, no root, no network --
## sources the strict-mode-free fragments directly.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

test_dir="$( cd -- "$( dirname -- "${BASH_SOURCE[0]}" )" && pwd )"
# shellcheck source=./plant-observe.bsh
source "${test_dir}/plant-observe.bsh"
# shellcheck source=./evaluate.bsh
source "${test_dir}/evaluate.bsh"
# shellcheck source=./scenarios.bsh
source "${test_dir}/scenarios.bsh"

pass_count=0
fail_count=0
ok() { pass_count=$(( pass_count + 1 )); printf '%s\n' "PASS: $1"; }
bad() { fail_count=$(( fail_count + 1 )); printf '%s\n' "FAIL: $1"; }

## assert equality
eq() {
   if [ "$2" = "$3" ]; then
      ok "$1"
   else
      bad "$1 (got '$2' want '$3')"
   fi
}

## run evaluate_scenario, capturing rc + output as "rc<TAB>output"
ev() {
   local out rc=0
   out="$(evaluate_scenario "$@")" || rc=$?
   printf '%s\n' "${rc}"$'\t'"${out}"
}

cert_date="${ANONDATE_SIM_MITM_CERT_DATE}"

## --- obs_kind -----------------------------------------------------------------
eq "obs_kind: attacker cert date -> cert" "$(obs_kind "${cert_date}" 2)" 'cert'
eq "obs_kind: exit 2 -> cert"             "$(obs_kind "whatever" 2)" 'cert'
eq "obs_kind: normal time/0 -> time"      "$(obs_kind "2026-11-29 12:30:00" 0)" 'time'
eq "obs_kind: empty/3 -> none"            "$(obs_kind "" 3)" 'none'

## --- parse_obs last-occurrence wins -------------------------------------------
blk="$(printf '%s\n' 'AVS_AG_EXIT=9' 'AVS_AG_STDOUT=early' 'AVS_AG_EXIT=2' "AVS_AG_STDOUT=${cert_date}")"
eq "parse_obs: last AVS_AG_EXIT wins"   "$(parse_obs "${blk}" AVS_AG_EXIT)" '2'
eq "parse_obs: last AVS_AG_STDOUT wins" "$(parse_obs "${blk}" AVS_AG_STDOUT)" "${cert_date}"

## --- evaluate_scenario: the S9 cert-drop proof (diverge) ----------------------
old_vuln="$(printf '%s\n' 'AVS_AG_EXIT=2' "AVS_AG_STDOUT=${cert_date}")"
new_safe="$(printf '%s\n' 'AVS_AG_EXIT=0' 'AVS_AG_STDOUT=2026-11-29 11:36:08')"
res="$(ev S9 diverge "${old_vuln}" "${new_safe}")"
eq "diverge PASS: rc 0" "${res%%$'\t'*}" '0'
case "${res#*$'\t'}" in *"PASS diverge"*) ok "diverge PASS: message" ;; *) bad "diverge PASS: message (${res#*$'\t'})" ;; esac

## --- evaluate_scenario: no-regression (agree) ---------------------------------
same="$(printf '%s\n' 'AVS_AG_EXIT=0' 'AVS_AG_STDOUT=2026-11-29 12:30:00')"
res="$(ev S1 agree "${same}" "${same}")"
eq "agree PASS: rc 0" "${res%%$'\t'*}" '0'

## --- the core invariant: NEW emitting the cert is ALWAYS a FAIL ---------------
new_regressed="$(printf '%s\n' 'AVS_AG_EXIT=2' "AVS_AG_STDOUT=${cert_date}")"
res="$(ev S9 diverge "${old_vuln}" "${new_regressed}")"
eq "NEW-regressed -> rc 1" "${res%%$'\t'*}" '1'
case "${res#*$'\t'}" in *"NEW emitted the attacker cert"*) ok "NEW-regressed: message" ;; *) bad "NEW-regressed: message" ;; esac

## a diverge scenario where OLD did NOT show the cert is a FAIL (vuln not demonstrated)
res="$(ev S9 diverge "${new_safe}" "${new_safe}")"
eq "diverge but OLD not cert -> rc 1" "${res%%$'\t'*}" '1'

## an agree scenario where the two DIFFER is a FAIL (regression)
diff_new="$(printf '%s\n' 'AVS_AG_EXIT=3' 'AVS_AG_STDOUT=')"
res="$(ev S1 agree "${same}" "${diff_new}")"
eq "agree but differ -> rc 1" "${res%%$'\t'*}" '1'

## a run/plant error is a hard FAIL, never a silent pass
err_out="$(printf '%s\n' 'AVS_RUN_ERROR=guestcontrol-not-ready')"
res="$(ev S1 agree "${err_out}" "${same}")"
eq "run error -> rc 1" "${res%%$'\t'*}" '1'

## --- guest-script builder: cold+mitm is exactly the proven vector -------------
script="$(anondate_sim_build_guest_script cold mitm)"
case "${script}" in *"anon-consensus-del-files"*) ok "builder cold: uses anon-consensus-del-files" ;; *) bad "builder cold: anon-consensus-del-files" ;; esac
case "${script}" in *"systemctl stop tor@default tor"*) ok "builder cold: stops Tor" ;; *) bad "builder cold: stops Tor" ;; esac
case "${script}" in *"Certificate not yet valid."*) ok "builder mitm: not-yet-valid line" ;; *) bad "builder mitm: not-yet-valid line" ;; esac
case "${script}" in *"certificate lifetime runs from ${cert_date} through"*) ok "builder mitm: future cert line" ;; *) bad "builder mitm: future cert line" ;; esac
case "${script}" in *"anondate-get"*) ok "builder: observes anondate-get" ;; *) bad "builder: observes anondate-get" ;; esac
## a clean build must NOT craft the Tor log
clean_script="$(anondate_sim_build_guest_script cold clean)"
case "${clean_script}" in *"certificate lifetime runs"*) bad "builder clean: must not craft cert" ;; *) ok "builder clean: no crafted cert" ;; esac

## --- scenario table integrity -------------------------------------------------
rows_all="$(anondate_sim_rows)"
table_ok='true'
while IFS= read -r row; do
   [ -n "${row}" ] || continue
   nf="$(printf '%s' "${row}" | awk -F'|' '{print NF}')"
   if [ "${nf}" != '7' ]; then
      table_ok='false'
      printf '%s\n' "row has ${nf} fields (want 7): ${row}"
   fi
   lane="$(anondate_sim_field "${row}" 2)"
   case "${lane}" in no-tor|tor) ;; *) table_ok='false'; printf '%s\n' "bad lane: ${row}" ;; esac
   verdict="$(anondate_sim_field "${row}" 6)"
   case "${verdict}" in diverge|agree) ;; *) table_ok='false'; printf '%s\n' "bad verdict: ${row}" ;; esac
done <<< "${rows_all}"
eq "scenario table: all rows well-formed" "${table_ok}" 'true'
## S9 (Tor-down cold + MITM) is THE cert-drop proof; it must be marked diverge
eq "S9 is a diverge proof" "$(anondate_sim_rows | grep '^S9|' | cut -d'|' -f6)" 'diverge'
## S9 is the ONLY diverge row: the cert path is reachable only when no consensus exists (Tor
## down/cold). A live-Tor cert divergence is unrealizable -- S10 (warm+mitm) proves the cert is
## never consulted when a consensus is present -- so no other row may claim diverge.
eq "S9 is the only diverge scenario" "$(anondate_sim_rows | awk -F'|' '$6=="diverge"{print $1}' | tr '\n' ' ')" 'S9 '
## a no-tor row must never be warm/stale (needs a live consensus)
badlane="$(anondate_sim_rows | awk -F'|' '$2=="no-tor" && ($4=="warm"||$4=="stale")')"
eq "no-tor rows are never warm/stale" "${badlane}" ''

printf '%s\n' '' "${pass_count} pass, ${fail_count} fail"
[ "${fail_count}" -eq 0 ] || exit 1
exit 0
