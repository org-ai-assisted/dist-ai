#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Helper of suspend_test.sh, runs as a unit inside of its container.
## Goes through suspend and resume with the real suspend-pre, suspend-post, units
## and rules, and checks which ruleset is loaded in between.
##
## Usage: suspend_cycle.sh gateway|workstation

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

role="$1"
# shellcheck source=../dist-ai-tests-common/harness.bash
source /usr/share/dist-ai-tests-common/harness.bash

marker_dir=/run/sdwdate-suspend
synced=/run/sdwdate/first_success

## Sorted: the tables are listed in the order in which they were created.
ruleset() {
  local table
  nft list tables | sort | while read -r table; do
    # shellcheck disable=SC2086  # e.g. 'table inet filter'
    nft --stateless list ${table}
  done
}

## The gate and the lockdown leave the nat rules in place: no packet gets past
## these chains.
filter_chains() {
  local chain
  for chain in input forward output; do
    nft --stateless list chain inet filter "${chain}"
  done
}
export -f ruleset filter_chains

## What LIST prints after COMMAND, in a network of its own.
## Usage: reference LIST COMMAND...
reference() {
  # shellcheck disable=SC2016
  unshare --net -- bash -o errexit -c 'list="$1"; shift; "$@" >&2; "${list}"' reference "$@"
}

loaded() {
  local chains
  chains="$(filter_chains)"
  if [ "$(ruleset)" = "${full}" ]; then
    printf '%s' full
  elif [ "${chains}" = "${gate}" ]; then
    printf '%s' gate
  elif [ "${chains}" = "${lockdown}" ]; then
    printf '%s' lockdown
  else
    printf '%s' unknown
  fi
}

## Wait until all jobs of systemd are done and RULESET is loaded.
## Usage: check_loaded RULESET NAME
check_loaded() {
  local tries
  for (( tries = 0; tries < 50; tries++ )); do
    if [ "$(loaded)" = "$1" ] && [ -z "$(systemctl list-jobs --no-legend whonix-firewall*)" ]; then
      break
    fi
    sleep 0.1
  done
  check_eq "$(loaded)" "$1" "${role}: $2: ruleset"
}

## For a ruleset that must not change: give a wrong change the time to happen.
check_still_loaded() {
  sleep 1
  check_loaded "$@"
}

## Usage: check_services SDWDATE TOR NAME
check_services() {
  check_eq "$(systemctl is-active sdwdate.service) $(systemctl is-active tor.service)" "$1 $2" \
    "${role}: $3: sdwdate and Tor"
}

exists() {
  if [ -e "$1" ]; then
    printf '%s' yes
  else
    printf '%s' no
  fi
}

run_ok() {
  local rc=0
  "$@" || rc="$?"
  check_eq "${rc}" 0 "${role}: ${1##*/} exits 0"
}

## What sdwdate does after it has set the clock.
sync_time() {
  touch -- "${synced}"
}

gate="$(reference filter_chains nft --file "/usr/libexec/whonix-firewall/timesync-gate-${role}.nft")"
full="$(reference ruleset "whonix-${role}-firewall")"
lockdown="$(reference filter_chains nft --file /usr/libexec/whonix-firewall/lockdown.nft)"

check_loaded gate "boot"
check_services active active "boot"
## systemd refuses a service that starts too often, unless its unit forbids that.
rc=0
for (( load = 0; load < 6; load++ )); do
  systemctl restart whonix-firewall.service || rc="$?"
done
check_eq "${rc}" 0 "${role}: six loads in a row"
sync_time
check_loaded full "first time sync"
## The same limit of the unit that lifts the gate would keep the network blocked.
## Not more: a later load would start the failed path unit again.
for (( load = 1; load < 6; load++ )); do
  safe-rm -- "${synced}"
  systemctl restart whonix-firewall.service
  for state in inactive active; do
    for (( try = 0; try < 100; try++ )); do
      if [ "$(systemctl is-active whonix-firewall-timesync.service)" = "${state}" ]; then
        break
      fi
      sleep 0.05
    done
    sync_time
  done
done
check_loaded full "six time syncs in a row"

## Twice: the unit that lifts the gate has to work again after each resume.
for cycle in 1 2; do
  name="suspend ${cycle}"
  run_ok /usr/libexec/sdwdate/suspend-pre
  check_loaded gate "${name}"
  check_services inactive inactive "${name}"
  check_eq "$(exists "${synced}")" no "${role}: ${name}: the time counts as not synced"
  check_eq "$(stat --format='%a %U %G' -- "${marker_dir}")" "700 root root" "${role}: ${name}: folder of the markers"

  name="resume ${cycle}"
  run_ok /usr/libexec/sdwdate/suspend-post
  ## leaprun starts sdwdate without waiting.
  check_still_loaded gate "${name}, before the time sync"
  check_services active active "${name}"
  check_eq "$(exists /run/sdwdate/clock_jump_do_once)" yes "${role}: ${name}: sdwdate is told to jump"
  check_eq "$(find "${marker_dir}" -type f)" "" "${role}: ${name}: no markers left"
  sync_time
  check_loaded full "${name}, after the time sync"
done

## The user has stopped sdwdate: nothing would ever lift the gate again.
systemctl stop sdwdate.service
run_ok /usr/libexec/sdwdate/suspend-pre
check_still_loaded full "suspend without sdwdate"
run_ok /usr/libexec/sdwdate/suspend-post
check_still_loaded full "resume without sdwdate"
check_services inactive active "resume without sdwdate"
systemctl start sdwdate.service

## The firewall fails to load on suspend: the lockdown has to outlast the time sync.
printf '%s\n' 'VPN_FIREWALL=1' > /etc/whonix_firewall.d/50_test.conf
rc=0
/usr/libexec/sdwdate/suspend-pre || rc="$?"
check_eq "$(( rc != 0 ))" 1 "${role}: suspend-pre reports that the firewall failed"
check_loaded lockdown "suspend with a broken configuration"
run_ok /usr/libexec/sdwdate/suspend-post
sync_time
check_still_loaded lockdown "resume with a broken configuration"
safe-rm -- /etc/whonix_firewall.d/50_test.conf
systemctl restart whonix-firewall.service
check_loaded full "repaired configuration"

## The default: the user has not enabled the gate.
systemctl disable --now whonix-firewall-timesync.path
run_ok /usr/libexec/sdwdate/suspend-pre
check_still_loaded full "suspend with the gate disabled"
check_services inactive inactive "suspend with the gate disabled"
run_ok /usr/libexec/sdwdate/suspend-post
check_still_loaded full "resume with the gate disabled"
check_services active active "resume with the gate disabled"

harness_summary
exit "$(harness_rc)"
