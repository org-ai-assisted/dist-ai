#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## What the time sync gates let through, for sdwdate, Tor and any other user, in a
## network namespace. The host firewall is not touched.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

script_dir="$(dirname -- "$(readlink --canonicalize -- "$0")")"
# shellcheck source=./firewall_lib.bash
source "${script_dir}/firewall_lib.bash"
# shellcheck source=../dist-ai-tests-common/harness.bash
source "${script_dir}/../dist-ai-tests-common/harness.bash"

## Before a possible sudo: an absent package is a skip.
firewall_require_subject \
  /usr/libexec/whonix-firewall/timesync-gate-gateway.nft \
  /usr/libexec/whonix-firewall/timesync-gate-workstation.nft
firewall_need_userns "$@"

work_dir="$(mktemp --directory)"
# shellcheck disable=SC2317  # invoked by the EXIT trap
cleanup() {
  safe-rm --recursive --force -- "${work_dir}"
}
trap cleanup EXIT

## Root of the user namespace may not read a private checkout, hence the copies.
cp -- "${script_dir}"/{ruleset_netns.sh,probe_gate.py} "${work_dir}/"

## The user namespace has no user but root, so root plays the part of USER.
## Usage: start ROLE USER
declare -A pids=()
start() {
  local role="$1" user="$2" name="$1-$2" sdwdate=107 tor=101 root=102 own=10 peer=11
  if [ "${role}" = "workstation" ]; then
    own=11
    peer=10
  fi
  case "${user}" in
    sdwdate)
      sdwdate=0
      ;;
    tor)
      tor=0
      ;;
    root)
      root=0
      ;;
  esac
  sed --expression="s/skuid \"sdwdate\"/skuid ${sdwdate}/" --expression="s/skuid \"debian-tor\"/skuid ${tor}/" \
    --expression="s/skuid \"root\"/skuid ${root}/" \
    -- "${firewall_repo}/usr/libexec/whonix-firewall/timesync-gate-${role}.nft" > "${work_dir}/${name}.nft"
  timeout --kill-after=5 60 unshare --user --map-root-user --net --mount -- \
    bash "${work_dir}/ruleset_netns.sh" none "${own}" "${peer}" \
    python3 -Bsu "${work_dir}/probe_gate.py" "${work_dir}/${name}.nft" "${own}" "${peer}" \
    > "${work_dir}/${name}.verdicts" 2> "${work_dir}/${name}.log" &
  pids["${name}"]="$!"
}

## Every result KIND of NAME that is VERDICT, as ports, the same for IPv4 and IPv6.
## Usage: check_ports NAME KIND VERDICT PORTS
check_ports() {
  local name="$1" kind="$2" verdict="$3" ports="$4" version
  for version in IPv4 IPv6; do
    check_eq "$(awk -v kind="${kind}" -v version="${version}" -v verdict="${verdict}" \
      '$1 == kind && $2 == version && $4 == verdict { print $3 }' "${work_dir}/${name}.verdicts" \
      | paste --serial --delimiters=' ')" "${ports}" "${name}: ${kind} ${version}: ${verdict} ports"
  done
}

## The same for everyone.
## Usage: check_common NAME
check_common() {
  local name="$1" rc=0
  wait "${pids["${name}"]}" || rc="$?"
  check_eq "${rc}" 0 "${name}: the probe ran"
  if [ "${rc}" -ne 0 ]; then
    cat -- "${work_dir}/${name}.log" >&2
  fi
  check_eq "$(wc --lines < "${work_dir}/${name}.verdicts")" 87 "${name}: all probes ran"
  check_ports "${name}" incoming open ""
  check_ports "${name}" local timeout ""
  check_ports "${name}" own timeout ""
  check_eq "$(grep -- '^source-port' "${work_dir}/${name}.verdicts" || true)" "source-port refused" \
    "${name}: a program that uses a port of Tor as its source port gets answers"
  check_eq "$(grep -- '^established from-peer' "${work_dir}/${name}.verdicts" || true)" "established from-peer blocked" \
    "${name}: an existing incoming connection stops"
}

## Every user that start() knows, on both: a rule for one that is left out goes unnoticed.
for user in program sdwdate root tor; do
  start gateway "${user}"
  start workstation "${user}"
done

for name in gateway-program gateway-sdwdate gateway-root; do
  check_common "${name}"
  socks="9108"
  open="8080 9051"
  refused="5300 5400 9040 9041 9050 9100 9108 9150 9229"
  if [ "${name}" = "gateway-sdwdate" ]; then
    open="8080 9051 ${socks}"
    refused="5300 5400 9040 9041 9050 9100 9150 9229"
  fi
  for kind in local own; do
    check_ports "${name}" "${kind}" open "${open}"
    check_ports "${name}" "${kind}" refused "${refused}"
  done
  check_ports "${name}" udp-local open "7777"
  check_ports "${name}" peer open ""
  check_ports "${name}" private open ""
  check_ports "${name}" public open ""
  check_ports "${name}" udp-peer open ""
done

check_common gateway-tor
check_ports gateway-tor peer open "80 9050 9051 9108"
check_ports gateway-tor private open "80 9050 9051 9108"
check_ports gateway-tor public open "80 9050 9051 9108"

for name in workstation-program workstation-tor workstation-sdwdate workstation-root; do
  check_common "${name}"
  case "${name}" in
    workstation-program | workstation-tor)
      open=""
      ;;
    workstation-sdwdate)
      open="9051 9108"
      ;;
    workstation-root)
      open="9051"
      ;;
  esac
  check_ports "${name}" local open "5300 5400 8080 9040 9041 9050 9051 9100 9108 9150 9229"
  check_ports "${name}" peer open "${open}"
  check_ports "${name}" private open "${open}"
  check_ports "${name}" public open "${open}"
  check_ports "${name}" udp-peer open ""
done

for name in gateway-{program,sdwdate,root} workstation-{program,sdwdate,root,tor}; do
  check_eq "$(grep -- '^established to-peer' "${work_dir}/${name}.verdicts" || true)" "established to-peer blocked" \
    "${name}: an existing outgoing connection stops"
done

harness_summary
exit "$(harness_rc)"
