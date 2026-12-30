#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Every generated ruleset, loaded into a network namespace and fed with packets:
## - fragments get the verdict of the packet they belong to, or are dropped
## - IPv4 and IPv6 packets get the same verdict
## - neighbor discovery works
## The host firewall is not touched. The leak suite covers forwarded packets.
##
## A fragment that is not the first one has no ports. The rulesets have no rule
## against IPv6 fragments because conntrack reassembles them before the filter
## chains (priority 0) run:
## "NF_IP6_PRI_CONNTRACK_DEFRAG = -400,"
## -- https://github.com/gregkh/linux/blob/fd7cfd39c88596fec816639ad83cbf3e9d316372/include/uapi/linux/netfilter_ipv6.h#L37
## Some malformed first fragments pass unassembled (verified by this test).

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

firewall_need_userns "$@"

work_dir="$(mktemp --directory)"
# shellcheck disable=SC2317  # invoked by the EXIT trap
cleanup() {
  safe-rm --recursive --force -- "${work_dir}"
}
trap cleanup EXIT

"${script_dir}/generate_rulesets.sh" "${work_dir}"

## The user namespace is for root, too: root in a container may lack CAP_NET_ADMIN.
namespaces=( --user --map-root-user --net --mount )
## It denies root a private checkout owned by another user, hence the copies.
cp -- "${script_dir}/ruleset_netns.sh" "${script_dir}/packet_verdicts.sh" "${script_dir}/send_packets.py" "${work_dir}/"

names=( none )
for ruleset in "${work_dir}"/*.nft; do
  names+=( "$(basename -- "${ruleset}" .nft)" )
done

declare -A pids
for name in "${names[@]}"; do
  ruleset="${work_dir}/${name}.nft"
  if [ "${name}" = "none" ]; then
    ruleset=none
  fi
  ## Through the interpreter: the temporary directory may be mounted noexec.
  timeout --kill-after=5 120 unshare "${namespaces[@]}" -- \
    bash "${work_dir}/ruleset_netns.sh" "${ruleset}" 10 11 bash "${work_dir}/packet_verdicts.sh" \
    > "${work_dir}/${name}.verdicts" 2> "${work_dir}/${name}.log" &
  pids["${name}"]="$!"
done

declare -A sent nonfirst accepted discovery

## Fills the arrays with the verdicts of ruleset $1.
load() {
  local name="$1" rc=0 direction protocol case sent_count nonfirst_count accepted_count key
  sent=()
  nonfirst=()
  accepted=()
  wait "${pids["${name}"]}" || rc="$?"
  if [ "${rc}" -ne 0 ]; then
    fail "${name}: packet_verdicts.sh exited ${rc}"
    cat -- "${work_dir}/${name}.log" >&2
    return 1
  fi
  while read -r direction protocol case sent_count nonfirst_count accepted_count; do
    if [ "${direction}" = "neighbor-discovery" ]; then
      discovery["${name} ${protocol}"]="${case}"
      continue
    fi
    key="${direction} ${protocol} ${case}"
    sent["${key}"]="${sent_count}"
    nonfirst["${key}"]="${nonfirst_count}"
    accepted["${key}"]="${accepted_count}"
  done < "${work_dir}/${name}.verdicts"
}

## Without a ruleset there is no conntrack: the fragments must be seen, or the
## checks below prove nothing.
if load none; then
  for key in "input udp v6-pair" "input tcp v6-lone-last" "output udp v4-pair" "output udp v6-pair"; do
    check_eq "${nonfirst["${key}"]}" 1 "no ruleset: ${key}: the later fragment arrives unassembled"
  done
fi

accepted_total=0
for name in "${names[@]:1}"; do
  if ! load "${name}"; then
    continue
  fi
  check_eq "${#sent[@]}" 44 "${name}: all cases ran"
  for label in by-peer by-machine; do
    check_eq "${discovery["${name} ${label}"]}" works "${name}: neighbor discovery ${label}"
  done

  wrong=()
  for key in "${!sent[@]}"; do
    read -r direction protocol case <<< "${key}"
    whole="${direction} ${protocol} ${case%%-*}-whole"
    expected_sent=1
    expected_accepted="${accepted["${whole}"]}"
    case "${case}" in
      *-pair | *-pair-nodefrag)
        expected_sent=2
        ;;
    esac
    case "${case}" in
      *-lone-last* | *-nodefrag | *-truncated-first)
        expected_accepted=0
        ;;
    esac
    if [ "${sent["${key}"]} ${nonfirst["${key}"]} ${accepted["${key}"]}" != "${expected_sent} 0 ${expected_accepted}" ]; then
      wrong+=( "${key}: sent ${sent["${key}"]}, accepted ${accepted["${key}"]} and ${nonfirst["${key}"]} without ports; expected ${expected_sent}, ${expected_accepted}, 0" )
    fi
    accepted_total=$(( accepted_total + accepted["${key}"] ))
  done
  if [ "${#wrong[@]}" = "0" ]; then
    pass "${name}: fragments get the verdict of the whole packet, or are dropped"
  else
    fail "${name}: fragments"
    printf '%s\n' "${wrong[@]}" >&2
  fi

  for flow in "input udp" "input tcp" "output udp" "output tcp"; do
    check_eq "${accepted["${flow} v6-whole"]}" "${accepted["${flow} v4-whole"]}" "${name}: ${flow}: IPv6 verdict is the IPv4 verdict"
  done
done

if [ "${accepted_total}" -gt 0 ]; then
  pass "some rulesets accept packets of the test"
else
  fail "no ruleset accepts any packet of the test"
fi

harness_summary
exit "$(harness_rc)"
