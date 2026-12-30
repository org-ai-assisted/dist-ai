#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## No packet gets through while one ruleset replaces another.
##
## One nft transaction is not enough for that. The kernel applies the 'policy drop'
## of a new chain only after the new rules are in use. Until then the policy is
## 'accept', so a chain needs a final rule that drops or rejects.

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
  /usr/libexec/whonix-firewall/firewall-common \
  /usr/libexec/whonix-firewall/lockdown.nft
firewall_check_lockdown
firewall_need_userns "$@"

work_dir="$(mktemp --directory)"
# shellcheck disable=SC2317  # invoked by the EXIT trap
cleanup() {
  safe-rm --recursive --force -- "${work_dir}"
}
trap cleanup EXIT

"${script_dir}/generate_rulesets.sh" "${work_dir}"
## Root of the user namespace may not read a private checkout, hence the copies.
cp -- "${script_dir}"/{ruleset_netns.sh,swap_rulesets.py} \
  "${firewall_repo}/usr/libexec/whonix-firewall/lockdown.nft" "${work_dir}/"
printf '%s\n' 'add table inet filter' 'delete table inet filter' > "${work_dir}/empty.nft"

## Usage: check_swap EXPECTED RULESET...
check_swap() {
  local expected="$1" name result rc=0
  shift
  local rulesets=()
  for name in "$@"; do
    rulesets+=( "${work_dir}/${name}.nft" )
  done
  result="$(timeout --kill-after=5 60 unshare --user --map-root-user --net --mount -- \
    bash "${work_dir}/ruleset_netns.sh" none 10 11 \
    python3 -Bsu "${work_dir}/swap_rulesets.py" 2 "${rulesets[@]}")" || rc="$?"
  check_eq "${rc}" 0 "$*: the rulesets load"
  for name in 'in IPv4' 'in IPv6' 'out IPv4' 'out IPv6'; do
    check_eq "$(grep -- "^${name} " <<< "${result}" || true)" "${name} ${expected}" "$*: packets got through"
  done
}

## A gap between two transactions: the packets do arrive.
check_swap yes lockdown empty

check_swap no lockdown
for role in gateway workstation host; do
  check_swap no "${role}-default" lockdown
done

harness_summary
exit "$(harness_rc)"
