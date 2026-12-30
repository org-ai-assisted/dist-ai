#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## No packet gets through while one ruleset replaces another.
##
## One nft transaction is not enough for that when it deletes and re-creates chains:
## - The kernel applies the 'policy drop' of a new chain only after the new rules
##   are in use. Until then the policy is 'accept'.
## - A deleted chain lets packets through that are already on their way through the
##   hooks. That is too rare to measure here, so check that the chains are kept.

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
generated=( "${work_dir}"/*.nft )
## Root of the user namespace may not read a private checkout, hence the copies.
cp -- "${script_dir}"/{ruleset_netns.sh,swap_rulesets.py} \
  "${firewall_repo}/usr/libexec/whonix-firewall/lockdown.nft" "${work_dir}/"
printf '%s\n' 'add table inet filter' 'delete table inet filter' > "${work_dir}/empty.nft"

## Forwarding is switched on through /proc/sys, which a container mounts read-only.
## Make it writable in a mount namespace only. This takes root outside of the user
## namespace, which has to respect the read-only mount.
writable_sysctl=()
if findmnt --mountpoint /proc/sys > /dev/null; then
  if [ "$(id -u)" != "0" ]; then
    writable_sysctl=( sudo --non-interactive -- )
  fi
  ## Then back to the caller: root in the user namespace could not read its files.
  # shellcheck disable=SC2016  # expanded by the inner shell
  writable_sysctl+=(
    unshare --mount -- bash -c 'mount --options remount,bind,rw /proc/sys && exec "$@"' bash
    setpriv --reuid="$(id -u)" --regid="$(id -g)" --clear-groups --
  )
fi

## Usage: check_swap PACKETS_EXPECTED CHAINS_KEPT_EXPECTED RULESET...
check_swap() {
  local expected="$1" kept="$2" name result rc=0
  shift 2
  local rulesets=()
  for name in "$@"; do
    rulesets+=( "${work_dir}/${name}.nft" )
  done
  result="$(timeout --kill-after=5 60 "${writable_sysctl[@]}" unshare --user --map-root-user --net --mount -- \
    bash "${work_dir}/ruleset_netns.sh" none 10 11 \
    python3 -Bsu "${work_dir}/swap_rulesets.py" 2 "${rulesets[@]}")" || rc="$?"
  check_eq "${rc}" 0 "$*: the rulesets load"
  check_eq "$(grep -- '^chains kept ' <<< "${result}" || true)" "chains kept ${kept}" "$*: chains"
  for name in {in,out,forward}' '{IPv4,IPv6}; do
    check_eq "$(grep -- "^${name} " <<< "${result}" || true)" "${name} ${expected}" "$*: packets got through"
  done
}

## A gap between two transactions: the packets do arrive.
check_swap yes no lockdown empty

## A chain of the second ruleset only, new each time.
{
  cat -- "${work_dir}/lockdown.nft"
  printf '%s\n' 'add chain inet filter extra { type filter hook prerouting priority raw; policy accept; }'
} > "${work_dir}/extra.nft"
{
  cat -- "${work_dir}/lockdown.nft"
  printf '%s\n' 'add chain inet filter extra { type filter hook prerouting priority raw; policy accept; }' \
    'delete chain inet filter extra'
} > "${work_dir}/without-extra.nft"
check_swap no no without-extra extra

check_swap no yes lockdown
for ruleset in "${generated[@]}"; do
  check_swap no yes "$(basename -- "${ruleset}" .nft)" lockdown
done

harness_summary
exit "$(harness_rc)"
