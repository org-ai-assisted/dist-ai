#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## generate_rulesets.sh runs the scripts of a checkout, possibly as real root. A bug
## in them must not reach the devices, processes and services of the host.
## A checkout that attacks the host on purpose is out of scope: whoever tests it
## already runs its code.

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
  if [ -n "${host_process:-}" ]; then
    kill -- "${host_process}" 2>/dev/null || true
  fi
  safe-rm --recursive --force -- "${work_dir}"
}
trap cleanup EXIT

## Run the real generator on a checkout whose firewall scripts are BODY.
## Sets rc, output (what it printed) and ruleset (what it extracted).
## Usage: run_generator BODY
run_generator() {
  local repo="${work_dir}/repo" out="${work_dir}/out" role
  safe-rm --recursive --force -- "${repo}" "${out}"
  mkdir --parents -- "${repo}/usr/bin" "${repo}/usr/libexec/whonix-firewall" "${repo}/etc/whonix_firewall.d"
  touch -- "${repo}/usr/libexec/whonix-firewall/firewall-common" "${repo}/etc/whonix_firewall.d/30_default.conf"
  for role in gateway workstation host; do
    printf '%s\n' '#!/bin/bash' 'set -o errexit' 'mkdir --parents -- /var/lib' "$1" \
      > "${repo}/usr/bin/whonix-${role}-firewall"
    chmod -- 0755 "${repo}/usr/bin/whonix-${role}-firewall"
  done
  rc=0
  output="$(WHONIX_FIREWALL_REPO="${repo}" "${script_dir}/generate_rulesets.sh" "${out}" 2>&1)" || rc="$?"
  ruleset=''
  if [ -e "${out}/gateway-default.nft" ]; then
    ruleset="$(cat -- "${out}/gateway-default.nft")"
  fi
}

run_generator 'mkdir -- /var/lib/whonix-firewall
touch -- /var/lib/whonix-firewall/firewall.nft
exit 1'
if [ "${rc}" -ne 0 ] && [ ! -e "${work_dir}/out/gateway-default.nft" ]; then
  pass 'a failed run leaves no ruleset'
else
  fail "a failed run exited ${rc} or left a ruleset: ${output}"
fi

## The mode is the usual one, so that a chmod that gets through does no harm.
run_generator 'mkdir -- /var/lib/whonix-firewall
printf "%s\n" /dev/* /proc/* > /var/lib/whonix-firewall/firewall.nft
if chmod -- 0666 /dev/null; then
  printf "%s\n" "chmod worked" >> /var/lib/whonix-firewall/firewall.nft
fi
printf "%s\n" "discarded" > /dev/null'
check_eq "${rc}" 0 'a script that writes a ruleset succeeds'
check_eq "${ruleset}" $'/dev/null\n/proc/*' 'of /dev and /proc only an unchangeable /dev/null is reachable'

sleep 600 &
host_process="$!"
run_generator "mkdir -- /var/lib/whonix-firewall
{
  kill -- ${host_process} && printf '%s\n' 'signal sent'
  : < /dev/tcp/127.0.0.1/1
} > /var/lib/whonix-firewall/firewall.nft 2>&1 || true"
check_eq "${rc}" 0 'a script that tries to reach the host succeeds'
if [[ "${ruleset}" = *'No such process'* ]] && kill -0 -- "${host_process}"; then
  pass 'a process of the host is out of reach'
else
  fail "a process of the host is within reach: ${ruleset}"
fi
## The host would refuse the connection.
if [[ "${ruleset}" = *'Network is unreachable'* ]]; then
  pass 'the loopback of the host is out of reach'
else
  fail "the loopback of the host is within reach: ${ruleset}"
fi

## An odd duration, to find exactly this process.
leftover="sleep 60.$$"
run_generator "mkdir -- /var/lib/whonix-firewall
touch -- /var/lib/whonix-firewall/firewall.nft
${leftover} &"
check_eq "${rc}" 0 'a script that leaves a process behind succeeds'
left='no'
for cmdline in /proc/[0-9]*/cmdline; do
  args=()
  ## A process may end meanwhile.
  mapfile -d '' -t args 2>/dev/null < "${cmdline}" || true
  if [ "${args[*]}" = "${leftover}" ]; then
    left='yes'
  fi
done
if [ "${left}" = 'yes' ]; then
  fail 'a process of the package outlived the run'
else
  pass 'no process of the package outlives the run'
fi

run_generator "mkdir -- /var/lib/whonix-firewall
touch -- /var/lib/whonix-firewall/firewall.nft
trap '' USR1
kill -s USR1 -- 0"
check_eq "${rc}" 0 'a signal to the process group does not reach the caller'

run_generator 'mkdir -- /var/lib/whonix-firewall
{ printf "%s\n" "stdin:"; cat; } > /var/lib/whonix-firewall/firewall.nft' <<< 'HOST INPUT'
check_eq "${ruleset}" 'stdin:' 'the stdin of the caller is out of reach'

harness_summary
exit "$(harness_rc)"
