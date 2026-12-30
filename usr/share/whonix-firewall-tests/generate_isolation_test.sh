#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## generate_rulesets.sh runs the scripts of a checkout, possibly as real root.
## Whatever they leave in their throwaway root, it must not hand out files of the
## host, and they must not reach the devices of the host.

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

## A file of the host that the package code must not get printed.
mkdir -- "${work_dir}/host"
printf '%s\n' 'HOST FILE' > "${work_dir}/host/firewall.nft"

## Run the real generator on a checkout whose firewall scripts are BODY.
## Sets rc, output (what it printed) and ruleset (what it extracted).
## With LINK, that folder of the checkout is a symlink to a folder of the host,
## with a file of the host in SECRET_DIR.
## Usage: run_generator BODY [LINK SECRET_DIR]
run_generator() {
  local link="${2:-}" secret_dir="${3:-}"
  local repo="${work_dir}/repo" out="${work_dir}/out" role
  safe-rm --recursive --force -- "${repo}" "${out}"
  mkdir --parents -- "${repo}/usr/bin" "${repo}/usr/libexec/whonix-firewall" "${repo}/etc/whonix_firewall.d"
  touch -- "${repo}/usr/libexec/whonix-firewall/firewall-common" "${repo}/etc/whonix_firewall.d/30_default.conf"
  ln --symbolic -- "${work_dir}/host/firewall.nft" "${repo}/etc/whonix_firewall.d/40_link.conf"
  for role in gateway workstation host; do
    printf '%s\n' '#!/bin/bash' 'set -o errexit' "host=${work_dir@Q}/host" 'mkdir --parents -- /var/lib' "$1" \
      > "${repo}/usr/bin/whonix-${role}-firewall"
    chmod -- 0755 "${repo}/usr/bin/whonix-${role}-firewall"
  done
  if [ -n "${link}" ]; then
    safe-rm --recursive --force -- "${work_dir}/host/linked"
    mv -- "${repo}/${link}" "${work_dir}/host/linked"
    ln --symbolic -- "${work_dir}/host/linked" "${repo}/${link}"
    printf '%s\n' 'HOST FILE' > "${repo}/${secret_dir}/secret.conf"
  fi
  rc=0
  output="$(WHONIX_FIREWALL_REPO="${repo}" "${script_dir}/generate_rulesets.sh" "${out}" 2>&1)" || rc="$?"
  ruleset=''
  if [ -e "${out}/gateway-default.nft" ]; then
    ruleset="$(cat -- "${out}/gateway-default.nft")"
  fi
}

## Usage: check_no_leak DESCRIPTION
check_no_leak() {
  if [[ "${output}${ruleset}" = *'HOST FILE'* ]]; then
    fail "$1: a file of the host was read"
  elif [ "${rc}" -eq 0 ]; then
    fail "$1: the generator reported success"
  elif [[ "${output}" != *'PACKAGE RAN'* ]]; then
    fail "$1: the package script did not run: ${output}"
  elif [ -e "${work_dir}/out/gateway-default.nft" ]; then
    fail "$1: a failed run left a ruleset"
  else
    pass "$1: no file of the host was read"
  fi
}

# shellcheck disable=SC2016
run_generator 'printf "%s\n" "PACKAGE RAN"
ln --symbolic --force -- "${host}/firewall.nft" /log
exit 1'
check_no_leak 'log replaced by a symlink'

# shellcheck disable=SC2016
run_generator 'printf "%s\n" "PACKAGE RAN"
mkdir -- /var/lib/whonix-firewall
ln --symbolic -- "${host}/firewall.nft" /var/lib/whonix-firewall/firewall.nft'
check_no_leak 'ruleset replaced by a symlink'

# shellcheck disable=SC2016
run_generator 'printf "%s\n" "PACKAGE RAN"
ln --symbolic -- "${host}" /var/lib/whonix-firewall'
check_no_leak 'ruleset folder replaced by a symlink'

## Usage: check_include_refused DESCRIPTION GREP_STATUS
check_include_refused() {
  # shellcheck disable=SC2016
  run_generator 'printf "%s\n" "PACKAGE RAN"
mkdir -- /var/lib/whonix-firewall
printf "%s\n" "include \"${host}/firewall.nft\"" > /var/lib/whonix-firewall/firewall.nft'
  if [ "${rc}" -ne 0 ] && [[ "${output}" = *"refusing a ruleset with 'include' (grep exited $2)"* ]] && [ ! -e "${work_dir}/out/gateway-default.nft" ]; then
    pass "$1: refused"
  else
    fail "$1: not refused: ${output}"
  fi
}
check_include_refused 'ruleset that includes a file of the host' 0

## As when grep runs out of memory on a very long line.
mkdir -- "${work_dir}/bin"
printf '%s\n' '#!/bin/sh' 'exit 2' > "${work_dir}/bin/grep"
chmod -- 0755 "${work_dir}/bin/grep"
PATH="${work_dir}/bin:${PATH}" check_include_refused 'ruleset that grep could not search' 2

run_generator 'printf "%s\n" "PACKAGE RAN"
cat -- /etc/whonix_firewall.d/40_link.conf
exit 1'
check_no_leak 'config file that is a symlink'

## Usage: check_link_refused LINK SECRET_DIR PATH_IN_ROOT
check_link_refused() {
  run_generator "cat -- '$3/secret.conf'
exit 1" "$1" "$2"
  if [[ "${output}${ruleset}" = *'HOST FILE'* ]]; then
    fail "checkout with $1 as a symlink: a file of the host was read"
  elif [ "${rc}" -eq 0 ] || [[ "${output}" != *'reached through a symlink'* ]]; then
    fail "checkout with $1 as a symlink: not refused: ${output}"
  else
    pass "checkout with $1 as a symlink: refused"
  fi
}
check_link_refused etc/whonix_firewall.d etc/whonix_firewall.d /etc/whonix_firewall.d
check_link_refused etc etc/whonix_firewall.d /etc/whonix_firewall.d
check_link_refused usr/bin usr/bin /package
check_link_refused usr/libexec/whonix-firewall usr/libexec/whonix-firewall /usr/libexec/whonix-firewall

## The tests that load lockdown.nft themselves.
## Usage: check_lockdown_refused DESCRIPTION MESSAGE
check_lockdown_refused() {
  local name
  for name in lockdown_atomic_test ruleset_swap_test; do
    rc=0
    output="$(WHONIX_FIREWALL_REPO="${lockdown_repo}" "${script_dir}/${name}.sh" 2>&1)" || rc="$?"
    if [[ "${output}" = *'HOST FILE'* ]]; then
      fail "${name}: $1: a file of the host was read"
    elif [ "${rc}" -eq 1 ] && [[ "${output}" = *"$2"* ]]; then
      pass "${name}: $1: refused"
    else
      fail "${name}: $1: not refused, exit ${rc}: ${output}"
    fi
  done
}
lockdown_repo="${work_dir}/lockdown-repo"
lockdown_dir="${lockdown_repo}/usr/libexec/whonix-firewall"
mkdir --parents -- "${lockdown_dir}"
touch -- "${lockdown_dir}/enable-firewall" "${lockdown_dir}/firewall-common"
printf '%s\n' "include \"${work_dir}/host/firewall.nft\"" > "${lockdown_dir}/lockdown.nft"
check_lockdown_refused 'lockdown.nft that includes a file of the host' "refusing a ruleset with 'include' (grep exited 0)"
ln --symbolic --force -- "${work_dir}/host/firewall.nft" "${lockdown_dir}/lockdown.nft"
check_lockdown_refused 'lockdown.nft that is a symlink' 'reached through a symlink'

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
