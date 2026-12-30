#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Simulated suspend and resume with the time sync gate enabled. Boots a container
## with a real systemd for each role and runs suspend_cycle.sh in it.
##
## Real: the units and rules of whonix-firewall, suspend-pre, suspend-post and
## sdwdate-clock-jump of sdwdate, nftables. Stand-ins: the services sdwdate (needs
## the network) and tor, leaprun, qubesdb-read. Not simulated: the kernel's
## suspend and the jump of the clock.
##
## Must run as root. Needs WHONIX_FIREWALL_REPO, SDWDATE_REPO, HELPER_SCRIPTS_PATH.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

script_dir="$(dirname -- "$(readlink --canonicalize -- "$0")")"
firewall_repo="$(readlink --canonicalize-existing -- "${WHONIX_FIREWALL_REPO:?}")"
sdwdate_repo="$(readlink --canonicalize-existing -- "${SDWDATE_REPO:?}")"
helper_scripts_repo="$(readlink --canonicalize-existing -- "${HELPER_SCRIPTS_PATH:?}")"

## The containers see the /usr of this machine, which would add a second role.
for marker in /usr/share/anon-gw-base-files/gateway /usr/share/anon-ws-base-files/workstation; do
  if [ -e "${marker}" ]; then
    printf '%s\n' "FATAL: ${0##*/}: this machine is a Whonix VM: '${marker}' exists" >&2
    exit 1
  fi
done

work_dir="$(mktemp --directory)"
# shellcheck disable=SC2317  # invoked by the EXIT trap
cleanup() {
  safe-rm --recursive --force -- "${work_dir}"
}
trap cleanup EXIT

## Usage: write_unit FILE LINE...
write_unit() {
  local file="$1"
  shift
  printf '%s\n' "$@" > "${file}"
}

## Usage: prepare_root ROLE ROOT STAND_INS
prepare_root() {
  local role="$1" root="$2" stand_ins="$3" marker units user
  case "${role}" in
    gateway)
      marker=anon-gw-base-files/gateway
      ;;
    workstation)
      marker=anon-ws-base-files/workstation
      ;;
  esac
  mkdir --parents -- "${root}"/{usr,var,tmp,run,root} "${root}/etc/systemd/system"/{suspend-test.target.wants,sysinit.target.wants} \
    "${stand_ins}/share/${marker%/*}" "${stand_ins}/share/dist-ai-tests-common" \
    "${stand_ins}/share/qubes" "${stand_ins}/bin" "${root}/etc/whonix_firewall.d"
  cp -- "${firewall_repo}"/etc/whonix_firewall.d/*.conf "${root}/etc/whonix_firewall.d/"
  ln --symbolic -- usr/bin usr/sbin usr/lib usr/lib64 "${root}"
  ## suspend-pre and suspend-post do nothing outside of Qubes.
  touch -- "${stand_ins}/share/${marker}" "${stand_ins}/share/qubes/marker-vm"
  ## systemd-nspawn looks for it before it mounts /usr.
  printf '%s\n' 'ID=debian' > "${root}/etc/os-release"
  for user in root:0 debian-tor:101 clearnet:103 tunnel:104 notunnel:105 systemcheck:106 sdwdate:107 updatesproxycheck:108; do
    printf '%s\n' "${user%:*}:x:${user#*:}:${user#*:}::/:/bin/false" >> "${root}/etc/passwd"
    printf '%s\n' "${user%:*}:x:${user#*:}:" >> "${root}/etc/group"
  done
  ## Without a machine id, systemd would enable the units of the machine.
  printf '%s\n' '0123456789abcdef0123456789abcdef' > "${root}/etc/machine-id"

  # shellcheck disable=SC2016
  printf '%s\n' '#!/bin/bash' 'case "$1" in' \
    '  /qubes-gateway) echo 10.137.0.5 ;;' \
    '  /qubes-gateway6) echo fd09:24ef:4179::a89:5 ;;' \
    '  /qubes-primary-dns) echo 10.139.1.1 ;;' \
    '  /qubes-secondary-dns) echo 10.139.1.2 ;;' \
    '  *) exit 1 ;;' 'esac' > "${stand_ins}/bin/qubesdb-read"
  ## Runs what the real configuration of privleap says, without its daemon.
  # shellcheck disable=SC2016
  printf '%s\n' '#!/bin/bash' 'set -o errexit -o nounset -o pipefail' \
    'command="$(sed --quiet "/^\[action:$1\]\$/,/^\$/s/^Command=//p" /usr/lib/privleap/conf.d/sdwdate.conf)"' \
    'bash -o errexit -c "${command:?no such action: $1}"' > "${stand_ins}/bin/leaprun"
  chmod 0755 -- "${stand_ins}/bin/qubesdb-read" "${stand_ins}/bin/leaprun"

  units="${root}/etc/systemd/system"
  ## The test suspends more often than systemd lets a service start by default.
  write_unit "${units}/sdwdate.service" '[Unit]' 'StartLimitIntervalSec=0' \
    '[Service]' 'RuntimeDirectory=sdwdate' 'RuntimeDirectoryPreserve=yes' 'ExecStart=/usr/bin/sleep infinity'
  write_unit "${units}/tor.service" '[Unit]' 'StartLimitIntervalSec=0' '[Service]' 'ExecStart=/usr/bin/sleep infinity'
  write_unit "${units}/suspend-test.target" '[Unit]' 'Requires=sysinit.target' 'After=sysinit.target'
  write_unit "${units}/suspend-test.service" '[Unit]' 'Wants=sdwdate.service tor.service' \
    'After=sdwdate.service tor.service whonix-firewall.service' 'SuccessAction=exit' 'FailureAction=exit' \
    '[Service]' 'Type=oneshot' 'TimeoutStartSec=100' 'StandardOutput=file:/suspend-test.log' 'StandardError=inherit' \
    "ExecStart=/bin/bash /suspend_cycle.sh ${role}"
  ln --symbolic -- ../suspend-test.service "${units}/suspend-test.target.wants/"
  ln --symbolic -- /usr/lib/systemd/system/whonix-firewall.service "${units}/sysinit.target.wants/"
  ln --symbolic -- /usr/lib/systemd/system/whonix-firewall-timesync.path "${units}/suspend-test.target.wants/"
  cp -- "${script_dir}/suspend_cycle.sh" "${root}/"
}

## The packages come from the checkouts, on top of the system of this machine.
## Usage: boot ROLE ROOT STAND_INS
boot() {
  local role="$1" root="$2" stand_ins="$3"
  timeout --kill-after=10 150 systemd-nspawn --quiet --boot --directory="${root}" --machine="dist-ai-suspend-${role}-$$" \
    --register=no --private-network --link-journal=no --console=pipe --resolv-conf=off --timezone=off \
    --overlay-ro="/usr:${helper_scripts_repo}/usr:${sdwdate_repo}/usr:${firewall_repo}/usr:${stand_ins}:/usr" \
    --bind-ro="${script_dir}/../dist-ai-tests-common:/usr/share/dist-ai-tests-common" \
    -- systemd.unit=suspend-test.target
}

declare -A pids=()
for role in gateway workstation; do
  prepare_root "${role}" "${work_dir}/${role}" "${work_dir}/${role}-stand-ins"
  boot "${role}" "${work_dir}/${role}" "${work_dir}/${role}-stand-ins" < /dev/null > "${work_dir}/${role}.console" 2>&1 &
  pids["${role}"]="$!"
done

failed=0
for role in "${!pids[@]}"; do
  rc=0
  wait "${pids["${role}"]}" || rc="$?"
  log="${work_dir}/${role}/suspend-test.log"
  ## The summary, too: a container that ends early may exit 0.
  if [ "${rc}" -eq 0 ] && grep --quiet -- ' passed, 0 failed ----$' "${log}"; then
    grep --extended-regexp -- '^(PASS: |----)' "${log}"
    continue
  fi
  failed=1
  printf '%s\n' "FAIL: ${role}: the container exited ${rc}" >&2
  cat -- "${work_dir}/${role}.console" "${log}" >&2 || true
done
exit "${failed}"
