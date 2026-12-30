#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Which ruleset whonix_firewall picks, depending on whether
## whonix-firewall-timesync.path is enabled and sdwdate has succeeded. Dry runs of
## the real scripts and the real systemctl, in throwaway roots.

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

unit=whonix-firewall-timesync.path
firewall_require_subject \
  /usr/bin/whonix_firewall \
  /usr/libexec/whonix-firewall/timesync-gate \
  "/usr/lib/systemd/system/${unit}"
firewall_need_userns "$@"

helper_scripts="$(readlink --canonicalize-existing -- "${HELPER_SCRIPTS_PATH:-}/usr/libexec/helper-scripts")"
work_dir="$(mktemp --directory)"
# shellcheck disable=SC2317  # invoked by the EXIT trap
cleanup() {
  safe-rm --recursive --force -- "${work_dir}"
}
trap cleanup EXIT

namespaces=( --mount )
if [ "$(id -u)" != "0" ]; then
  namespaces+=( --user --map-root-user )
fi

## SETTING: enabled, disabled or missing. STATE: synced, unsynced or template.
## EXPECTED: the script that finishes, with the role for timesync-gate, or 'none' if whonix_firewall has to fail.
## Usage: check ROLE SETTING STATE EXPECTED [CONFIG]
check() {
  local role="$1" setting="$2" state="$3" expected="$4" config="${5:-}"
  local name="$1 $2 $3${5:+ $5}" root marker rc=0 output loaded
  root="$(mktemp --directory --tmpdir="${work_dir}")"
  case "${role}" in
    gateway)
      marker=anon-gw-base-files/gateway
      ;;
    workstation)
      marker=anon-ws-base-files/workstation
      ;;
    host)
      marker=libvirt-dist/marker
      ;;
  esac
  mkdir --parents -- "${root}/etc/systemd/system/multi-user.target.wants" "${root}/usr/local/etc/whonix_firewall.d" \
    "${root}/run/sdwdate" "${root}/run/qubes" "${root}/tmp" "${root}/usr/share/${marker%/*}"
  touch -- "${root}/usr/share/${marker}"
  ln --symbolic -- usr/bin usr/sbin usr/lib usr/lib64 "${root}"
  printf '%s\n' "${config}" > "${root}/usr/local/etc/whonix_firewall.d/50_test.conf"
  printf '%s\n' 'root:x:0:0::/root:/bin/false' > "${root}/etc/passwd"
  if [ "${setting}" != "missing" ]; then
    cp -- "${firewall_repo}/usr/lib/systemd/system/${unit}" "${root}/etc/systemd/system/"
  fi
  if [ "${setting}" = "enabled" ]; then
    ln --symbolic -- "/etc/systemd/system/${unit}" "${root}/etc/systemd/system/multi-user.target.wants/${unit}"
  fi
  case "${state}" in
    synced)
      touch -- "${root}/run/sdwdate/first_success"
      ;;
    template)
      touch -- "${root}/run/qubes/this-is-templatevm"
      ;;
  esac
  output="$(timeout --kill-after=5 30 unshare "${namespaces[@]}" -- \
    "${script_dir}/enter_root.sh" "${root}" "${firewall_repo}" "${helper_scripts}" /etc/passwd \
      env PATH=/package:/usr/sbin:/usr/bin /package/whonix_firewall --dry-run 2>&1)" || rc="$?"
  loaded="$(sed --quiet --expression='s/.* - \(.*\) - OK: Firewall will not be loaded because dry-run is set$/\1/p' <<< "${output}" | tail --lines=1)"
  if [ "${loaded}" = "timesync-gate" ]; then
    loaded+=" $(sed --quiet --expression='s/.* - OK: Networking of this \(.*\) is blocked until .*/\1/p' <<< "${output}")"
  fi
  if [ "${rc}" -ne 0 ]; then
    loaded=none
  fi
  check_eq "${loaded}" "${expected}" "${name}"
  if [ "${loaded}" != "${expected}" ]; then
    printf '%s\n' "${output}" >&2
  fi
}

for role in gateway workstation; do
  check "${role}" disabled unsynced "whonix-${role}-firewall"
  check "${role}" enabled unsynced "timesync-gate ${role}"
  check "${role}" enabled synced "whonix-${role}-firewall"
  check "${role}" missing unsynced none
  ## The gate would let Tor or sdwdate connect without the VPN.
  check "${role}" enabled unsynced none VPN_FIREWALL=1
  check "${role}" enabled unsynced none TUNNEL_FIREWALL_ENABLE=true
  ## Ignoring the removed setting would silently unblock networking.
  check "${role}" disabled unsynced none firewall_mode=timesync-fail-closed
done
## sdwdate does not run there.
check gateway enabled template whonix-workstation-firewall
check host enabled unsynced whonix-host-firewall

harness_summary
exit "$(harness_rc)"
