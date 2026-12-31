#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Generate the nft script of every tested configuration into OUTPUT_DIR, by
## running the real firewall scripts with --dry-run.
##
## Each run gets a throwaway root: the package's own files are bound at their
## system paths, while /etc, /run, /var and /usr/share hold only what the
## configuration defines.
##
## The throwaway root contains bugs, not attacks. Threat model C, same principal: a
## checkout is the tester's own code, and other tests of this suite run its scripts
## without isolation. So symlinks and nft includes in it are not checked. Test the
## checkout of somebody else only on a disposable machine.
##
## Replaces all *.nft files in OUTPUT_DIR.
##
## Usage: generate_rulesets.sh OUTPUT_DIR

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

output_dir="${1:?usage: generate_rulesets.sh OUTPUT_DIR}"

firewall_require_subject \
  /usr/bin/whonix-gateway-firewall \
  /usr/bin/whonix-workstation-firewall \
  /usr/bin/whonix-host-firewall \
  /usr/libexec/whonix-firewall/firewall-common

helper_scripts="$(readlink --canonicalize-existing -- "${HELPER_SCRIPTS_PATH:-}/usr/libexec/helper-scripts")"

## Real root stays outside a user namespace, which would deny it a checkout owned
## by another user.
namespaces=( --mount )
if [ "$(id -u)" != "0" ]; then
  firewall_need_userns "$@"
  namespaces+=( --user --map-root-user )
fi

mkdir --parents -- "${output_dir}"
safe-rm --force -- "${output_dir}"/*.nft
work_dir="$(mktemp --directory)"
cleanup() {
  safe-rm --recursive --force -- "${work_dir}"
}
trap cleanup EXIT

## $1: ruleset name. $2: gateway, workstation or host. $3: config.
## Other arguments: files to create, for example the markers of Qubes.
generate() {
  local name="$1" role="$2" config="${3:-}"
  local root="${work_dir}/${name}" marker file
  shift "$(( $# < 3 ? $# : 3 ))"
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
  mkdir --parents -- "${root}/etc/whonix_firewall.d" "${root}/usr/local/etc/whonix_firewall.d" "${root}/run" "${root}/tmp" \
    "${root}/usr/share/${marker%/*}"
  touch -- "${root}/usr/share/${marker}"
  for file in "$@"; do
    mkdir --parents -- "${root}${file%/*}"
    touch -- "${root}${file}"
  done
  ln --symbolic -- usr/bin usr/sbin usr/lib usr/lib64 "${root}"
  cp -- "${firewall_repo}"/etc/whonix_firewall.d/*.conf "${root}/etc/whonix_firewall.d/"
  ## The settings of the user, on an installed system.
  safe-rm --force -- "${root}/etc/whonix_firewall.d/50_user.conf"
  ## Read after the shipped /etc/whonix_firewall.d.
  printf '%s\n' "${config}" > "${root}/usr/local/etc/whonix_firewall.d/50_test.conf"
  ## Fixed UIDs keep the rulesets comparable between machines.
  printf '%s\n' \
    'root:x:0:0::/root:/bin/false' \
    'debian-tor:x:101:101::/var/lib/tor:/bin/false' \
    'clearnet:x:103:103::/run/clearnet:/bin/false' \
    'tunnel:x:104:104::/run/tunnel:/bin/false' \
    'notunnel:x:105:105::/run/notunnel:/bin/false' \
    'systemcheck:x:106:106::/run/systemcheck:/bin/false' \
    'sdwdate:x:107:107::/run/sdwdate:/bin/false' \
    'updatesproxycheck:x:108:108::/run/updatesproxycheck:/bin/false' \
    'vm-updates:x:110:110::/run/vm-updates:/bin/false' \
    'user:x:1000:1000::/home/user:/bin/false' \
    > "${root}/etc/passwd"

  local rc=0 log="${work_dir}/${name}.log"
  timeout --kill-after=5 30 unshare "${namespaces[@]}" -- \
    "${script_dir}/enter_root.sh" "${root}" "${firewall_repo}" "${helper_scripts}" \
      /var/lib/whonix-firewall/firewall.nft \
      "/package/whonix-${role}-firewall" --dry-run \
      > "${work_dir}/${name}.nft" 2> "${log}" || rc="$?"
  if [ "${rc}" -ne 0 ]; then
    printf '%s\n' "ERROR: ${name}: whonix-${role}-firewall --dry-run exited ${rc}:" >&2
    cat -- "${log}" >&2
    exit 1
  fi
  ## The machine of the test may lack the user. The other users are numbers already.
  sed --in-place --expression='s/skuid vm-updates/skuid 110/' -- "${work_dir}/${name}.nft"
  ## Only a complete ruleset gets its final name.
  mv -- "${work_dir}/${name}.nft" "${output_dir}/${name}.nft"
}

generate gateway-default gateway
generate gateway-vpn gateway 'VPN_FIREWALL=1'
generate gateway-int-tif gateway 'INT_IF="eth1"
INT_TIF="tun0"'
generate gateway-no-socks gateway 'WORKSTATION_ALLOW_SOCKSIFIED=0'
generate gateway-transparent gateway 'GATEWAY_TRANSPARENT_TCP=1
GATEWAY_TRANSPARENT_DNS=1'
generate workstation-default workstation
generate workstation-tunnel workstation 'TUNNEL_FIREWALL_ENABLE=true'
generate workstation-ip-list workstation 'outgoing_allow_ip_list="198.51.100.1 203.0.113.5"'
## The interface of the tests, instead of vif*. The configuration is sourced, so a
## function in it stands in for the program of Qubes.
generate gateway-qubes gateway 'INT_IF="eth1"
INT_TIF="eth1"' /usr/share/qubes/marker-vm /run/qubes/this-is-proxyvm
generate gateway-qubes-transparent gateway 'INT_IF="eth1"
INT_TIF="eth1"
GATEWAY_TRANSPARENT_TCP=1
GATEWAY_TRANSPARENT_DNS=1' /usr/share/qubes/marker-vm
# shellcheck disable=SC2016
generate workstation-qubes workstation 'qubesdb-read() {
  case "$1" in
    /qubes-primary-dns) echo 10.139.1.1 ;;
    /qubes-secondary-dns) echo 10.139.1.2 ;;
    *) return 1 ;;
  esac
}' /usr/share/qubes/marker-vm
generate host-default host
generate host-vpn host 'VPN_FIREWALL=1'

## The time sync gates are static files. The machine of the test may lack the users.
shopt -s nullglob
for gate in "${firewall_repo}"/usr/libexec/whonix-firewall/timesync-gate-*.nft; do
  name="$(basename -- "${gate}")"
  sed --expression='s/skuid "debian-tor"/skuid 101/' --expression='s/skuid "sdwdate"/skuid 107/' \
    -- "${gate}" > "${output_dir}/${name}"
done
