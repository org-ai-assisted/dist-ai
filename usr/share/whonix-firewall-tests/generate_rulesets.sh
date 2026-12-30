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

## A folder that is a symlink, or is below one, would bring files of the host
## into the throwaway roots.
for dir in /etc/whonix_firewall.d /usr/bin /usr/libexec/whonix-firewall; do
  if [ "$(readlink --canonicalize-existing -- "${firewall_repo}${dir}")" != "${firewall_repo}${dir}" ]; then
    result_fail "FATAL: '${firewall_repo}${dir}' is missing or reached through a symlink"
  fi
done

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

## $1: ruleset name. $2: gateway, workstation or host.
## $3: whether sdwdate succeeded (yes or no). $4: config. Rest: options.
generate() {
  local name="$1" role="$2" sdwdate="$3" config="$4"
  shift 4
  local root="${work_dir}/${name}" marker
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
  ln --symbolic -- usr/bin usr/sbin usr/lib usr/lib64 "${root}"
  if [ "${sdwdate}" = "yes" ]; then
    mkdir -- "${root}/run/sdwdate"
    touch -- "${root}/run/sdwdate/first_success"
  fi
  ## A symlink in the checkout must not pull in a file of the host.
  cp --no-dereference -- "${firewall_repo}"/etc/whonix_firewall.d/*.conf "${root}/etc/whonix_firewall.d/"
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
    'user:x:1000:1000::/home/user:/bin/false' \
    > "${root}/etc/passwd"

  ## Nothing below root is opened from out here, where a symlink left there by the
  ## package code would resolve to a file of the host.
  local rc=0 log="${work_dir}/${name}.log"
  timeout --kill-after=5 30 unshare "${namespaces[@]}" -- \
    "${script_dir}/enter_root.sh" "${root}" "${firewall_repo}" "${helper_scripts}" \
      /var/lib/whonix-firewall/firewall.nft \
      "/package/whonix-${role}-firewall" --dry-run "$@" \
      > "${work_dir}/${name}.nft" 2> "${log}" || rc="$?"
  if [ "${rc}" -ne 0 ]; then
    printf '%s\n' "ERROR: ${name}: whonix-${role}-firewall --dry-run exited ${rc}:" >&2
    cat -- "${log}" >&2
    exit 1
  fi
  ## nft runs outside of the throwaway root and quotes an included file in its errors.
  ## Only status 1 means that there is none: a failed grep must not let one through.
  local grep_rc=0
  grep --quiet --fixed-strings -- include "${work_dir}/${name}.nft" || grep_rc="$?"
  if [ "${grep_rc}" -ne 1 ]; then
    printf '%s\n' "ERROR: ${name}: refusing a ruleset with 'include' (grep exited ${grep_rc})" >&2
    exit 1
  fi
  ## Only a complete ruleset gets its final name.
  mv -- "${work_dir}/${name}.nft" "${output_dir}/${name}.nft"
}

generate gateway-default gateway no 'firewall_mode=full'
generate gateway-vpn gateway no 'firewall_mode=full
VPN_FIREWALL=1'
generate gateway-int-tif gateway no 'firewall_mode=full
INT_IF="eth1"
INT_TIF="tun0"'
generate gateway-timesync gateway no 'firewall_mode=timesync-fail-closed'
generate gateway-timesync-sdwdate-ok gateway yes 'firewall_mode=timesync-fail-closed'
generate gateway-no-socks gateway no 'firewall_mode=full
WORKSTATION_ALLOW_SOCKSIFIED=0'
generate workstation-default workstation no 'firewall_mode=full'
generate workstation-tunnel workstation no 'firewall_mode=full
TUNNEL_FIREWALL_ENABLE=true'
generate workstation-timesync workstation no 'firewall_mode=timesync-fail-closed'
generate workstation-ip-list workstation no 'firewall_mode=full
outgoing_allow_ip_list="198.51.100.1 203.0.113.5"'
generate host-default host no 'firewall_mode=full'
generate host-vpn host no 'firewall_mode=full
VPN_FIREWALL=1'
## --mode overrides the config file.
generate cli-mode-full gateway no 'firewall_mode=timesync-fail-closed' --mode full
generate cli-mode-timesync gateway no 'firewall_mode=full' --mode timesync-fail-closed
