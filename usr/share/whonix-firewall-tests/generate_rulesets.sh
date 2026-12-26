#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Generate the nft script of every tested configuration into OUTPUT_DIR, by
## running the real firewall scripts with --dry-run.
##
## Each run gets a throwaway root: the package's own files are bound at their
## system paths, while /etc, /run, /var and /usr/share hold only what the
## configuration defines. The host is never modified.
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
firewall_need_userns "$@"

helper_scripts="$(readlink --canonicalize-existing -- "${HELPER_SCRIPTS_PATH:-}/usr/libexec/helper-scripts")"

## Real root stays outside a user namespace, which would deny it a checkout owned
## by another user.
isolation=(
  --cap-drop CAP_NET_ADMIN
  --die-with-parent
  --tmpfs /tmp  ## style-ok: R-170 -- inside the throwaway root
)
if [ "$(id -u)" != "0" ]; then
  isolation+=( --unshare-user --uid 0 --gid 0 )
fi

mkdir --parents -- "${output_dir}"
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
  mkdir --parents -- "${root}/etc/whonix_firewall.d" "${root}/run" "${root}/var" \
    "${root}/share/${marker%/*}"
  touch -- "${root}/share/${marker}"
  if [ "${sdwdate}" = "yes" ]; then
    mkdir -- "${root}/run/sdwdate"
    touch -- "${root}/run/sdwdate/first_success"
  fi
  printf '%s\n' "${config}" > "${root}/etc/whonix_firewall.d/50_test.conf"
  ## Fixed UIDs keep the rulesets comparable between machines.
  printf '%s\n' \
    'root:x:0:0::/root:/bin/false' \
    'clearnet:x:103:103::/run/clearnet:/bin/false' \
    'tunnel:x:104:104::/run/tunnel:/bin/false' \
    'notunnel:x:105:105::/run/notunnel:/bin/false' \
    'systemcheck:x:106:106::/run/systemcheck:/bin/false' \
    'sdwdate:x:107:107::/run/sdwdate:/bin/false' \
    'updatesproxycheck:x:108:108::/run/updatesproxycheck:/bin/false' \
    > "${root}/etc/passwd"

  local rc=0
  ## The host /proc and PID namespace stay: a container may not mount a new one.
  timeout --kill-after=5 30 \
    bwrap "${isolation[@]}" \
      --clearenv --setenv PATH /usr/sbin:/usr/bin --setenv LC_ALL C \
      --ro-bind /usr/bin /usr/bin --ro-bind /usr/sbin /usr/sbin --ro-bind /usr/lib /usr/lib \
      --ro-bind-try /usr/lib64 /usr/lib64 \
      --symlink usr/bin /bin --symlink usr/sbin /sbin \
      --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
      --bind "${root}/etc" /etc --ro-bind-try /etc/alternatives /etc/alternatives \
      --bind "${root}/run" /run --bind "${root}/var" /var --bind "${root}/share" /usr/share \
      --ro-bind "${helper_scripts}" /usr/libexec/helper-scripts \
      --ro-bind "${firewall_repo}/usr/libexec/whonix-firewall" /usr/libexec/whonix-firewall \
      --ro-bind "${firewall_repo}/usr/bin" /package \
      --dev-bind /dev /dev --ro-bind /proc /proc --chdir / \
      "/package/whonix-${role}-firewall" --dry-run "$@" \
      > "${root}/log" 2>&1 || rc="$?"
  if [ "${rc}" -ne 0 ]; then
    printf '%s\n' "ERROR: ${name}: whonix-${role}-firewall --dry-run exited ${rc}:" >&2
    cat -- "${root}/log" >&2
    exit 1
  fi
  cat -- "${root}/var/lib/whonix-firewall/firewall.nft" > "${output_dir}/${name}.nft"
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
