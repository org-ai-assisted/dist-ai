#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Shared by the whonix-firewall suites: subject resolution and user namespaces.
## style-ok: no-strict -- sourced-only fragment

firewall_lib_dir="$(dirname -- "$(readlink --canonicalize -- "${BASH_SOURCE[0]}")")"
# shellcheck source=../dist-ai-tests-common/suite-exit.bash
source "${firewall_lib_dir}/../dist-ai-tests-common/suite-exit.bash"

## Checkout under test; empty selects the installed package.
firewall_repo="${WHONIX_FIREWALL_REPO:-}"
if [ -n "${firewall_repo}" ]; then
  firewall_repo="$(readlink --canonicalize -- "${firewall_repo}")"
fi
## firewall-common sources helper-scripts below this path, after a cd.
if [ -n "${HELPER_SCRIPTS_PATH:-}" ]; then
  HELPER_SCRIPTS_PATH="$(readlink --canonicalize -- "${HELPER_SCRIPTS_PATH}")"
  export HELPER_SCRIPTS_PATH
fi

## Prefix for package code: as root, it must not reach the host firewall even
## if it bypasses a stub or a dry run.
# shellcheck disable=SC2034
firewall_confine=()
if [ "$(id -u)" = "0" ]; then
  # shellcheck disable=SC2034
  firewall_confine=( setpriv --bounding-set=-net_admin --inh-caps=-net_admin -- )
fi

firewall_require_subject() {
  local path
  for path in "$@"; do
    if [ -r "${firewall_repo}${path}" ]; then
      continue
    fi
    if [ -z "${firewall_repo}" ]; then
      result_skip_target_absent "whonix-firewall is not installed; set WHONIX_FIREWALL_REPO to a checkout"
    fi
    result_fail "FATAL: '${firewall_repo}${path}' not readable"
  done
}

## nft quotes an included file of the host in its errors.
## Usage: firewall_refuse_include RULESET
firewall_refuse_include() {
  ## Only status 1 means that there is none: a failed grep must not let one through.
  local grep_rc=0
  grep --quiet --extended-regexp -- 'include([^[:alpha:]]|$)' "$1" || grep_rc="$?"
  if [ "${grep_rc}" -ne 1 ]; then
    result_fail "FATAL: '$1': refusing a ruleset with 'include' (grep exited ${grep_rc})"
  fi
}

## Call before lockdown.nft of the checkout is read: it must not bring in a file
## of the host.
firewall_check_lockdown() {
  local path="${firewall_repo}/usr/libexec/whonix-firewall/lockdown.nft"
  if [ "$(readlink --canonicalize-existing -- "${path}")" != "${path}" ] || [ ! -f "${path}" ]; then
    result_fail "FATAL: '${path}' is not a regular file or reached through a symlink"
  fi
  firewall_refuse_include "${path}"
}

## Where an AppArmor policy denies unprivileged user namespaces (GitHub
## runners), rerun the calling script as root, which may still create them.
## Usage: firewall_need_userns "$@"
firewall_need_userns() {
  local probe=( unshare --user --map-root-user --net -- true )
  if "${probe[@]}" 2>/dev/null; then
    return 0
  fi
  if [ "$(id -u)" = "0" ] || ! sudo --non-interactive -- "${probe[@]}"; then
    printf '%s\n' "FATAL: cannot create a user namespace, not even as root" >&2
    exit 1
  fi
  local rc=0
  sudo --non-interactive -- env \
    "PATH=${PATH}" \
    "WHONIX_FIREWALL_REPO=${WHONIX_FIREWALL_REPO:-}" \
    "HELPER_SCRIPTS_PATH=${HELPER_SCRIPTS_PATH:-}" \
    "DAI_CASE_TIMES=${DAI_CASE_TIMES:-}" \
    bash "$(readlink --canonicalize -- "$0")" "$@" || rc="$?"
  exit "${rc}"
}

## Generate every ruleset and start COMMAND on a machine per ruleset, all at once.
## The first machine, 'none', has no ruleset. COMMAND finds copies of the helpers
## of this folder in WORK_DIR.
## Sets firewall_ruleset_names. Collect each result with firewall_ruleset_wait.
## Usage: firewall_ruleset_start WORK_DIR COMMAND...
firewall_ruleset_start() {
  local work_dir="$1" name ruleset
  shift
  "${firewall_lib_dir}/generate_rulesets.sh" "${work_dir}"
  ## The user namespace is for root, too: root in a container may lack CAP_NET_ADMIN.
  local namespaces=( --user --map-root-user --net --mount )
  ## It denies root a private checkout owned by another user, hence the copies.
  cp -- "${firewall_lib_dir}"/{ruleset_netns.sh,packet_verdicts.sh,send_packets.py,connect_loopback.py} "${work_dir}/"
  firewall_ruleset_names=( none )
  for ruleset in "${work_dir}"/*.nft; do
    firewall_ruleset_names+=( "$(basename -- "${ruleset}" .nft)" )
  done
  declare -gA firewall_ruleset_pids=()
  for name in "${firewall_ruleset_names[@]}"; do
    ruleset="${work_dir}/${name}.nft"
    if [ "${name}" = "none" ]; then
      ruleset=none
    fi
    ## Through the interpreter: the temporary directory may be mounted noexec.
    timeout --kill-after=5 120 unshare "${namespaces[@]}" -- \
      bash "${work_dir}/ruleset_netns.sh" "${ruleset}" 10 11 "$@" \
      > "${work_dir}/${name}.verdicts" 2> "${work_dir}/${name}.log" &
    firewall_ruleset_pids["${name}"]="$!"
  done
}

## Wait for the machine with ruleset NAME. Its output is in WORK_DIR/NAME.verdicts.
## Returns 1 and reports a failure if COMMAND failed. Needs harness.bash.
## Usage: firewall_ruleset_wait WORK_DIR NAME
firewall_ruleset_wait() {
  local work_dir="$1" name="$2" rc=0
  wait "${firewall_ruleset_pids["${name}"]}" || rc="$?"
  if [ "${rc}" -ne 0 ]; then
    fail "${name}: the command exited ${rc}"
    cat -- "${work_dir}/${name}.log" >&2
    return 1
  fi
}
