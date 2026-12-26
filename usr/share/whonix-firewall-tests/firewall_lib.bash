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
