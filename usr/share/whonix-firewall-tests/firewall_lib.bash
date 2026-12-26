#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Shared by the whonix-firewall suites: subject resolution and user namespaces.
## style-ok: no-strict -- sourced-only fragment

## Checkout under test; empty selects the installed package.
firewall_repo="${WHONIX_FIREWALL_REPO:-}"
if [ -n "${firewall_repo}" ]; then
  firewall_repo="$(readlink --canonicalize -- "${firewall_repo}")"
fi

firewall_require_subject() {
  local path
  for path in "$@"; do
    if [ ! -r "${firewall_repo}${path}" ]; then
      printf '%s\n' "FATAL: '${firewall_repo}${path}' not readable; set WHONIX_FIREWALL_REPO to a checkout or install whonix-firewall" >&2
      exit 1
    fi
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
