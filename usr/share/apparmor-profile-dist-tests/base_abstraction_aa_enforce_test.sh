#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## abstractions/base.d/kicksecure is part of every profile that includes
## abstractions/base. Syntax that apparmor_parser accepts but python3-apparmor
## does not (such as 'priority=') breaks aa-enforce for all of them. Runs the
## real aa-enforce and apparmor_parser on a throwaway profile; loads nothing.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

abstraction="$(readlink --canonicalize-missing -- "${APPARMOR_PROFILE_DIST_REPO:-}/etc/apparmor.d/abstractions/base.d/kicksecure")"
if [ ! -f "${abstraction}" ]; then
  printf '%s\n' "FAIL: not a file: '${abstraction}'; set APPARMOR_PROFILE_DIST_REPO to a checkout." >&2
  exit 1
fi

## Canonical: aa-enforce skips a profile below a symlinked --dir, with exit 0.
work_dir="$(mktemp --directory)"
work_dir="$(readlink --canonicalize-existing -- "${work_dir}")"
cleanup() {
  safe-rm --recursive --force -- "${work_dir}"
}
trap cleanup EXIT

## aa-enforce rewrites the profile, so it lives in work_dir; the shipped tree is
## only read.
profile="${work_dir}/dist-ai-test"
printf '%s\n' \
  'include <tunables/global>' \
  'profile dist_ai_test /usr/bin/false {' \
  "  include \"${abstraction}\"" \
  '}' > "${profile}"
ln --symbolic --target-directory="${work_dir}" -- /etc/apparmor.d/{tunables,abstractions,abi}

/usr/sbin/apparmor_parser --skip-kernel-load --skip-cache --base "${work_dir}" -- "${profile}"
printf '%s\n' 'PASS: apparmor_parser accepts the abstraction'
/usr/sbin/aa-enforce --no-reload --dir "${work_dir}" "${profile}"
printf '%s\n' 'PASS: aa-enforce accepts the abstraction'
