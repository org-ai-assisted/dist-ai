#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## abstractions/base.d/kicksecure is part of every profile that includes
## abstractions/base. Its bash exec rule must not conflict with a profile's own
## bash transition: the conflict fails that profile (msmtp) and with it
## apparmor.service. Compiles with the real apparmor_parser; loads nothing.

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

work_dir="$(mktemp --directory)"
cleanup() {
  safe-rm --recursive --force -- "${work_dir}"
}
trap cleanup EXIT

failed=0
## $1 - case name, $2 - the profile's own bash rule
compile_case() {
  local profile out
  profile="${work_dir}/$1"
  {
    printf '%s\n' 'include <tunables/global>'
    printf '%s\n' "profile dist_ai_$1 {"
    printf '%s\n' "  include \"${abstraction}\""
    printf '%s\n' "  $2"
    printf '%s\n' '  profile helpers {'
    printf '%s\n' '    /{,usr/}bin/bash mr,'
    printf '%s\n' '  }'
    printf '%s\n' '}'
  } > "${profile}"
  if out="$(/usr/sbin/apparmor_parser --skip-kernel-load --skip-cache -- "${profile}" 2>&1)"; then
    printf '%s\n' "PASS: $1"
  else
    printf '%s\n' "FAIL: $1: ${out}" >&2
    failed=1
  fi
}

compile_case no_own_rule ''
compile_case child_transition '/{,usr/}bin/bash Cx -> helpers,'
compile_case unconfined_transition '/{,usr/}bin/bash Ux,'

[ "${failed}" -eq 0 ]
