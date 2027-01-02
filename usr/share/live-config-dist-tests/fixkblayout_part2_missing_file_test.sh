#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## fixkblayout-part2 explains a missing keyboard layout file, instead of ending with an unbound
## variable error.
##
## Runs the real script. No root, no network.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

# shellcheck source=../dist-ai-tests-common/harness.bash
source "$(dirname -- "$(readlink --canonicalize -- "$0")")/../dist-ai-tests-common/harness.bash"

[ -v LIVE_CONFIG_DIST_REPO ] || LIVE_CONFIG_DIST_REPO=""
subject="${LIVE_CONFIG_DIST_REPO}/usr/libexec/live-config-dist/fixkblayout-part2"
if [ ! -r "${subject}" ]; then
  printf '%s\n' "FATAL: '${subject}' not found -- set LIVE_CONFIG_DIST_REPO to a checkout" >&2
  exit 1
fi
if [ -e '/fixkblayout.live-config-dist' ]; then
  printf '%s\n' "FATAL: '/fixkblayout.live-config-dist' exists on this system" >&2
  exit 1
fi

rc=0
output="$(bash -- "${subject}" 2>&1)" || rc=$?
check_eq "${rc}" '1' 'exit code'
if [[ "${output}" = *'Absent or corrupt keyboard layout information'* ]]; then
  pass 'names the missing keyboard layout information'
else
  fail "wrong message: ${output}"
fi

harness_summary
exit "$(harness_rc)"
