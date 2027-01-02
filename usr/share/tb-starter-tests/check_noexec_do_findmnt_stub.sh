#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Stub 'findmnt' for check_noexec_do_test.sh. Prints the scenario's mount
## options (FINDMNT_STUB_OPTIONS), but only for a query by the ID of an existing
## mount: 'findmnt --target' also finds mounts that another mount hides.
## FINDMNT_STUB_RC, when non-zero, models a findmnt that fails.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

rc="${FINDMNT_STUB_RC:-0}"
if [ "${rc}" != "0" ]; then
  exit "${rc}"
fi

mount_id=""
while [ "$#" -gt 0 ]; do
  if [ "$1" = "--id" ]; then
    shift
    mount_id="${1:-}"
    break
  fi
  shift
done

if [ -z "${mount_id}" ] || ! grep --quiet -- "^${mount_id} " /proc/self/mountinfo; then
  exit 1
fi

printf '%s\n' "${FINDMNT_STUB_OPTIONS:-}"
