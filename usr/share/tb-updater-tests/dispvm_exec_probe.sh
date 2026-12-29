#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Runs dispvm_exec_probe_inner.sh in a private mount namespace.
## $1: folder with the staged 'tb-updater' and 'helper-scripts' trees.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

here="$(dirname -- "$(readlink -f -- "$0")")"
# shellcheck source=../dm-help-steps-tests/help_steps_test_lib.bsh
source "${here}/../dm-help-steps-tests/help_steps_test_lib.bsh"

if ! mount_namespace_available; then
  printf '%s\n' "NO_MOUNT_NAMESPACE"
  exit 3
fi

inner="${here}/dispvm_exec_probe_inner.sh"
run_in_mount_namespace "${inner}" "${inner}" "$1"
