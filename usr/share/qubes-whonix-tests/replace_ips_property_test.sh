#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## replace-ips property lane for qubes-whonix: a thin wrapper so the suite's
## *_test.sh glob runs the hypothesis property checks that drive the real
## script. Forwards the check's exit code (0 pass / 1 fail) to the runner.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

script_dir="$(dirname -- "$(readlink --canonicalize -- "$0")")"

rc=0
"${script_dir}/replace_ips_property_test.py" "$@" || rc=$?
exit "${rc}"
