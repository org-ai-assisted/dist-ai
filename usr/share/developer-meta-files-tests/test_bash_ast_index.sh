#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Direct unit test for the dist_ai.bash_ast tree index: repeated queries walk a
## parsed tree once, and return the same nodes in the same order as a direct walk.
## Drives the REAL shipped module through bash_ast_index_probe.py. FAILS CLOSED on
## an absent prerequisite (python3, shfmt).

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

# shellcheck source=../../../../helper-scripts/usr/libexec/helper-scripts/has.bsh
source /usr/libexec/helper-scripts/has.bsh

for tool in python3 shfmt; do
  if ! has "${tool}" ; then
    printf '%s\n' "FATAL: ${tool} not on PATH" >&2
    exit 1
  fi
done

script_dir="$(cd -- "$(dirname -- "$(readlink --canonicalize -- "$0")")" && pwd)"

## Call the +x probe via its own '-Bsu' shebang (no stray .pyc, no user site).
"${script_dir}/bash_ast_index_probe.py"
