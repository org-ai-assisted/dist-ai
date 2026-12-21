#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003  ## 3-space indent to match the dm-release-run-tests siblings

## Drives image_gate_hardening_canaries.py against the REAL dm_test_results.image_gate: the OCR-read
## privilege-crossing properties the shell/binary suites cannot isolate (content-mutation TOCTOU
## snapshot, short-magic refusal, trailing-slash clobber, open_checked_write_fd ancestor refusal).
## No tesseract/PIL needed -- it exercises the fd primitives directly. Set IMAGE_GATE_LIB_DIR to a
## pre-fix tree to prove each canary RED.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

test_dir="$(cd -- "$(dirname -- "$(readlink --canonicalize -- "$0")")" && pwd)"

lib_dir="${IMAGE_GATE_LIB_DIR:-}"
if [ -z "${lib_dir}" ]; then
   if [ -d "${test_dir}/../../lib/python3/dist-packages/dm_test_results" ]; then
      lib_dir="${test_dir}/../../lib/python3/dist-packages"
   else
      lib_dir='/usr/lib/python3/dist-packages'
   fi
fi
[ -d "${lib_dir}/dm_test_results" ] || { printf '%s\n' "FATAL: dm_test_results not found under ${lib_dir}" >&2; exit 1; }

canary="${test_dir}/image_gate_hardening_canaries.py"
[ -r "${canary}" ] || { printf '%s\n' "FATAL: canary script not found at ${canary}" >&2; exit 1; }

## Run via the canary's own '#!/usr/bin/python3 -Bsu' shebang (R-193: invoking python3 directly would
## drop those flags). PYTHONPATH selects the module tree (a pre-fix tree for the RED proof).
PYTHONPATH="${lib_dir}${PYTHONPATH:+:${PYTHONPATH}}" "${canary}"
