#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Direct unit test for dist_ai.gitdiff._repo_root's memoization key: the cache
## must key on (cwd, GIT_DIR, GIT_WORK_TREE), not cwd alone, or a multi-invocation
## harness reusing a cwd under changed hook env gets a stale root and the gate
## scans the wrong repo. Drives the REAL shipped module through
## repo_root_env_key_probe.py -- no copy of the code under test. FAILS CLOSED on
## an absent prerequisite (python3, git): a required tool that vanished must fail
## loudly, not silently stop gating.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

if ! test -r /usr/libexec/helper-scripts/has.bsh ; then
  printf '%s\n' "FATAL: helper-scripts has.bsh is not installed (/usr/libexec/helper-scripts/has.bsh)" >&2
  exit 1
fi
# shellcheck source=../../../../helper-scripts/usr/libexec/helper-scripts/has.bsh
source /usr/libexec/helper-scripts/has.bsh

if ! has python3 ; then
  printf '%s\n' "FATAL: python3 not on PATH" >&2
  exit 1
fi
if ! has git ; then
  printf '%s\n' "FATAL: git not on PATH" >&2
  exit 1
fi

script_dir="$(cd -- "$(dirname -- "$(readlink --canonicalize -- "$0")")" && pwd)"
probe="${script_dir}/repo_root_env_key_probe.py"
if [ ! -r "${probe}" ]; then
  printf '%s\n' "FATAL: probe not found: ${probe}" >&2
  exit 1
fi

## Call the +x probe via its own '-Bsu' shebang (no stray .pyc, no user site).
"${probe}"
