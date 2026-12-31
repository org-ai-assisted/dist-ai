#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## With dist_build_keep_mount_namespace="true", SUDO_TO_ROOT ends with 'nsenter --mount'.
## 'sudo NAME=value command' then runs 'nsenter NAME=value', which fails with exit code 127,
## and only for a build started by a normal user. 'env NAME=value command' works in both cases.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

dm_checkout="${DERIVATIVE_MAKER_DIR:-${HOME}/derivative-maker}"
pattern='\$\{SUDO_TO_ROOT\}"? +[A-Za-z_][A-Za-z0-9_]*='

## The pattern itself.
# shellcheck disable=SC2016  ## literal source text
if ! grep --quiet --extended-regexp -- "${pattern}" <<< 'x | ${SUDO_TO_ROOT} EDITOR=sponge -- visudo'; then
   printf '%s\n' "FAIL: the pattern misses an assignment" >&2
   exit 1
fi
# shellcheck disable=SC2016  ## literal source text
if grep --quiet --extended-regexp -- "${pattern}" <<< 'x | ${SUDO_TO_ROOT} env EDITOR=sponge visudo'; then
   printf '%s\n' "FAIL: the pattern refuses 'env'" >&2
   exit 1
fi

rc=0
found="$(grep --recursive --line-number --extended-regexp -- "${pattern}" \
   "${dm_checkout}/build-steps.d" "${dm_checkout}/help-steps")" || rc=$?
case "${rc}" in
   0)
      printf '%s\n' "FAIL: use 'env' for these assignments:" "${found}" >&2
      exit 1
      ;;
   1)
      printf '%s\n' "OK: no assignment directly after SUDO_TO_ROOT."
      ;;
   *)
      printf '%s\n' "FAIL: cannot search '${dm_checkout}'" >&2
      exit 1
      ;;
esac
