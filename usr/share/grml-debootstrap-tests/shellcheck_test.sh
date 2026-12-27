#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## ShellCheck the shipped grml-debootstrap scripts and tests/*.sh at warning
## level. Not covered: debian/, docker/, packer/. 'config' and the stub carry no
## shebang and no .sh suffix, so the files are named here, not discovered.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

if [ -z "${GRML_DEBOOTSTRAP_REPO:-}" ]; then
  printf '%s\n' "SKIP: GRML_DEBOOTSTRAP_REPO is not set (no grml-debootstrap checkout)." >&2
  ## style-ok: allow-skip: target-absent, a grml-debootstrap checkout is the subject under test
  exit 77
fi

cd -- "${GRML_DEBOOTSTRAP_REPO}"

shopt -s nullglob
test_scripts=( tests/*.sh )
shopt -u nullglob
if [ "${#test_scripts[@]}" -eq 0 ]; then
  printf '%s\n' "FAIL: no tests/*.sh in '${GRML_DEBOOTSTRAP_REPO}'" >&2
  exit 1
fi

## 'source=' directives in chroot-script are relative to the repo root.
shellcheck --external-sources --severity=warning -- \
  chroot-script \
  grml-debootstrap \
  config \
  tests/shellcheck-stub-debootstrap-variables \
  "${test_scripts[@]}"

printf '%s\n' "PASS: shellcheck clean ($(( ${#test_scripts[@]} + 4 )) files)"
