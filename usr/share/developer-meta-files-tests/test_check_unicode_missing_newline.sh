#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Regression test for dm-check-unicode's missing-newline-at-EOF check NOT
## flagging binary files. That check uses grep --null-data, which defeats grep's
## own --binary-files, so binary content (e.g. a build-cache __pycache__/*.pyc
## left in the tree) was reported as "missing newline" and aborted the gate. The
## fix is an is_binary_file() predicate (NUL-byte detection) that skips binary
## files in the result filter. A newline-at-EOF check is text-only.
##
## Drives the REAL is_binary_file() out of the script (no reimplementation drift),
## mirroring test_check_unicode_whitelist.sh. The gate is not source-able (it runs
## its scan on load), so extract just this self-contained, dependency-free
## predicate and assert: a binary file is classified binary (-> skipped), while a
## text file with no trailing newline is NOT (canary: the check is not a blanket
## skip, it still catches a real missing newline).

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

if [ -n "${DERIVATIVE_MAKER_DIR:-}" ]; then
  dm_checkout="${DERIVATIVE_MAKER_DIR}"
else
  dm_checkout="${HOME}/derivative-maker"
fi
## Standalone dmf component checkout wins (DEVELOPER_META_FILES_DIR); else the
## derivative-maker submodule path.
script="${DEVELOPER_META_FILES_DIR:-${dm_checkout}/packages/kicksecure/developer-meta-files}/usr/bin/dm-check-unicode"
if [ ! -r "${script}" ]; then
  printf '%s\n' "FATAL: dm-check-unicode not found at '${script}' (set DEVELOPER_META_FILES_DIR or DERIVATIVE_MAKER_DIR)." >&2
  exit 1
fi

pass() {
  printf '%s\n' "PASS: $*"
}
test_failures=0
fail() {
  printf '%s\n' "FAIL: $*" >&2
  test_failures=$((test_failures + 1))
}

## Extract the REAL predicate from the script text, so the test cannot drift from
## the code it guards. On pre-fix code (no is_binary_file) the sed matches nothing,
## the function stays undefined, and the structural check below fails -- exactly
## the regression this guards.
unset -f is_binary_file 2>/dev/null || true
eval "$( sed -n '/^is_binary_file()/,/^}/p' -- "${script}" )"

if declare -F is_binary_file >/dev/null; then
  pass "is_binary_file() is defined in dm-check-unicode"

  tmp_dir="$(mktemp --directory)"
  test_cleanup_handler() {
    safe-rm --recursive --force -- "${tmp_dir}"
  }
  trap test_cleanup_handler EXIT

  ## A build-cache .pyc stand-in: a NUL byte, no trailing newline. Built in
  ## pieces so every printf keeps a '%s'/'%s\0' format (R-030); a NUL cannot be a
  ## bash argument, so '%s\0' is how the byte is emitted.
  printf '%s' 'import x' > "${tmp_dir}/fake.pyc"
  printf '%s\0' '' >> "${tmp_dir}/fake.pyc"
  printf '%s' 'compiled' >> "${tmp_dir}/fake.pyc"
  ## Text with NO trailing newline -- a REAL missing-newline issue the gate MUST
  ## still catch (the fix must skip binary only, never blanket-skip text).
  printf '%s' 'no newline here' > "${tmp_dir}/text-no-nl"
  ## Well-formed control: a text file that already ends in a newline.
  printf '%s\n' 'has newline' > "${tmp_dir}/text-nl"
  ## Empty file -- not binary, must not be misclassified.
  true > "${tmp_dir}/empty"

  if is_binary_file "${tmp_dir}/fake.pyc"; then
    pass "a binary file (NUL bytes) is classified binary -> skipped by the newline check"
  else
    fail "a binary file was NOT classified binary -- it would be falsely flagged as missing-newline"
  fi

  ## CANARY: the fix must NOT turn the newline check into a blanket pass. A text
  ## file with no trailing newline must remain NON-binary so the check still flags it.
  if is_binary_file "${tmp_dir}/text-no-nl"; then
    fail "a text file was classified binary -- the missing-newline check would blanket-skip real issues"
  else
    pass "a text file with no trailing newline stays non-binary -> still caught by the newline check"
  fi

  if is_binary_file "${tmp_dir}/text-nl"; then
    fail "a normal text file was misclassified binary"
  else
    pass "a normal text file is non-binary"
  fi

  if is_binary_file "${tmp_dir}/empty"; then
    fail "an empty file was misclassified binary"
  else
    pass "an empty file is non-binary"
  fi
else
  fail "is_binary_file() not defined in dm-check-unicode -- the binary-skip fix is absent"
fi

if [ "${test_failures}" -ne 0 ]; then
  printf '%s\n' "FAILED: ${test_failures} assertion(s)." >&2
  exit 1
fi
printf '%s\n' "OK: dm-check-unicode missing-newline binary-skip."
