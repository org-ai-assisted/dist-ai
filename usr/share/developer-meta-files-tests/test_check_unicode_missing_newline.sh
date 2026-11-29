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
## Guards TWO halves of the fix so neither can silently regress:
##   1. the REAL is_binary_file() detects binary by NUL CONTENT, not by name --
##      driven out of the script (no reimplementation drift), fixtures chosen so a
##      filename/suffix check cannot pass in its place;
##   2. the gate actually CALLS the predicate in its newline filter -- a
##      defined-but-unwired predicate would let binary files through, the exact
##      false-green a predicate-only test misses.
##
## The gate is not source-able (it runs its scan on load), so the predicate is
## extracted; the extraction is validated as a single column-0 function before
## eval so an over-read cannot execute stray top-level code. A source-able refactor
## (then source instead of extract) is the convention-ideal follow-up.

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
## predicate_src is empty, and the structural check below fails -- exactly the
## regression this guards.
predicate_src="$( sed -n '/^is_binary_file()/,/^}/p' -- "${script}" )"

## The range must capture EXACTLY ONE function ending in a COLUMN-0 '}'. If the
## function's own brace were ever indented, the range would over-read to a later
## column-0 '}', pulling in -- and, on eval, EXECUTING -- intervening top-level
## code. Reject that rather than eval it.
predicate_openers="$( printf '%s\n' "${predicate_src}" | grep -cE '^[A-Za-z_][A-Za-z0-9_]*\(\)' || true )"
predicate_last="$( printf '%s\n' "${predicate_src}" | tail -n 1 )"
if [ -z "${predicate_src}" ]; then
  fail "is_binary_file() not found in dm-check-unicode -- the binary-skip fix is absent"
elif [ "${predicate_openers}" -ne 1 ] || [ "${predicate_last}" != '}' ]; then
  fail "is_binary_file extraction over-read (want one function ending in a column-0 '}'; got ${predicate_openers} opener(s), last line '${predicate_last}')"
else
  unset -f is_binary_file 2>/dev/null || true
  eval "${predicate_src}"
  pass "is_binary_file() extracted cleanly from dm-check-unicode"

  ## INTEGRATION: the gate must CALL the predicate, not merely define it.
  ## References excluding the definition line and any comment line (leading # or ##); empty = defined
  ## but unwired, which would leave the newline check flagging binary files.
  call_lines="$( grep -nE 'is_binary_file' -- "${script}" \
    | grep -vE 'is_binary_file\(\)' \
    | grep -vE ':[[:space:]]*#' || true )"
  if [ -n "${call_lines}" ]; then
    pass "dm-check-unicode CALLS is_binary_file (not just defines it)"
  else
    fail "is_binary_file is defined but never called -- the newline check would still flag binary files"
  fi

  tmp_dir="$(mktemp --directory)"
  test_cleanup_handler() {
    safe-rm --recursive --force -- "${tmp_dir}"
  }
  trap test_cleanup_handler EXIT

  ## Fixtures. A NUL cannot be a bash argument, so '%s\0' is how the byte is
  ## emitted (R-030 keeps every printf to a '%s'/'%s\0'/'%s\n' format).
  ## Binary, build-cache .pyc stand-in: NUL, no trailing newline.
  printf '%s' 'import x' > "${tmp_dir}/fake.pyc"
  printf '%s\0' '' >> "${tmp_dir}/fake.pyc"
  printf '%s' 'compiled' >> "${tmp_dir}/fake.pyc"
  ## Binary with a NEUTRAL name + no trailing newline: forces detection by NUL
  ## CONTENT, not by a '.pyc'/suffix match (an ELF-like stand-in).
  printf '%s' 'ELF' > "${tmp_dir}/blob.bin"
  printf '%s\0' '' >> "${tmp_dir}/blob.bin"
  printf '%s' 'rest' >> "${tmp_dir}/blob.bin"
  ## TEXT file NAMED .pyc, no trailing newline: a suffix check would wrongly call
  ## it binary; it must stay text (and remain a real missing-newline the gate catches).
  printf '%s' 'plain text, no nul' > "${tmp_dir}/looks.pyc"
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

  ## DISCRIMINATION: binary content under a neutral name must be binary, and text
  ## under a .pyc name must NOT -- so a filename/suffix check cannot stand in for
  ## real NUL detection.
  if is_binary_file "${tmp_dir}/blob.bin"; then
    pass "binary content under a neutral name is binary (detection is by NUL, not suffix)"
  else
    fail "binary content under a neutral name was NOT classified binary -- detection keys on the name, not content"
  fi
  if is_binary_file "${tmp_dir}/looks.pyc"; then
    fail "a TEXT file named .pyc was classified binary -- detection keys on the suffix, not content"
  else
    pass "a text file named .pyc stays non-binary -> still caught by the newline check"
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
fi

if [ "${test_failures}" -ne 0 ]; then
  printf '%s\n' "FAILED: ${test_failures} assertion(s)." >&2
  exit 1
fi
printf '%s\n' "OK: dm-check-unicode missing-newline binary-skip."
