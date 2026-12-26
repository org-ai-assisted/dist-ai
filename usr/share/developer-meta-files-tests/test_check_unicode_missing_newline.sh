#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Regression test for dm-check-unicode's missing-newline-at-EOF check. Sources the
## REAL (source-able) gate and drives its functions directly -- no sed-extract, no
## synthetic copy, so the test cannot drift from the code it guards.
##
## Guards THREE properties:
##   1. is_binary_file() detects binary by NUL CONTENT, not by name/suffix -- fixtures
##      chosen so a filename/suffix check cannot pass in its place.
##   2. check_missing_newline() reads NUL-separated filenames (grep --null + process
##      substitution + read -d ''), so a filename CONTAINING a newline is one name, not
##      split into fragments that resolve to other (binary) files and drop the real
##      offender. This is the newline-split bug.
##   3. the newline filter still CALLS is_binary_file -- a binary file missing its final
##      newline is skipped, a text file missing it is caught (binary-skip stays wired).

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
dmf_dir="${DEVELOPER_META_FILES_DIR:-${dm_checkout}/packages/kicksecure/developer-meta-files}"
script="${dmf_dir}/usr/bin/dm-check-unicode"
if [ ! -r "${script}" ]; then
  printf '%s\n' "FATAL: dm-check-unicode not found at '${script}' (set DEVELOPER_META_FILES_DIR or DERIVATIVE_MAKER_DIR)." >&2
  exit 1
fi

## Sourcing the gate sources helper-scripts' check_runtime.bsh (the was_executed
## provider) via HELPER_SCRIPTS_PATH. Prefer a wired value; else the submodule
## sibling of developer-meta-files. Its absence is an ENVIRONMENT bug -> FATAL, not a skip.
if [ -z "${HELPER_SCRIPTS_PATH:-}" ]; then
  HELPER_SCRIPTS_PATH="$(cd -- "${dmf_dir}/.." && pwd)/helper-scripts"
fi
export HELPER_SCRIPTS_PATH
check_runtime="${HELPER_SCRIPTS_PATH}/usr/libexec/helper-scripts/check_runtime.bsh"
if [ ! -r "${check_runtime}" ]; then
  printf '%s\n' "FATAL: check_runtime.bsh not readable at '${check_runtime}' (set HELPER_SCRIPTS_PATH)." >&2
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

## Source the REAL gate. It is guarded (was_executed) so sourcing does NOT run the
## scan; on pre-source-able code this would instead EXECUTE the whole gate -- the
## structural canary for the refactor.
# shellcheck disable=SC1090  # subject path resolved at runtime from DEVELOPER_META_FILES_DIR
source "${script}"

## A file that cannot be read must not hide the matches in the others.
partial_dir="$(mktemp --directory)"
printf '%s\n' 'trailing ' > "${partial_dir}/found"
printf '%s\n' '# vim: set hidden:' > "${partial_dir}/modeline"
mkdir --mode=0000 -- "${partial_dir}/unreadable"
partial_output="$(cd -- "${partial_dir}" && { check_trailing_whitespace || true; check_modelines; } 2>&1)" || true
if [[ "${partial_output}" = *'found:1:'*'modeline:1:'* ]]; then
  pass "matches are shown although one folder is unreadable"
else
  fail "matches are lost if one folder is unreadable: ${partial_output}"
fi
chmod 0700 -- "${partial_dir}/unreadable"
safe-rm --recursive --force -- "${partial_dir}"

if [ "$(type -t is_binary_file)" = 'function' ]; then
  pass "is_binary_file() sourced from dm-check-unicode"
else
  fail "is_binary_file() not defined after sourcing -- gate not source-able or predicate absent"
fi
if [ "$(type -t check_missing_newline)" = 'function' ]; then
  pass "check_missing_newline() sourced from dm-check-unicode"
else
  fail "check_missing_newline() not defined -- the missing-newline check is not a source-able function"
fi

## ACE REGRESSION (declare -gA, not -A): the assoc arrays must stay GLOBAL even
## when the gate is sourced from INSIDE a function. A plain 'declare -A' makes
## git_symlink_paths function-local; it vanishes on return, and the later
## '${git_symlink_paths[name]+_}' on the now-undeclared name makes bash evaluate
## the subscript in ARITHMETIC context -- command execution via a crafted
## filename (e.g. 'a[$(cmd)]'). Done in a subshell that first unsets the arrays,
## so this shell's already-global copy cannot mask a non-global re-declaration.
## The ACE-relevant property is ASSOCIATIVE, not merely set: an indexed array
## '${arr[key]+_}' still arithmetic-evaluates the subscript. So assert the '-A'
## attribute in 'declare -p' (prints 'declare -A name=...'), not just that the name
## is set -- a global INDEXED array would satisfy a bare success and false-pass.
if ( unset git_symlink_paths symlink_whitelist
     source_in_function() {
       # shellcheck disable=SC1090  # subject path resolved at runtime from DEVELOPER_META_FILES_DIR
       source "${script}"
     }
     source_in_function
     [[ "$(declare -p git_symlink_paths 2>/dev/null)" == "declare -A"* ]] ); then
  pass "git_symlink_paths stays a global ASSOCIATIVE array when sourced inside a function (declare -gA)"
else
  fail "git_symlink_paths not a global associative array after in-function source -- indexed/local/missing, arithmetic-eval ACE risk"
fi

tmp_dir="$(mktemp --directory)"
nl_dir=""
cleanup_handler() {
  safe-rm --recursive --force -- "${tmp_dir}"
  if [ -n "${nl_dir}" ]; then
    safe-rm --recursive --force -- "${nl_dir}"
  fi
}
trap cleanup_handler EXIT

## Predicate fixtures. A NUL cannot be a bash argument, so '%s\0' is how the byte is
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

## NEWLINE-SPLIT regression: a file whose NAME contains a newline, text, no final
## newline, must be DETECTED. With the old newline-delimited read its name split into
## 'line' and 'break'; both resolve to the binary decoys below and are skipped, so the
## real offender was dropped and the gate wrongly passed. The NUL decoys are essential:
## without them the fragments would be collected and the gate would fail for the WRONG
## reason, masking the bug.
nl_dir="$(mktemp --directory)"

## Binary decoys named exactly like the split fragments (NUL content, no final newline).
printf '%s' 'x' > "${nl_dir}/line"
printf '%s\0' '' >> "${nl_dir}/line"
printf '%s' 'y' >> "${nl_dir}/line"
printf '%s' 'a' > "${nl_dir}/break"
printf '%s\0' '' >> "${nl_dir}/break"
printf '%s' 'b' >> "${nl_dir}/break"
## The real offender: text, no final newline, name contains a literal newline.
printf '%s' 'no final newline' > "${nl_dir}/"$'line\nbreak'
## A distinct binary file missing its final newline: must NOT be reported, proving
## check_missing_newline still CALLS is_binary_file (binary-skip stays wired).
printf '%s' 'binary' > "${nl_dir}/binary-no-nl.dat"
printf '%s\0' '' >> "${nl_dir}/binary-no-nl.dat"
printf '%s' 'tail' >> "${nl_dir}/binary-no-nl.dat"

## check_missing_newline scans cwd and consults git_symlink_paths; no symlinks here.
# shellcheck disable=SC2034  # consumed by the sourced check_missing_newline via dynamic scope
declare -A git_symlink_paths=()
nl_rc=0
nl_out="$( cd -- "${nl_dir}" && check_missing_newline 2>&1 )" || nl_rc="$?"

if [ "${nl_rc}" -ne 0 ]; then
  pass "a file named with an embedded newline + no final newline is DETECTED (exit ${nl_rc})"
else
  fail "newline-in-name offender NOT detected -- grep -l newline-split regression (gate wrongly passed)"
fi
case "${nl_out}" in
  *$'line\nbreak'*)
    pass "the newline-bearing offender itself is reported (not a split fragment)"
    ;;
  *)
    fail "detection fired but did not name the newline-bearing offender -- caught for the wrong reason"
    ;;
esac
case "${nl_out}" in
  *binary-no-nl.dat*)
    fail "a binary file missing its final newline was reported -- is_binary_file not wired into the newline filter"
    ;;
  *)
    pass "a binary file missing its final newline is skipped (is_binary_file stays wired)"
    ;;
esac

## Findings quote files under review, so escape sequences must not reach the
## terminal, and the finding must still fail the check.
esc_dir="${tmp_dir}/escape"
mkdir -- "${esc_dir}"
printf '%s\n' $'before\e]0;title\aafter ' > "${esc_dir}/trailing"
printf '%s\n' $'before\e]0;title\aafter vim: x' > "${esc_dir}/modeline"
for check_name in check_trailing_whitespace check_modelines; do
  esc_rc=0
  esc_out="$( cd -- "${esc_dir}" && "${check_name}" 2>&1 )" || esc_rc="$?"
  if [ "${esc_rc}" -ne 0 ] && [[ "${esc_out}" = *'before_]0;title_after'* ]] \
    && [[ "${esc_out}" != *[$'\e\a']* ]]; then
    pass "${check_name}: finding reported without escape sequences"
  else
    fail "${check_name}: exit ${esc_rc}, output: $(printf '%q' "${esc_out}")"
  fi
done

if [ "${test_failures}" -ne 0 ]; then
  printf '%s\n' "FAILED: ${test_failures} assertion(s)." >&2
  exit 1
fi
printf '%s\n' "OK: dm-check-unicode missing-newline binary-skip + newline-split."
