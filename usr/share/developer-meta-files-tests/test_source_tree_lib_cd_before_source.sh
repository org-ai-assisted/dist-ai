#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Static gate: every tool that sources source-tree-lib.bsh must do so BEFORE it
## cd's away from the invocation directory.
##
## source-tree-lib.bsh captures ${PWD} at SOURCE time
## (derivative_maker_invocation_pwd) and offers it as a resolution fallback, so a
## top-level 'cd' before the source records the wrong invocation dir (the install
## bin dir for the /usr/bin copy) and loses a caller's checkout when no override
## is set. This has regressed twice via well-meaning "polish" that moved the cd
## above the source, so a code comment is not enough -- this gate fails on it,
## discipline-free.
##
## SCOPE (honest, no bash parser): flags a top-level 'cd' statement (first token
## on a line) appearing before the 'source .../source-tree-lib.bsh' line. A cd
## buried in a function called before the source is NOT modeled -- it does not
## occur in these tools and catching it would need a full parser (no-reinvent).
## The MYDIR="$( cd ... && pwd )" subshell line starts with 'MYDIR=', not 'cd',
## so it is correctly not flagged.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

dm_checkout="${DERIVATIVE_MAKER_DIR:-${HOME}/derivative-maker}"
dmf_dir="${DEVELOPER_META_FILES_DIR:-${dm_checkout}/packages/kicksecure/developer-meta-files}"
if [ ! -d "${dmf_dir}/usr" ]; then
  printf '%s\n' "FATAL: developer-meta-files checkout not found at '${dmf_dir}' (set DEVELOPER_META_FILES_DIR or DERIVATIVE_MAKER_DIR)." >&2
  exit 1
fi

lib_basename='source-tree-lib.bsh'

pass_count=0
pass() {
  pass_count=$(( pass_count + 1 ))
  printf '%s\n' "PASS: $*"
}
test_failures=0
fail() {
  test_failures=$(( test_failures + 1 ))
  printf '%s\n' "FAIL: $*" >&2
}

## Consumers: files whose body has an actual 'source ... source-tree-lib.bsh'
## statement (the '=' in a '# shellcheck source=' directive is not a space, so
## that comment is not matched); the library itself is excluded by path.
mapfile -t consumers < <(
  grep -rlE "^[[:space:]]*source[[:space:]].*${lib_basename}" "${dmf_dir}/usr" 2>/dev/null \
    | grep -v -- "/${lib_basename}\$" \
    | sort
)

if [ "${#consumers[@]}" -eq 0 ]; then
  fail "no ${lib_basename} consumers found under '${dmf_dir}/usr' -- gate is vacuous (resolution bug?)"
else
  pass "found ${#consumers[@]} ${lib_basename} consumer(s) to check"
fi

for consumer in "${consumers[@]}"; do
  rel="${consumer#"${dmf_dir}"/}"
  src_line="$( grep -nE "^[[:space:]]*source[[:space:]].*${lib_basename}" "${consumer}" | head -n1 | cut -d: -f1 )" || src_line=""
  if [ -z "${src_line}" ]; then
    fail "${rel}: discovered as a consumer but its 'source ${lib_basename}' statement could not be located"
    continue
  fi
  offending="$( awk -v stop="${src_line}" 'NR<stop && /^[[:space:]]*cd[[:space:]]/ { print NR": "$0 }' "${consumer}" )"
  if [ -n "${offending}" ]; then
    fail "${rel}: top-level 'cd' before 'source ${lib_basename}' (line ${src_line}) loses the invocation-pwd capture:"$'\n'"${offending}"
  else
    pass "${rel}: sources ${lib_basename} before any top-level cd"
  fi
done

if [ "${test_failures}" -ne 0 ]; then
  printf '%s\n' "FAILED: ${test_failures} assertion(s) (${pass_count} passed)." >&2
  exit 1
fi
printf '%s\n' "OK: all ${lib_basename} consumers source before cd (${pass_count} assertions)."
