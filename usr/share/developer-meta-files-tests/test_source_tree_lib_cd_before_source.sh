#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: no-safe-rm (rm -rf of our own mktemp canary dir only)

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
## SCOPE (honest, no bash parser): flags a top-level 'cd' word (bare, or followed by
## whitespace/;/&/|/) ) before the line that sources the lib via either the 'source'
## or the POSIX '.' builtin. A cd buried in a function called before the source, or
## via 'command cd' / 'builtin cd', is NOT modeled -- it does not occur in these
## tools and catching it would need a full parser (no-reinvent). The
## MYDIR="$( cd ... && pwd )" subshell line starts with 'MYDIR=', not 'cd', so it is
## correctly not flagged.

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
## An actual source statement via 'source' OR the POSIX '.' builtin (the '=' in a
## '# shellcheck source=' directive is not whitespace, so that comment is skipped).
discover_re="^[[:space:]]*(source|\\.)[[:space:]].*${lib_basename}"
## A top-level 'cd' as a WHOLE WORD: bare (-> \$HOME), or followed by whitespace or a
## metacharacter. A bare 'cd' / 'cd;' is still a cwd change before the capture.
cd_re='^[[:space:]]*cd([[:space:]]|[;&|)]|$)'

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

## Files whose body sources the lib (source or '.'), excluding the lib itself.
discover_consumers() {
  grep -rlE "${discover_re}" "${1}" 2>/dev/null | grep -v -- "/${lib_basename}\$" | sort || true
}

## Echo "<line>: <text>" for each top-level cd before the source line; 'NO_SOURCE'
## if the source statement cannot be located (a discovered file always has one).
## grep -m1 (NOT 'grep | head -n1') stops grep itself after the first match, so it
## never takes SIGPIPE from a closed pipe on a large consumer -- which under pipefail
## would otherwise wipe the found line number and silently skip the cd-check. A true
## no-match is reported as NO_SOURCE, never masked as empty.
offenders_in() {
  local f="${1}" src
  if ! src="$( grep -m1 -nE "${discover_re}" "${f}" )"; then
    printf '%s\n' 'NO_SOURCE'
    return 0
  fi
  src="${src%%:*}"
  awk -v stop="${src}" -v cd_re="${cd_re}" 'NR<stop && $0 ~ cd_re { print NR": "$0 }' "${f}"
}

## SELF-CANARY: prove the matcher catches the two evasions codex flagged (a
## dot-sourced consumer with cd-before, and a BARE cd before the source) and does
## not false-flag a clean consumer. Runs the SAME discover + offenders logic the
## real scan uses, against synthetic fixtures.
canary="$(mktemp --directory --tmpdir sourcetree-gate-canary.XXXXXX)"
cleanup() {
  rm -rf -- "${canary}"
}
trap cleanup EXIT
cdir="${canary}/usr/bin"
mkdir -p -- "${cdir}"
printf '%s\n' '#!/bin/bash' 'cd -- /' '. "x/source-tree-lib.bsh"'             > "${cdir}/dot-cd-before"
printf '%s\n' '#!/bin/bash' 'cd'       'source "x/source-tree-lib.bsh"'        > "${cdir}/bare-cd-before"
printf '%s\n' '#!/bin/bash' 'source "x/source-tree-lib.bsh"' 'cd -- /'         > "${cdir}/clean"
## Large all-source consumer: a 'grep | head' lookup takes SIGPIPE here and (under
## pipefail) loses the line number; grep -m1 must still resolve it and flag the cd.
{
  printf '%s\n' '#!/bin/bash' 'cd -- /'
  canary_i=0
  while [ "${canary_i}" -lt 200 ]; do
    printf '%s\n' 'source "x/source-tree-lib.bsh"'
    canary_i=$(( canary_i + 1 ))
  done
} > "${cdir}/big-cd-before"

mapfile -t canary_found < <( discover_consumers "${canary}" )
canary_names=" $( printf '%s\n' "${canary_found[@]}" | sed 's#.*/##' | tr '\n' ' ' )"
for want in dot-cd-before bare-cd-before clean big-cd-before; do
  case "${canary_names}" in
    *" ${want} "*)
      continue
      ;;
  esac
  fail "self-canary: consumer '${want}' was NOT discovered (discovery fail-open)"
done
if [ -n "$( offenders_in "${cdir}/dot-cd-before" )" ] && [ "$( offenders_in "${cdir}/dot-cd-before" )" != 'NO_SOURCE' ]; then
  pass "self-canary: dot-sourced consumer with cd-before is flagged"
else
  fail "self-canary: dot-sourced consumer with cd-before EVADED (fail-open)"
fi
if [ -n "$( offenders_in "${cdir}/bare-cd-before" )" ] && [ "$( offenders_in "${cdir}/bare-cd-before" )" != 'NO_SOURCE' ]; then
  pass "self-canary: bare 'cd' before source is flagged"
else
  fail "self-canary: bare 'cd' before source EVADED (fail-open)"
fi
if [ -z "$( offenders_in "${cdir}/clean" )" ]; then
  pass "self-canary: clean consumer (source before cd) is not flagged"
else
  fail "self-canary: clean consumer was wrongly flagged (false positive)"
fi
off_big="$( offenders_in "${cdir}/big-cd-before" )"
if [ -n "${off_big}" ] && [ "${off_big}" != 'NO_SOURCE' ]; then
  pass "self-canary: large all-source consumer still resolves + flags cd-before (no SIGPIPE wipe)"
else
  fail "self-canary: large consumer lost its source line (SIGPIPE/pipefail) and skipped the cd-check"
fi

## REAL scan.
mapfile -t consumers < <( discover_consumers "${dmf_dir}/usr" )
if [ "${#consumers[@]}" -eq 0 ]; then
  fail "no ${lib_basename} consumers found under '${dmf_dir}/usr' -- gate is vacuous (resolution bug?)"
else
  pass "found ${#consumers[@]} ${lib_basename} consumer(s) to check"
fi

for consumer in "${consumers[@]}"; do
  rel="${consumer#"${dmf_dir}"/}"
  off="$( offenders_in "${consumer}" )"
  if [ "${off}" = 'NO_SOURCE' ]; then
    fail "${rel}: discovered as a consumer but its 'source ${lib_basename}' statement could not be located"
  elif [ -n "${off}" ]; then
    fail "${rel}: top-level 'cd' before sourcing ${lib_basename} loses the invocation-pwd capture:"$'\n'"${off}"
  else
    pass "${rel}: sources ${lib_basename} before any top-level cd"
  fi
done

if [ "${test_failures}" -ne 0 ]; then
  printf '%s\n' "FAILED: ${test_failures} assertion(s) (${pass_count} passed)." >&2
  exit 1
fi
printf '%s\n' "OK: all ${lib_basename} consumers source before cd (${pass_count} assertions)."
