#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Regression: the TERMINALS env var must be membership-checked against DEFAULT_TERMINALS before it
## reaches shoot(), exactly as --only and the CASES env var already are. shoot() concatenates ${e}
## straight into `safe-rm --force "${out}/${e}.${case}..."` (the discard paths AND the no-window
## early-return), so an unvalidated traversal token (e.g. TERMINALS='../../../x', which `type -P`
## resolves relative to CWD and accepts as executable) would run safe-rm on a path OUTSIDE shots/.
## --only and CASES were guarded; the env TERMINALS path was not -- and the stale-shot cleanup added
## to the no-window early-return made that gap reachable without a mapped window.
##
## Drives the REAL script with a traversal TERMINALS token and asserts it is rejected (exit 2, with
## the "unknown terminal" diagnostic) BEFORE any capture work -- the guard runs first, so no
## compositor / payload generation is needed and this is hermetic (no display, milliseconds). FAILS
## on the pre-fix code, which accepted the token (exit != 2, no diagnostic) and would reach safe-rm.
##
## Subject: comparison-capture.sh, resolved from SECURE_TERMINAL_SHOTS_DIR, a checkout default, or
## the installed path. Absent -> exit 1 (FATAL): a required subject is an environment bug (R-220).

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

script_dir="$(dirname -- "$(readlink --canonicalize -- "$0")")"

cap=''
for cand in \
  "${SECURE_TERMINAL_SHOTS_DIR:-}/comparison-capture.sh" \
  "${script_dir}/../secure-terminal-shots/comparison-capture.sh" \
  "${script_dir}/../../share/secure-terminal-shots/comparison-capture.sh" \
  '/usr/share/secure-terminal-shots/comparison-capture.sh'; do
  if [ -n "${cand}" ] && [ -f "${cand}" ]; then
    cap="$(readlink --canonicalize -- "${cand}")"
    break
  fi
done
if [ -z "${cap}" ]; then
  printf '%s\n' 'FATAL: comparison-capture.sh not found (set SECURE_TERMINAL_SHOTS_DIR)' >&2
  exit 1
fi

pass=0
fail=0
check() {  ## $1=got $2=want $3=label
  if [ "$1" = "$2" ]; then
    printf '%s\n' "PASS: $3"
    pass=$(( pass + 1 ))
  else
    printf '%s\n' "FAIL: $3"
    printf '%s\n' "  got : $1"
    printf '%s\n' "  want: $2"
    fail=$(( fail + 1 ))
  fi
}

tmp="$(mktemp --directory)"
cleanup() { safe-rm --recursive --force -- "${tmp}" 2>/dev/null || true; }
trap cleanup EXIT

## A victim outside any shots/ dir: an EXECUTABLE 'terminal' (so `type -P` + `[ -x ]` accept the
## token on the pre-fix path) plus its would-be shot files. The traversal token is a relative path
## from CWD (the script runs from its own dir / $HOME); point it at the victim so the pre-fix code
## would resolve + delete the victim's shot files, while the fixed code rejects it before safe-rm.
victim="${tmp}/victim"
mkdir --parents -- "${victim}"
ln --symbolic -- /bin/true "${victim}/target"
touch -- "${victim}/target.escape.png" "${victim}/target.escape.webp" "${victim}/target.escape.avif"
## A relative traversal path from CWD to the executable victim: `type -P` resolves it (the pre-fix
## path accepts it as an executable terminal); the fixed guard rejects it as a non-member first.
## --no-symlinks keeps the token pointing at the symlink path, not its /bin/true target.
token="$(realpath --no-symlinks --relative-to="${PWD}" -- "${victim}/target")"

out=''
rc=0
out="$(TERMINALS="${token}" CASES='escape' "${cap}" --no-st 2>&1)" || rc="$?"

## Rejected with the dedicated hard-error exit (2), not accepted (0) and not some other failure.
check "${rc}" '2' 'a traversal TERMINALS token is rejected with exit 2'

## The rejection is the TERMINALS guard specifically (names the var), not an incidental later error.
## case-match the captured string (no `grep --quiet` consuming a pipe); the diagnostic reads
## "unknown terminal '<token>' in TERMINALS (known: ...)", so both substrings appear in order.
case "${out}" in
  *"unknown terminal"*"in TERMINALS"*)
    check present present 'rejection names the unknown TERMINALS token'
    ;;
  *)
    printf '%s\n' "  script output was: ${out}" >&2
    check absent present 'rejection names the unknown TERMINALS token'
    ;;
esac

## The guard runs BEFORE any capture work: no payload generation, no compositor bringup.
case "${out}" in
  *"wrote "*"payload"*|*labwc*)
    check reached-work rejected-first 'guard rejects before payload-gen / compositor bringup'
    ;;
  *)
    check rejected-first rejected-first 'guard rejects before payload-gen / compositor bringup'
    ;;
esac

## No file outside shots/ was deleted.
survivors=''
for ext in png webp avif; do
  [ -e "${victim}/target.escape.${ext}" ] || survivors="${survivors:+${survivors} }MISSING:${ext}"
done
check "${survivors}" '' 'no victim file outside shots/ was deleted'

printf '%s\n' '' "${pass} pass, ${fail} fail, 0 skip"
if [ "${fail}" -ne 0 ]; then
  exit 1
fi
printf '%s\n' 'OK: TERMINALS traversal token rejected before reaching safe-rm'
