#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Regression: dist_ai_trap_cleanup (dist-ai-tests-common/signal-cleanup.bash) must make a script
## TERMINATE on SIGTERM/SIGINT (exit 143/130) after running cleanup ONCE -- not swallow the signal.
## A bare `trap cleanup EXIT INT TERM` runs cleanup then CONTINUES execution (and re-runs cleanup
## on EXIT), which can march a killed hung test on to a false PASS. The CANARY below runs that
## bad pattern and pins that it DOES continue (writes the post-signal marker, exits 0) WHERE the
## helper exits 143 and never continues -- if the helper ever regresses to the bad shape, this fails.
## It ALSO pins the errexit contract: under a caller's `set -o errexit` a non-zero command inside
## cleanup must not abort cleanup or replace the 143/130 exit with its own status (assertion 3), the
## cleanup callback must see the pending status in $?, and a cleanup assigning a plain `rc` must not
## clobber the preserved exit via dynamic scoping (assertion 4). A non-identifier cleanup name is
## refused, since it is interpolated into the eval'd EXIT trap string (assertion 5). The preserved
## status also survives a cleanup that rewrites positional params (a DEBUG-trap `set --`, assertion
## 6), a 0-argument call is reported rather than aborting under nounset (assertion 7), extra arguments
## are refused (assertion 8), and the generated child sources the lib from a path containing a single
## quote (assertion 9).
## The child's `sleep` models a FINITE foreground command (the signal is handled when it returns);
## this tests the swallow-vs-terminate contract, NOT interrupting a hung foreground command (bash
## defers a trap until the running command returns -- out of the helper's scope, see signal-cleanup.bash).

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

test_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
## usr/share/dist-ai-registry-tests -> repo root is three levels up (installed: '/').
repo="${DIST_AI_REPO:-${test_dir}/../../..}"
lib="${repo}/usr/share/dist-ai-tests-common/signal-cleanup.bash"
[ -r "${lib}" ] || { printf '%s\n' "FATAL: signal-cleanup.bash not found: ${lib}" >&2; exit 1; }

failures=0
pass() { printf '%s\n' "PASS: $*"; }
fail() { printf '%s\n' "FAIL: $*" >&2; failures=$(( failures + 1 )); }

work="$(mktemp --directory)"
cleanup_outer() { safe-rm --recursive --force -- "${work}" 2>/dev/null || true; }
trap cleanup_outer EXIT

## Drive the child to a known pre-signal point, SIGTERM it, and report via the globals below
## what the trap <trap_setup> actually did under the signal. cleanup APPENDS one byte per call
## so child_ran_count catches a DOUBLE cleanup (the bad pattern runs it on the signal AND again
## on EXIT) -- the helper must run it exactly once.
## run_child <label> <trap_setup> [strict] [cleanup_extra] [cleanup_prefix]: strict=yes emits the
## caller's `set -o errexit` + inherit_errexit; cleanup_prefix runs FIRST inside cleanup() (e.g. to
## record $? at entry) and cleanup_extra LAST (e.g. a failing command, or an `rc=0` clobber), to
## exercise cleanup under errexit and the wrapper's $?-visibility + variable hygiene.
child_rc=0 child_ran_count=0 child_continued=no
run_child() {
  local label="$1" trap_setup="$2" strict="${3:-no}" cleanup_extra="${4:-}" cleanup_prefix="${5:-}" dir script cleanup_body
  dir="${work}/${label}"
  mkdir -- "${dir}"
  script="${dir}/child.sh"
  # shellcheck disable=SC2016  ## literal child-script text; ${dir} expands in the child
  cleanup_body='printf x >> "${dir}/ran"'
  [ -z "${cleanup_prefix}" ] || cleanup_body="${cleanup_prefix}; ${cleanup_body}"
  [ -z "${cleanup_extra}" ] || cleanup_body="${cleanup_body}; ${cleanup_extra}"
  ## The child-script body is LITERAL text -- `${dir}` is expanded in the CHILD (it sets its own
  ## `dir=` first), never here, so these are deliberately single-quoted.
  {
    printf '%s\n' '#!/bin/bash'
    printf '%s\n' "dir='${dir}'"
    if [ "${strict}" = yes ]; then
      printf '%s\n' 'set -o errexit'
      printf '%s\n' 'shopt -s inherit_errexit'
    fi
    # shellcheck disable=SC2016  ## literal child text; $1 is the lib path, passed as the child's argv
    printf '%s\n' 'source "$1"'  ## not `source '\''${lib}'\''`: a `'\''`-containing checkout path would break the literal
    ## cleanup_body carries literal ${dir}/ran (expanded in the child) plus any cleanup_extra.
    printf '%s\n' "cleanup() { ${cleanup_body}; }"
    printf '%s\n' "${trap_setup}"
    # shellcheck disable=SC2016  ## literal child-script text; ${dir} expands in the child
    printf '%s\n' 'printf started > "${dir}/started"'
    printf '%s\n' 'sleep 3'
    # shellcheck disable=SC2016  ## literal child-script text; ${dir} expands in the child
    printf '%s\n' 'printf continued > "${dir}/continued"'
  } > "${script}"

  bash "${script}" "${lib}" &
  local child_pid="$!"
  ## Wait until the child has armed its trap and entered the sleep (bounded).
  local waited=0
  while [ ! -f "${dir}/started" ]; do
    sleep 0.05
    waited=$(( waited + 1 ))
    if [ "${waited}" -gt 200 ]; then
      fail "${label}: child never reached 'started'"
      kill -KILL "${child_pid}" 2>/dev/null || true
      wait "${child_pid}" 2>/dev/null || true
      child_rc=-1 child_ran_count=0 child_continued=no
      return 0
    fi
  done

  kill -TERM "${child_pid}" 2>/dev/null || true
  child_rc=0
  wait "${child_pid}" 2>/dev/null || child_rc=$?
  if [ -f "${dir}/ran" ]; then
    child_ran_count="$(wc -c < "${dir}/ran" | tr -d ' ')"
  else
    child_ran_count=0
  fi
  [ -f "${dir}/continued" ] && child_continued=yes || child_continued=no
}

## 1. The helper: SIGTERM -> cleanup runs EXACTLY ONCE, script exits 143, does NOT continue.
run_child helper "dist_ai_trap_cleanup cleanup"
if [ "${child_rc}" -eq 143 ] && [ "${child_ran_count}" -eq 1 ] && [ "${child_continued}" = no ]; then
  pass "helper: SIGTERM runs cleanup exactly once then exits 143 without continuing"
else
  fail "helper: expected rc=143 ran_count=1 continued=no; got rc=${child_rc} ran_count=${child_ran_count} continued=${child_continued}"
fi

## 2. CANARY: the bad `trap cleanup EXIT INT TERM` swallows SIGTERM -- cleanup runs on the signal,
## the script CONTINUES past the sleep, THEN cleanup runs a SECOND time on EXIT (count=2) and it
## exits 0. Pins both halves of the bug (swallow-and-continue + double cleanup).
run_child badtrap "trap cleanup EXIT INT TERM"
if [ "${child_continued}" = yes ] && [ "${child_rc}" -ne 143 ] && [ "${child_ran_count}" -eq 2 ]; then
  pass "canary: a bare EXIT INT TERM trap swallows the signal (continues, exits ${child_rc}, cleanup runs twice)"
else
  fail "canary: bad trap did not swallow/double-run (rc=${child_rc} continued=${child_continued} ran_count=${child_ran_count}); check not real"
fi

## 3. errexit caller: under `set -o errexit` + inherit_errexit a FAILING command inside cleanup must
## neither abort the rest of cleanup nor replace the signal's exit code. cleanup is `printf x; false;
## printf x` -- a failing command (models a safe-rm/kill that returns non-zero) with a byte on EITHER
## side -- so ran_count=2 proves cleanup ran PAST the failure and rc=143 proves the signal status
## survived. The OLD helper (cleanup run directly in the EXIT trap) aborts at `false` under errexit:
## ran_count=1, exits 1 not 143 -- this assertion FAILS on it, so it is a real canary.
# shellcheck disable=SC2016  ## literal cleanup_extra; ${dir} expands in the child
run_child errexit_fail "dist_ai_trap_cleanup cleanup" yes 'false; printf x >> "${dir}/ran"'
if [ "${child_rc}" -eq 143 ] && [ "${child_ran_count}" -eq 2 ] && [ "${child_continued}" = no ]; then
  pass "errexit caller: a failing cleanup command neither aborts cleanup nor masks the 143 exit (ran twice, exit 143)"
else
  fail "errexit caller: expected rc=143 ran_count=2 continued=no; got rc=${child_rc} ran_count=${child_ran_count} continued=${child_continued}"
fi

## 4. Wrapper variable hygiene + $?-visibility. The cleanup callback must SEE the pending status in
## $? (as a bare EXIT trap would), and a cleanup assigning a plain `rc` must NOT clobber the signal
## exit (bash locals are dynamically scoped, so a naive wrapper local named `rc` would be reachable
## -- the wrapper namespaces it). cleanup records $? FIRST, then assigns `rc=0`. OLD-fix regressions:
## a `local rc=$?` wrapper makes the recorded status 0; a `local rc` (un-namespaced) exits 0 here.
# shellcheck disable=SC2016  ## literal cleanup prefix/extra; $? and ${dir} expand in the child
run_child errexit_vars "dist_ai_trap_cleanup cleanup" yes 'rc=0' 'printf "%s" "$?" > "${dir}/seen_status"'
seen_status="$(cat -- "${work}/errexit_vars/seen_status" 2>/dev/null || printf '%s' MISSING)"
if [ "${child_rc}" -eq 143 ] && [ "${seen_status}" = 143 ]; then
  pass "errexit caller: signal exit survives a cleanup 'rc=0' clobber and cleanup sees \$?=143"
else
  fail "errexit caller: expected rc=143 seen_status=143; got rc=${child_rc} seen_status=${seen_status}"
fi

## 5. dist_ai_trap_cleanup must REJECT a non-identifier cleanup name. The name is interpolated into
## the EXIT trap string that `trap` later EVALUATES, so a `$(...)` name would inject code. Run the
## call in a subshell: if it WRONGLY installs the trap, the subshell's own exit fires it and the
## injected command creates the marker. Assert non-zero return AND no injection.
inj_marker="${work}/injected"
inj_rc=0
# shellcheck source=../dist-ai-tests-common/signal-cleanup.bash
( source "${lib}"; dist_ai_trap_cleanup "\$(printf pwned > '${inj_marker}') cleanup"; ) >/dev/null 2>&1 || inj_rc=$?
if [ "${inj_rc}" -ne 0 ] && [ ! -e "${inj_marker}" ]; then
  pass "dist_ai_trap_cleanup rejects a non-identifier cleanup name (no command injected)"
else
  injected=no; [ -e "${inj_marker}" ] && injected=yes
  fail "dist_ai_trap_cleanup accepted a non-identifier name (rc=${inj_rc}, injected=${injected})"
fi

## 6. The preserved signal status must survive a cleanup that mutates POSITIONAL parameters in the
## wrapper's scope. cleanup installs a DEBUG trap running `set --`; it fires in dist_ai_invoke_cleanup
## AFTER cleanup returns and BEFORE the final `exit`. A wrapper carrying the status in a positional
## `$2` sees `$2` rewritten and exits 0/corrupt; the fix holds the status in a READONLY local, immune
## to positional mutation. OLD-fix regression (status in $2): rc=0 here, so this assertion FAILS.
run_child posparam_corrupt "dist_ai_trap_cleanup cleanup" yes 'trap "set -- ignored 0" DEBUG'
if [ "${child_rc}" -eq 143 ] && [ "${child_ran_count}" -eq 1 ] && [ "${child_continued}" = no ]; then
  pass "signal status survives a cleanup that rewrites positional params via a DEBUG trap (exit 143)"
else
  fail "posparam corrupt: expected rc=143 ran_count=1 continued=no; got rc=${child_rc} ran_count=${child_ran_count} continued=${child_continued}"
fi

## 7. A 0-argument call must RETURN 1, not abort the caller, under `set -o nounset`. An unguarded
## `local cleanup_fn="$1"` triggers a FATAL unbound-variable abort that `||` does NOT catch, so it
## kills the caller before it can handle the error. A subshell `( ... ) || rc=$?` would MASK this (the
## abort just exits the subshell, caught by the parent) -- so drive a real child shell that guards the
## call with `|| rc=$?` and prints a survival marker AFTER it. The child reaches the marker iff the
## call returned. OLD-fix regression (unguarded $1): the child dies, prints no marker -> this FAILS.
zero_dir="${work}/zeroarg"
mkdir -- "${zero_dir}"
zero_script="${zero_dir}/child.sh"
{
  printf '%s\n' '#!/bin/bash' 'set -o nounset'
  # shellcheck disable=SC2016  ## literal child text; $1 is the lib path, passed as the child's argv
  printf '%s\n' 'source "$1"'
  # shellcheck disable=SC2016  ## literal child text; ${rc}/$? expand in the child
  printf '%s\n' 'rc=0; dist_ai_trap_cleanup || rc=$?; printf "survived rc=%s" "${rc}"'
} > "${zero_script}"
## `|| zero_rc=$?` (not `; zero_rc=$?`): the child aborts non-zero on the OLD helper, and a bare
## `var=$(child)` under this test's errexit would then abort the TEST instead of letting the `if`
## report the FAIL. The LHS-of-`||` form suppresses errexit and captures the child's exit.
zero_rc=0
zero_out="$(bash "${zero_script}" "${lib}" 2>/dev/null)" || zero_rc=$?
if [ "${zero_out}" = "survived rc=1" ] && [ "${zero_rc}" -eq 0 ]; then
  pass "dist_ai_trap_cleanup reports a 0-argument call (return 1) without aborting the caller under nounset"
else
  fail "0-arg: expected 'survived rc=1' rc 0; got out='${zero_out}' rc=${zero_rc} (caller aborted on unbound \$1?)"
fi

## 8. dist_ai_trap_cleanup must take EXACTLY one argument. Extra args would otherwise be dropped
## silently -- `dist_ai_trap_cleanup rm -rf x` installing a bare `rm` is a dangerous surprise. A child
## guards a 2-arg call with `|| rc=$?` and prints rc. OLD-fix regression (no `$# -ne 1` check): the
## call returns 0 and installs a bare trap -> prints argc_rc=0, so this FAILS.
argc_dir="${work}/argc"
mkdir -- "${argc_dir}"
argc_script="${argc_dir}/child.sh"
{
  printf '%s\n' '#!/bin/bash'
  # shellcheck disable=SC2016  ## literal child text; $1 is the lib path, passed as the child's argv
  printf '%s\n' 'source "$1"'
  # shellcheck disable=SC2016  ## literal child text; ${rc}/$? expand in the child
  printf '%s\n' 'cleanup() { :; }; rc=0; dist_ai_trap_cleanup cleanup extra || rc=$?; printf "argc_rc=%s" "${rc}"'
} > "${argc_script}"
argc_rc=0
argc_out="$(bash "${argc_script}" "${lib}" 2>/dev/null)" || argc_rc=$?
if [ "${argc_out}" = "argc_rc=1" ]; then
  pass "dist_ai_trap_cleanup rejects a call with extra arguments (return 1)"
else
  fail "extra-args: expected argc_rc=1; got out='${argc_out}' rc=${argc_rc}"
fi

## 9. run_child's GENERATED child must source the lib even when the checkout path contains a single
## quote -- the real production hazard (DIST_AI_REPO on a `'`-containing path). Point `lib` at a
## `'`-containing symlink to the REAL lib (no synthetic copy) and drive the basic helper assertion
## through run_child. OLD-fix regression (`source '${lib}'` interpolation): the child dies on the quote
## and never reaches 'started', so run_child reports child_rc=-1 and this FAILS.
odd_dir="${work}/od'd"
mkdir -- "${odd_dir}"
odd_lib="${odd_dir}/signal-cleanup.bash"
ln --symbolic -- "${lib}" "${odd_lib}"
saved_lib="${lib}"
lib="${odd_lib}"
run_child oddpath "dist_ai_trap_cleanup cleanup"
lib="${saved_lib}"
if [ "${child_rc}" -eq 143 ] && [ "${child_ran_count}" -eq 1 ]; then
  pass "run_child sources the lib from a path containing a single quote (positional-arg source)"
else
  fail "apostrophe path: expected rc=143 ran_count=1; got rc=${child_rc} ran_count=${child_ran_count}"
fi

if [ "${failures}" -ne 0 ]; then
  printf '%s\n' "FAILED: ${failures} assertion(s)." >&2
  exit 1
fi
printf '%s\n' "OK: dist_ai_trap_cleanup signal-termination regressions."
