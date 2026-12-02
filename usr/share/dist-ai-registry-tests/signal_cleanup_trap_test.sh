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
child_rc=0 child_ran_count=0 child_continued=no
run_child() {
  local label="$1" trap_setup="$2" dir script
  dir="${work}/${label}"
  mkdir -- "${dir}"
  script="${dir}/child.sh"
  ## The child-script body is LITERAL text -- `${dir}` is expanded in the CHILD (it sets its own
  ## `dir=` first), never here, so these are deliberately single-quoted.
  {
    printf '%s\n' '#!/bin/bash'
    printf '%s\n' "dir='${dir}'"
    printf '%s\n' "source '${lib}'"
    # shellcheck disable=SC2016  ## literal child-script text; ${dir} expands in the child
    printf '%s\n' 'cleanup() { printf x >> "${dir}/ran"; }'
    printf '%s\n' "${trap_setup}"
    # shellcheck disable=SC2016  ## literal child-script text; ${dir} expands in the child
    printf '%s\n' 'printf started > "${dir}/started"'
    printf '%s\n' 'sleep 3'
    # shellcheck disable=SC2016  ## literal child-script text; ${dir} expands in the child
    printf '%s\n' 'printf continued > "${dir}/continued"'
  } > "${script}"

  bash "${script}" &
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

if [ "${failures}" -ne 0 ]; then
  printf '%s\n' "FAILED: ${failures} assertion(s)." >&2
  exit 1
fi
printf '%s\n' "OK: dist_ai_trap_cleanup signal-termination regressions."
