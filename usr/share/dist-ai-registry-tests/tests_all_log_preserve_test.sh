#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Regression test for dist-ai-tests-all's DIST_AI_TESTS_LOG_DIR log preservation.
##
## WHY: the per-suite logs are the ONLY record of WHICH suite failed and why. A durable /
## remote-VM run of the whole suite takes ~80 min; if its log dir is mktemp'd and removed on
## exit (the default), a failure cannot be triaged without a full RE-RUN -- the feedback loop
## that mktemp-then-remove destroys. With DIST_AI_TESTS_LOG_DIR set, the run must mktemp an
## UNGUESSABLE subdir under it (symlink-preplant defense kept) and PRESERVE it on exit.
## Canary: the old unconditional remove deletes the subdir even when the env names a home.
##
## Fast: a run whose only suite is skipped exercises the lifecycle without running a suite.
## No root, no network.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

[ -n "${TMP:-}" ] || TMP=/tmp

test_dir="$(cd -- "$(dirname -- "$(readlink --canonicalize -- "$0")")" && pwd)"

subject_resolve="${test_dir}/../dist-ai-tests-common/subject-resolve.bash"
if [ ! -r "${subject_resolve}" ]; then
   subject_resolve='/usr/share/dist-ai-tests-common/subject-resolve.bash'
fi
if [ ! -r "${subject_resolve}" ]; then
   printf '%s\n' "FATAL: subject-resolve.bash not found (checkout or installed)" >&2
   exit 1
fi
# shellcheck source=../dist-ai-tests-common/subject-resolve.bash
source "${subject_resolve}"

ORCH="$(resolve_test_subject DIST_AI_TESTS_ALL_BIN dist-ai-tests-all "${test_dir}")" || exit 1

## The orchestrator leaves a TMPDIR that refuses programs, and the leak check would look in the
## wrong folder.
# shellcheck source=../dist-ai-tests-common/exec-tmpdir.bash
source "${subject_resolve%/*}/exec-tmpdir.bash"
use_exec_tmpdir
scratch="$(mktemp --directory)"
## Reached only via the EXIT trap; shellcheck cannot see that path (SC2317).
# shellcheck disable=SC2317
cleanup_handler() {
   ## Preserve the REAL exit status across the trap: safe-rm is absent on a bare CI runner
   ## (ships with private-ai-config), so as the trap's LAST command its 127 -- or a scratch
   ## already gone -- would clobber a PASSING run under errexit and red CI. Capture rc,
   ## tolerate a cleanup failure (never a safe-rm||rm fallback), restore rc. Same hazard
   ## dist-ai-tests-all's own cleanup_log_dir guards against.
   local rc=$?
   safe-rm --recursive --force -- "${scratch}" || true
   return "${rc}"
}
trap cleanup_handler EXIT

failures=0
fail() {
   printf '%s\n' "FAIL: $1" >&2
   failures=$(( failures + 1 ))
}

## $1: --progress file, $2...: NAME=VALUE. Exit 2 is the orchestrator's verdict for a run that
## executed nothing. Not through env: it takes a path with '=' in it for an assignment.
empty_run() {
   local rc=0 output progress="$1"
   shift
   output="$(
      unset DIST_AI_TESTS_LOG_DIR
      # shellcheck disable=SC2163  # the arguments are NAME=VALUE
      export DIST_AI_IN_SANDBOX=1 "$@"
      "${ORCH}" --component pyte --skip pyte-tests --progress "${progress}" 2>&1
   )" || rc=$?
   if [ "${rc}" -ne 2 ]; then
      fail "an empty run exited ${rc}, expected 2: ${output}"
   fi
}

## ---- preserve ON: an unguessable subdir survives under DIST_AI_TESTS_LOG_DIR -----------
log_home="${scratch}/logs"
empty_run "${log_home}/progress" "DIST_AI_TESTS_LOG_DIR=${log_home}"
if ! grep --quiet -- 'SKIPPED-BY-REQUEST' "${log_home}/progress"; then
   fail "the skipped suite is not named in a --progress file below DIST_AI_TESTS_LOG_DIR"
fi

shopt -s nullglob
preserved=( "${log_home}"/dist-ai-tests-all.* )
shopt -u nullglob
if [ "${#preserved[@]}" -eq 0 ]; then
   fail "DIST_AI_TESTS_LOG_DIR set but no preserved log dir survived (remove-on-exit not gated)"
elif [ ! -d "${preserved[0]}" ]; then
   fail "preserved entry is not a directory: ${preserved[0]}"
fi

## ---- preserve OFF: the default run removes its own log dir ------------------------------
## The removal uses safe-rm, which dist-ai-tests-all deliberately TOLERATES missing on a bare
## CI runner (the dir then legitimately lingers), so only assert removal when safe-rm can
## actually remove -- else this is a false FAIL. Isolate TMPDIR and TMP to a PRIVATE empty dir so a
## CONCURRENT dist-ai-tests-all run's own ${TMP}/dist-ai-tests-all.* is not miscounted as a
## leak, AND unset any ambient DIST_AI_TESTS_LOG_DIR -- the orchestrator that runs this very
## suite EXPORTS it, and inheriting it would silently run this case in PRESERVE mode.
if type -P safe-rm >/dev/null 2>&1; then
   off_tmp="${scratch}/off_tmp"
   mkdir -p -- "${off_tmp}"
   empty_run "${scratch}/progress" "TMPDIR=${off_tmp}" "TMP=${off_tmp}"
   shopt -s nullglob
   leaked=( "${off_tmp}"/dist-ai-tests-all.* )
   shopt -u nullglob
   if [ "${#leaked[@]}" -ne 0 ]; then
      fail "default run left a log dir in a private TMP (remove-on-exit broken): ${leaked[*]}"
   fi
fi

if [ "${failures}" -ne 0 ]; then
   printf '%s\n' "tests-all-log-preserve-test: ${failures} failure(s)" >&2
   exit 1
fi
printf '%s\n' 'tests-all-log-preserve-test: all assertions passed'
