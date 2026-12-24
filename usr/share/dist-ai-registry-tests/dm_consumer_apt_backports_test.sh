#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003  -- 3-space indent to match dm_consumer_load_test.sh sibling.

## Regression test for ci/dm-consumer-apt-backports.sh, which aggregates the
## dist-ai-tests.apt-backports opt-in across EVERY component under a monorepo
## repo-root and prints 'true' if ANY opts in, else 'false'. A local
## dist-ai-tests-all --all run enables trixie-backports from this decision; a drift
## here means a backports-only test dep (e.g. debsbom) is never locatable and its
## suite FATALs -- local/VM-red while CI (which honours the same flag) is green.
##
## WHY the edges matter:
## - any-true wins: one component opting in enables backports for the whole run.
## - none -> 'false': a tree with no opt-in must not needlessly add the suite.
## - empty/absent section: a component with no dist-ai-tests section soft-skips.
## - loader failure: a dropped component might have been the one opting in, so the
##   aggregator must exit non-zero (caller warns) while still printing a decision.
##
## Source-tree test: set DIST_AI_REPO, or run it from a checkout. No source tree
## is FATAL (exit 1), not a skip. Needs the apt 'yq', as the loader does. No root,
## no network.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

[ -n "${TMP:-}" ] || TMP=/tmp

script_dir="$(dirname -- "$(readlink --canonicalize -- "$0")")"

repo="${DIST_AI_REPO:-}"
if [ -z "${repo}" ]; then
   candidate="${script_dir}/../../.."
   if [ -f "${candidate}/ci/dm-consumer-apt-backports.sh" ] && [ -d "${candidate}/debian" ]; then
      repo="$(cd -- "${candidate}" && pwd)"
   fi
fi

if [ -z "${repo}" ] || [ ! -f "${repo}/ci/dm-consumer-apt-backports.sh" ]; then
   printf '%s\n' 'FATAL: dm-consumer-apt-backports-test: no dist-ai source tree (set DIST_AI_REPO).' >&2
   exit 1
fi

aggregator="${repo}/ci/dm-consumer-apt-backports.sh"

if ! type -P yq >/dev/null; then
   printf '%s\n' \
      'FAIL: dm-consumer-apt-backports-test: yq not on PATH (apt yq); the aggregator cannot run' >&2
   exit 1
fi

work_dir="$(mktemp --directory -- "${TMP}/dm-consumer-apt-backports-test.XXXXXX")"

## Reached only via the EXIT trap; shellcheck cannot see that path (SC2317).
# shellcheck disable=SC2317
cleanup_work_dir() {
   local rc=$?
   safe-rm --recursive --force -- "${work_dir}" || true
   return "${rc}"
}

trap cleanup_work_dir EXIT

failures=0

fail() {
   printf '%s\n' "FAIL: $1" >&2
   failures=$(( failures + 1 ))
}

## Write a component's .github/dm-consumer.yml under the fake repo-root.
write_component() {
   local name="$1" yml_body="$2" dir
   dir="${root}/packages/${name}/.github"
   mkdir -p -- "${dir}"
   printf '%s' "${yml_body}" > "${dir}/dm-consumer.yml"
}

agg_out="${work_dir}/agg-out"
run_agg() {
   ## Capture the aggregator's stdout to ${agg_out} and set the global agg_rc to its
   ## exit status. NOT via $(...) at the call site -- a command substitution runs this
   ## in a subshell, so agg_rc would never reach the parent (unbound under nounset).
   local root_arg="$1"
   agg_rc=0
   bash -- "${aggregator}" "${root_arg}" >"${agg_out}" 2>/dev/null || agg_rc=$?
}

## ---- any-true wins: one opts in, one does not, one has no section -> 'true' ----
root="${work_dir}/mixed"
mkdir -p -- "${root}"
write_component 'alpha' $'dist-ai-tests:\n  apt-packages: "gcc"\n'
write_component 'bravo' $'dist-ai-tests:\n  apt-packages: "debsbom"\n  apt-backports: true\n'
write_component 'charlie' $'coverity:\n  build-command: "make"\n'
run_agg "${root}"
got="$(cat -- "${agg_out}")"
if [ "${agg_rc}" -ne 0 ]; then
   fail "aggregator exited '${agg_rc}' on a valid repo-root"
fi
if [ "${got}" != 'true' ]; then
   fail "one opt-in component must yield 'true' (got '${got}')"
fi

## ---- none opts in -> 'false', exit 0 ---------------------------------------
root="${work_dir}/none"
mkdir -p -- "${root}"
write_component 'alpha' $'dist-ai-tests:\n  apt-packages: "gcc"\n'
write_component 'bravo' $'dist-ai-tests:\n  apt-packages: "clang"\n'
run_agg "${root}"
got="$(cat -- "${agg_out}")"
if [ "${agg_rc}" -ne 0 ]; then
   fail "no opt-in: aggregator must exit 0 (got '${agg_rc}')"
fi
if [ "${got}" != 'false' ]; then
   fail "no opt-in component must yield 'false' (got '${got}')"
fi

## ---- empty repo-root -> 'false', exit 0 ------------------------------------
root="${work_dir}/empty"
mkdir -p -- "${root}"
run_agg "${root}"
got="$(cat -- "${agg_out}")"
if [ "${agg_rc}" -ne 0 ]; then
   fail "empty repo-root must exit 0 (got '${agg_rc}')"
fi
if [ "${got}" != 'false' ]; then
   fail "empty repo-root must yield 'false' (got '${got}')"
fi

## ---- a per-component loader failure must NOT be swallowed -------------------
## A dropped component might have been the one opting in, so a false 'false' would
## silently disable backports and FATAL that suite. The aggregator must exit non-zero
## while still printing the decision from the components that DID parse: here the
## parseable component opts in, so the decision stays 'true'.
root="${work_dir}/broken"
mkdir -p -- "${root}"
write_component 'ok1' $'dist-ai-tests:\n  apt-backports: true\n'
write_component 'broken' $'dist-ai-tests: ["unterminated flow sequence\n'
run_agg "${root}"
got="$(cat -- "${agg_out}")"
if [ "${agg_rc}" -eq 0 ]; then
   fail "a malformed component's loader failure was swallowed (aggregator exited 0)"
fi
if [ "${got}" != 'true' ]; then
   fail "the parseable opt-in must still yield 'true' in the partial decision (got '${got}')"
fi

## ---- find discovery failure must be FATAL, not a silent 'false' -------------
## Deterministic only as non-root (root bypasses directory permissions).
if [ "$(id -u)" -ne 0 ]; then
   noperm_root="${work_dir}/noperm"
   mkdir -p -- "${noperm_root}/packages/x/.github"
   printf '%s' $'dist-ai-tests:\n  apt-backports: true\n' \
      > "${noperm_root}/packages/x/.github/dm-consumer.yml"
   chmod 000 -- "${noperm_root}/packages/x"
   noperm_rc=0
   bash -- "${aggregator}" "${noperm_root}" >/dev/null 2>&1 || noperm_rc=$?
   chmod 755 -- "${noperm_root}/packages/x"
   if [ "${noperm_rc}" -eq 0 ]; then
      fail "find discovery permission-failure was not propagated (aggregator exited 0)"
   fi
fi

## ---- multiple repo-roots: an opt-in in ANY root (incl. a sibling repo) wins ------
root="${work_dir}/multi-noopt"
mkdir -p -- "${root}"
write_component 'alpha' $'dist-ai-tests:\n  apt-packages: "gcc"\n'
root="${work_dir}/multi-opt"
mkdir -p -- "${root}"
write_component 'bravo' $'dist-ai-tests:\n  apt-backports: true\n'
agg_rc=0
bash -- "${aggregator}" "${work_dir}/multi-noopt" "${work_dir}/multi-opt" >"${agg_out}" 2>/dev/null || agg_rc=$?
got="$(cat -- "${agg_out}")"
if [ "${agg_rc}" -ne 0 ]; then
   fail "multi-root backports aggregation exited '${agg_rc}'"
fi
if [ "${got}" != 'true' ]; then
   fail "an opt-in in a second (sibling) root must yield 'true' (got '${got}')"
fi

## ---- the absolute-path guard REFUSES a non-absolute root (NON-vacuously + isolated) --
## Run from a scratch cwd holding BOTH a './-delete' dir and a canary, so:
##  - '-delete' does NOT fall through the aggregator's [ ! -d ] fallback (the dir exists),
##    leaving ONLY the absolute-path guard before find -- and the canary proves no
##    destructive find ran against the cwd. (A bare '-delete' run in the caller's own cwd
##    would risk the caller's files; isolate it here.)
##  - an ORDINARY EXISTING relative dir ('reldir') is still refused: were the guard gone,
##    find would traverse it and exit 0, so this is what FAILS the test on a guard regression
##    (the old bare '-delete' assertion passed via the -d fallback whether or not the guard
##    existed -- it was vacuous).
guard_cwd="${work_dir}/guard-cwd"
mkdir -p -- "${guard_cwd}/-delete" "${guard_cwd}/reldir"
printf '%s' 'survive' > "${guard_cwd}/canary"
rel_rc=0
( cd -- "${guard_cwd}" && bash -- "${aggregator}" -delete ) >/dev/null 2>&1 || rel_rc=$?
if [ "${rel_rc}" -eq 0 ]; then
   fail "a '-'-leading relative root was accepted (destructive-find footgun)"
fi
if [ ! -e "${guard_cwd}/canary" ]; then
   fail "a '-delete' root reached a destructive find (canary gone -- absolute-path guard missing)"
fi
relexist_rc=0
( cd -- "${guard_cwd}" && bash -- "${aggregator}" reldir ) >/dev/null 2>&1 || relexist_rc=$?
if [ "${relexist_rc}" -eq 0 ]; then
   fail "an EXISTING relative root was accepted (absolute-path guard missing/regressed)"
fi

## ---- a SYMLINKED repo-root is traversed (opt-in not silently dropped) -------------
root="${work_dir}/symreal"
mkdir -p -- "${root}"
write_component 'zeta' $'dist-ai-tests:\n  apt-backports: true\n'
ln -s -- "${work_dir}/symreal" "${work_dir}/symlink"
run_agg "${work_dir}/symlink"
if [ "${agg_rc}" -ne 0 ]; then
   fail "a symlinked opt-in root exited non-zero (got '${agg_rc}')"
fi
sym_got="$(cat -- "${agg_out}")"
if [ "${sym_got}" != 'true' ]; then
   fail "a symlinked opt-in root was not traversed (got $(printf '%q' "${sym_got}"))"
fi

if [ "${failures}" -ne 0 ]; then
   printf '%s\n' "dm-consumer-apt-backports-test: ${failures} failure(s)" >&2
   exit 1
fi
printf '%s\n' 'dm-consumer-apt-backports-test: all assertions passed'
