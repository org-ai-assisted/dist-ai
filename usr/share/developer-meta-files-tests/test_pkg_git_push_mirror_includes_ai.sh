#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Guards dm-packaging-helper-script's AI mirror-push path:
## - pkg_git_push_atomic_mirror (the bot-mirror-ONLY push "for the AI model")
##   MUST push the 'ai' work branch. Regression: the branch universe once omitted
##   'ai' (iterated DM_PUSH_BRANCHES_UNIVERSE = main master trixie), so the batch
##   push silently mirrored no AI work at all -- defeating the function's whole
##   purpose.
## - 'ai' MUST stay OUT of the shared DM_PUSH_BRANCHES_UNIVERSE. The all-remotes
##   path (internal_git_push_atomic_all_remotes) fans that universe out to EVERY
##   remote, including the real upstreams (github-kicksecure / github-whonix);
##   re-adding 'ai' there would leak AI commits upstream -- a standing-rule
##   violation. This test fails if someone "fixes" the gap by widening the shared
##   universe instead of the mirror-only one.
##
## This test asserts push TARGETING (which branch to which remote), NOT the
## push-time commit-signature gate -- internal_git_verify_ref is stubbed below so
## the throwaway commits need no signing key. The destination-url guard and the
## signature gate have their own canary (test_pkg_git_push_mirror_guards.sh).
##
## Sources the REAL script (source-able via was_executed) and drives the REAL
## function against a throwaway git repo. No root, no network, no build, no push
## (dry_run_or_run is overridden with a recording sink).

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

rel='usr/bin/dm-packaging-helper-script'
candidates=()
[ -z "${DM_PACKAGING_HELPER_SCRIPT:-}" ] || candidates+=( "${DM_PACKAGING_HELPER_SCRIPT}" )
[ -z "${DEVELOPER_META_FILES_DIR:-}" ] || candidates+=( "${DEVELOPER_META_FILES_DIR}/${rel}" )
candidates+=( "${dm_checkout}/packages/kicksecure/developer-meta-files/${rel}" )
candidates+=( "/${rel}" )
subject=""
for candidate in "${candidates[@]}"; do
  if [ -r "${candidate}" ]; then
    subject="${candidate}"
    break
  fi
done
if [ -z "${subject}" ]; then
  printf '%s\n' "FATAL: dm-packaging-helper-script not found (set DM_PACKAGING_HELPER_SCRIPT)." >&2
  exit 1
fi

## Scrub inherited git location vars BEFORE sourcing: run from a git hook, an
## inherited GIT_DIR makes every 'git -C "${repo}"' operate on the hook's repo.
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_OBJECT_DIRECTORY \
  GIT_ALTERNATE_OBJECT_DIRECTORIES GIT_COMMON_DIR GIT_NAMESPACE

## Source-safety probe. dm-packaging-helper-script sources its helper-scripts +
## genmkfile SIBLING packages at top level, OUTSIDE the was_executed guard, from a
## dir it derives itself: $HOME/derivative-maker when run from /usr/bin, else five
## levels up from its own usr/bin. So sourcing it needs a FULL derivative-maker
## checkout, not a lone developer-meta-files tree -- otherwise the top-level
## 'source .../helper-scripts/...' aborts THIS test under errexit with only git's
## terse 'No such file'. Mirror that derivation and turn an absent dependency into a
## clear FATAL naming the cause (dist-ai rule: a required dep absent is a loud FATAL).
subject_dir="$(cd -- "$(dirname -- "${subject}")" && pwd)"
if [ "${subject_dir}" = '/usr/bin' ]; then
  dm_src_dir="${HOME}/derivative-maker"
else
  dm_src_dir="$(cd -- "${subject_dir}/../../../../.." 2>/dev/null && pwd)" || dm_src_dir=''
fi
helper_probe="${dm_src_dir}/packages/kicksecure/helper-scripts/usr/libexec/helper-scripts/has.bsh"
if [ -z "${dm_src_dir}" ] || [ ! -r "${helper_probe}" ]; then
  printf '%s\n' "FATAL: cannot source '${subject}': its helper-scripts sibling ('${helper_probe}') is absent. It sources helper-scripts + genmkfile sibling packages at top level, so point DEVELOPER_META_FILES_DIR (or DM_PACKAGING_HELPER_SCRIPT) at a developer-meta-files checkout INSIDE a full derivative-maker tree, or install the helper-scripts package." >&2
  exit 1
fi

## Source the real script. The was_executed guard means sourcing defines its
## functions and globals without running main(); top-level strict mode is armed
## only on the executed path, so this test's own options are unaffected.
# shellcheck disable=SC1090  # subject path resolved at runtime from DEVELOPER_META_FILES_DIR
source "${subject}"

## Fail with a clear cause (not a misleading push assertion) if the resolved
## subject predates the dedicated AI push universe.
if [ -z "${DM_AI_PUSH_BRANCHES_UNIVERSE+x}" ]; then
  printf '%s\n' "FATAL: resolved dm-packaging-helper-script ('${subject}') predates DM_AI_PUSH_BRANCHES_UNIVERSE; point DEVELOPER_META_FILES_DIR at a developer-meta-files checkout that has it." >&2
  exit 1
fi

tmp_root="$(mktemp -d)"
# shellcheck disable=SC2317  # reached only via the EXIT trap
cleanup() {
  safe-rm --recursive --force -- "${tmp_root}"
}
trap cleanup EXIT

## A throwaway repo with the given branches and a bot-mirror remote whose URL
## passes pkg_git_push_atomic_mirror's org-ai-assisted URL whitelist. Nothing
## is ever pushed: dry_run_or_run is overridden below to record, not run.
make_repo() {
  local repo branch
  repo="$(mktemp -d -p "${tmp_root}")"
  git -C "${repo}" init -q -b master
  git -C "${repo}" -c user.name=t -c user.email=t@t commit -q --allow-empty -m init
  for branch in "$@"; do
    [ "${branch}" = "master" ] || git -C "${repo}" branch "${branch}"
  done
  ## DM_GITHUB_MIRROR provided by the sourced dm-packaging-helper-script.
  # shellcheck disable=SC2154
  git -C "${repo}" remote add "${DM_GITHUB_MIRROR}" \
    "git@github.com:${DM_GITHUB_MIRROR}/testrepo.git"
  ## The real upstream remotes the all-remotes path fans out to. The mirror
  ## path must NEVER push here, so their presence is the regression guard: if
  ## the function ever fanned out, their names would surface in the recorded
  ## pushes and the mirror-ONLY assertion below would catch it.
  git -C "${repo}" remote add github-kicksecure "git@github.com:Kicksecure/testrepo.git"
  git -C "${repo}" remote add github-whonix "git@github.com:Whonix/testrepo.git"
  printf '%s\n' "${repo}"
}

## Run the real pkg_git_push_atomic_mirror in ${repo}; echo the command it
## WOULD push (captured by the recording override).
run_mirror_push() {
  local repo="${1}"
  (
    cd -- "${repo}"
    ## Read by the real pkg_git_push_atomic_mirror (derivative-maker skip + messages).
    # shellcheck disable=SC2034
    batch_current_package_reponame='testrepo'
    ## Recording sink (allowed stub): capture the push argv instead of running it.
    # shellcheck disable=SC2317  # invoked indirectly by the sourced function
    dry_run_or_run() { printf '%s\n' "$*"; }
    ## Isolation stub: this test asserts push TARGETING, not the signature gate;
    ## the throwaway tip commits are unsigned. Signature verification has its own
    ## canary (test_pkg_git_push_mirror_guards.sh).
    # shellcheck disable=SC2317  # invoked indirectly by the sourced function
    internal_git_verify_ref() { :; }
    pkg_git_push_atomic_mirror
  )
}

## 1. 'ai' present -> it is pushed, to the mirror remote.
repo_ai="$(make_repo master ai)"
recorded_ai="$(run_mirror_push "${repo_ai}")"
if grep --quiet --fixed-strings -- 'refs/heads/ai:refs/heads/ai' <<< "${recorded_ai}"; then
  pass "pkg_git_push_atomic_mirror pushes the 'ai' branch"
else
  fail "pkg_git_push_atomic_mirror did NOT push 'ai' (recorded: '${recorded_ai}')"
fi

## 2. The push target is the bot mirror org ONLY -- never an upstream remote.
## Both halves matter: the mirror MUST be a target, and NO upstream remote may be.
## A remote name appears in the recorded argv only as a push target (the refspecs
## are 'refs/heads/...', never remote names), so an upstream name surfacing here
## means the function fanned out -- the exact leak the mirror path must prevent.
## DM_GITHUB_MIRROR provided by the sourced dm-packaging-helper-script.
# shellcheck disable=SC2154
mirror_targeted='false'
grep --quiet --extended-regexp -- "(^|[[:space:]])${DM_GITHUB_MIRROR}([[:space:]]|\$)" <<< "${recorded_ai}" \
  && mirror_targeted='true'
upstream_leak=''
for upstream_remote in github-kicksecure github-whonix; do
  if grep --quiet --extended-regexp -- "(^|[[:space:]])${upstream_remote}([[:space:]]|\$)" <<< "${recorded_ai}"; then
    upstream_leak="${upstream_remote}"
    break
  fi
done
if [ "${mirror_targeted}" = 'true' ] && [ -z "${upstream_leak}" ]; then
  pass "mirror push targets the bot mirror org '${DM_GITHUB_MIRROR}' ONLY (no upstream remote)"
elif [ "${mirror_targeted}" != 'true' ]; then
  fail "mirror push did not target '${DM_GITHUB_MIRROR}' (recorded: '${recorded_ai}')"
else
  fail "mirror push leaked to upstream remote '${upstream_leak}' -- must push the mirror ONLY (recorded: '${recorded_ai}')"
fi

## 3. 'ai' is NOT in the shared universe the all-remotes path fans out to
##    upstream. Widening that universe instead of the mirror-only one would leak
##    AI commits to github-kicksecure / github-whonix.
leak='false'
## DM_PUSH_BRANCHES_UNIVERSE provided by the sourced dm-packaging-helper-script.
# shellcheck disable=SC2154
for branch in "${DM_PUSH_BRANCHES_UNIVERSE[@]}"; do
  [ "${branch}" = "ai" ] && leak='true'
done
if [ "${leak}" = 'false' ]; then
  pass "'ai' absent from the shared DM_PUSH_BRANCHES_UNIVERSE (no upstream leak)"
else
  fail "'ai' present in DM_PUSH_BRANCHES_UNIVERSE: the all-remotes path would push it upstream"
fi

printf '%s\n' "${pass_count} pass, ${test_failures} fail, 0 skip"
[ "${test_failures}" -eq 0 ]
