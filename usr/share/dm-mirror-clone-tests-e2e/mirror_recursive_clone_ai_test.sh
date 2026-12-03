#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## e2e: the published fork mirror's derivative-maker 'ai' branch MUST recursively
## clone clean -- every submodule gitlink pinned on parent 'ai' reachable on its
## resolved fork remote. This is the invariant the whole fork workflow relies on:
## 'ai' is the clean workflow branch, pinned ONLY to published (CI-fetchable) fork
## 'ai' tips. (Parent 'master' mirrors upstream Kicksecure/Whonix verbatim, INCLUDING
## upstream's own stale one-sided gitlink bumps, so 'master' is NOT expected to
## recursively clone -- that is the operator's 'not our ref <sha>' report, an
## accepted property of the mirror, not a bug. See the SKILL.md note and the
## test_pkg_git_push_unsigned_includes_ai.sh regression in developer-meta-files-tests.)
##
## Reproduces the operator report AND guards the fix: if a future parent-'ai'
## re-pin ever lands an unpublished / unreachable submodule gitlink, the recursive
## clone here fails -- the same 'not our ref' this test's clean-'ai' baseline must
## never show.
##
## NETWORK e2e: clones ~60 submodules from github over the wire. Unreachable github
## or absent git -> SKIP env-unmet (78), never a false FAIL. Runs the REAL mirror
## config the cloned tree ships (ci/configure-fork-mirror), nothing hand-rolled.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

suite_exit_helper="$(dirname -- "$(readlink --canonicalize -- "${BASH_SOURCE[0]}")")/../dist-ai-tests-common/suite-exit.bash"
[ -r "${suite_exit_helper}" ] || suite_exit_helper='/usr/share/dist-ai-tests-common/suite-exit.bash'
# shellcheck source=../dist-ai-tests-common/suite-exit.bash
source "${suite_exit_helper}"

mirror_org='org-ai-assisted'
mirror_url="https://github.com/${mirror_org}/derivative-maker.git"
branch='ai'

## Inherited git location vars would redirect every 'git -C <clone>' at the wrong
## repo (e.g. run from a git hook); scrub them before any git call.
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_OBJECT_DIRECTORY \
  GIT_ALTERNATE_OBJECT_DIRECTORIES GIT_COMMON_DIR GIT_NAMESPACE
## No interactive credential prompt may wedge the clone.
export GIT_TERMINAL_PROMPT=0

## git is a hard dependency -- its ABSENCE is an ENVIRONMENT BUG (FATAL), never a
## skip (dist-ai rule: a required dependency that vanished must red the build, not
## quietly stop gating). Assert it loud BEFORE the network probe, so an absent git
## (exit 127) is not swallowed into env-unmet by the ls-remote guard below. No
## 'command -v' (R-090) -- a bare version call fails just as loud.
git --version >/dev/null 2>&1 || result_fail "git not installed -- required dependency absent (ENVIRONMENT BUG, not a skip)"

## Reachability + branch-presence probe, three OUTCOMES kept distinct so a real
## regression is never masked as a tolerated skip:
##  - ls-remote itself fails (rc != 0)   -> mirror unreachable: env-unmet (no
##    network -> cannot prove the invariant; must not red the build).
##  - reachable but NO '${branch}' ref    -> the clean workflow branch is gone /
##    renamed: FAIL. This is the exact regression the suite guards, and
##    'git clone --branch' would otherwise fall through to the env-unmet path.
##  - reachable WITH the ref              -> proceed to the clone.
## The refspec is ANCHORED to refs/heads/${branch}: a bare '${branch}' pattern
## tail-matches (ls-remote matches the last path component), so 'ai' would also
## match a stray 'refs/heads/backup/ai' and mask a genuinely-missing refs/heads/ai
## as present. Require the EXACT ref line, so branch-absent still FAILs.
heads=""
ls_rc=0
heads="$(git ls-remote --heads -- "${mirror_url}" "refs/heads/${branch}" 2>/dev/null)" || ls_rc=$?
if [ "${ls_rc}" -ne 0 ]; then
  result_skip_env_unmet "github mirror unreachable: ${mirror_url}"
fi
if ! grep --quiet --extended-regexp -- "[[:space:]]refs/heads/${branch}\$" <<< "${heads}"; then
  result_fail "mirror reachable but branch 'refs/heads/${branch}' absent on ${mirror_url}: the clean workflow branch is gone/renamed (workflow regression, not a network issue)"
fi

tmp_root="$(mktemp -d)"
# shellcheck disable=SC2317  # reached only via the EXIT trap
cleanup() {
  safe-rm --recursive --force -- "${tmp_root}"
}
trap cleanup EXIT

clone_dir="${tmp_root}/dm"
## Scratch global config (git creates it on first write); isolates the fork-mirror
## rewrite from the operator's ~/.gitconfig.
gc="${tmp_root}/gitconfig-global"
log="${tmp_root}/clone.log"

## Shallow superproject (history irrelevant; the pinned gitlink SHAs ride the tree),
## then the REAL fork-mirror rewrite the cloned tree ships, then a full recursive
## submodule update -- the step that fetches each pinned gitlink from its resolved
## fork remote and surfaces 'not our ref' on an unreachable pin.
if ! git clone --quiet --depth 1 --branch "${branch}" -- "${mirror_url}" "${clone_dir}" > "${log}" 2>&1; then
  ## A transient network drop mid-clone is env, not a defect; a hard ref error is a FAIL.
  if grep --quiet --fixed-strings -- 'not our ref' "${log}"; then
    result_fail "superproject clone of '${branch}' hit 'not our ref' (mirror pin unreachable): $(grep --only-matching --extended-regexp 'not our ref [0-9a-f]{40}' "${log}" | sort -u | tr '\n' ' ')"
  fi
  ## A DELETED/RENAMED required mirror is a STRUCTURAL defect, not transient: git's 404
  ## ('Repository not found' / "repository '...' not found" / 'remote: Not Found') is distinct
  ## from the transient signals below (DNS, 5xx, timeouts, 'unable to access'). The suite
  ## REQUIRES every pinned mirror reachable, so a permanently-absent one must FAIL, not skip.
  if grep --quiet --ignore-case --extended-regexp "repository not found|repository '.*' not found|remote: not found" "${log}"; then
    result_fail "superproject clone of '${branch}': required mirror absent (deleted/renamed, not transient): $(grep --ignore-case --extended-regexp 'repository .*not found|remote: not found' "${log}" | head -1)"
  fi
  result_skip_env_unmet "superproject clone failed (treated as network): $(grep --ignore-case --extended-regexp 'fatal|error' "${log}" | head -1)"
fi

configure_fork_mirror="${clone_dir}/ci/configure-fork-mirror"
[ -x "${configure_fork_mirror}" ] || result_fail "cloned tree lacks executable ci/configure-fork-mirror"

## Single-org mirror: rewrite BOTH Kicksecure/* and Whonix/* to the one fork org,
## isolated to a scratch global config so the operator's ~/.gitconfig is untouched.
GIT_CONFIG_GLOBAL="${gc}" "${configure_fork_mirror}" "${mirror_org}" "${mirror_org}" >> "${log}" 2>&1

sub_rc=0
GIT_CONFIG_GLOBAL="${gc}" git -C "${clone_dir}" submodule update --init --recursive --jobs 6 >> "${log}" 2>&1 || sub_rc=$?

if grep --quiet --fixed-strings -- 'not our ref' "${log}"; then
  result_fail "recursive submodule update hit 'not our ref' on '${branch}' (unreachable fork pin): $(grep --only-matching --extended-regexp 'not our ref [0-9a-f]{40}' "${log}" | sort -u | tr '\n' ' ')"
fi
if [ "${sub_rc}" -ne 0 ]; then
  ## No 'not our ref' but non-zero: FAIL only on an UNAMBIGUOUS structural defect.
  ## 'No url found for submodule path' = a gitlink with no '.gitmodules' URL (broken
  ## submodule registration), which this suite must FAIL on, never mask as a skip.
  ## Everything else here -- 'unable to access'/HTTP 5xx, 'could not read', DNS
  ## failures, a bare 'Failed to clone' -- is TRANSIENT/network and must stay
  ## env-unmet (the suite's stated bias: never a false FAIL on a flaky network).
  ## The unreachable-pin structural case ('not our ref') is already FAILed above.
  if grep --quiet --fixed-strings -- 'No url found for submodule path' "${log}"; then
    result_fail "recursive submodule update hit a structural defect (rc=${sub_rc}): $(grep --fixed-strings 'No url found for submodule path' "${log}" | head -1)"
  fi
  ## A deleted/renamed REQUIRED submodule fork mirror 404s ('Repository not found' / "repository
  ## '...' not found" / 'remote: Not Found') -- structural (the pinned mirror does not exist),
  ## distinct from the transient signals that stay env-unmet below. Must FAIL, never mask.
  if grep --quiet --ignore-case --extended-regexp "repository not found|repository '.*' not found|remote: not found" "${log}"; then
    result_fail "recursive submodule update: a required fork mirror is absent (deleted/renamed, rc=${sub_rc}): $(grep --ignore-case --extended-regexp 'repository .*not found|remote: not found' "${log}" | head -1)"
  fi
  result_skip_env_unmet "recursive submodule update failed, no structural error (treated as network, rc=${sub_rc})"
fi

printf '%s\n' "PASS: ${mirror_org}/derivative-maker @ ${branch} recursively cloned clean (no 'not our ref')"
result_pass
