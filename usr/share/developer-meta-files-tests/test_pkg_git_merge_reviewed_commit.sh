#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## pkg_git_diff_and_merge_branch of dm-packaging-helper-script must merge the
## commit that was reviewed, even if a fetch moves the branch during the review.
## The bot branch is merged without a signature check, so the review is the only
## control there.
##
## Sources the REAL script and drives the REAL function against a throwaway git
## repo. Needs no root and no network.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

test_failures=0
pass() {
  printf '%s\n' "PASS: $*"
}
fail() {
  test_failures=$(( test_failures + 1 ))
  printf '%s\n' "FAIL: $*" >&2
}

# shellcheck disable=SC2034  # read by the sourced fragment
dm_helper_allow_installed='true'
dm_helper_dir="$(cd -- "$(dirname -- "$(readlink --canonicalize -- "$0")")" && pwd)"
# shellcheck source=../dist-ai-tests-common/dm-helper-source.bash
source "${dm_helper_dir}/../dist-ai-tests-common/dm-helper-source.bash"

workdir="$(mktemp --directory)"
# shellcheck disable=SC2317  # reached only via the EXIT trap
cleanup() {
  safe-rm --recursive --force -- "${workdir}"
}
trap cleanup EXIT

export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
export GIT_AUTHOR_NAME='Test' GIT_AUTHOR_EMAIL='test@example.com'
export GIT_COMMITTER_NAME='Test' GIT_COMMITTER_EMAIL='test@example.com'

repo="${workdir}/repo"
git init --quiet --initial-branch=master "${repo}"
cd -- "${repo}"

commit_file() {
  printf '%s\n' "$1" > "$1"
  git add -- "$1"
  git commit --quiet --message "$1"
}

commit_file base
git checkout --quiet -b incoming
commit_file reviewed
reviewed_commit="$(git rev-parse HEAD)"
commit_file unreviewed
unreviewed_commit="$(git rev-parse HEAD)"
git checkout --quiet master
base_commit="$(git rev-parse HEAD)"

## Provided by the sourced dm-packaging-helper-script.
# shellcheck disable=SC2154
bot_branch="${DM_GITHUB_MIRROR}/ai"
bot_ref="refs/remotes/${bot_branch}"

# shellcheck disable=SC2034  # read by the sourced function
batch_current_package_reponame='testrepo'
# shellcheck disable=SC2317  # called by the sourced function
pkg_git_upstream_remote() {
  printf '%s\n' 'github-kicksecure'
}
# shellcheck disable=SC2317  # called by the sourced function
dry_run_or_run() {
  "$@"
}
## Stands in for the reviewer, while another process fetches.
# shellcheck disable=SC2317  # called by the sourced function
dm-review-branch() {
  git rev-parse --verify "$1^{commit}" > "${workdir}/shown"
  git update-ref "${bot_ref}" "${unreviewed_commit}"
}

## A missing branch is skipped, not an error.
rc=0
( pkg_git_diff_and_merge_branch "${bot_branch}" ) >"${workdir}/out" 2>&1 &
wait "$!" || rc=$?
if [ "${rc}" -eq 0 ] && [ ! -e "${workdir}/shown" ] \
  && [ "$(git rev-parse HEAD)" = "${base_commit}" ]; then
  pass "a branch that does not exist is skipped"
else
  fail "a branch that does not exist: rc ${rc}, output: $(cat -- "${workdir}/out")"
fi

## The function ends with 'exit'. A background job keeps errexit active in it.
git update-ref "${bot_ref}" "${reviewed_commit}"
rc=0
( pkg_git_diff_and_merge_branch "${bot_branch}" ) >"${workdir}/out" 2>&1 &
wait "$!" || rc=$?
if [ "${rc}" -ne 0 ]; then
  fail "the merge failed: rc ${rc}, output: $(cat -- "${workdir}/out")"
elif [ "$(cat -- "${workdir}/shown")" = "${reviewed_commit}" ] \
  && [ "$(git rev-parse 'HEAD^2')" = "${reviewed_commit}" ]; then
  pass "the reviewed commit is merged although the branch moved"
else
  fail "merged $(git rev-parse 'HEAD^2'), but reviewed ${reviewed_commit}"
fi

if [ "${test_failures}" -ne 0 ]; then
  printf '%s\n' "FAILED: ${test_failures} assertion(s)." >&2
  exit 1
fi
printf '%s\n' "OK: pkg_git_diff_and_merge_branch merges what was reviewed."
