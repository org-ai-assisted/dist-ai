#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## 'genmkfile git-push-refspecs' must push exactly the given objects, whatever
## the local branch and tag names point to, and reject everything that is not a
## full object id with a branch or tag destination.
##
## Drives the REAL genmkfile against local bare remotes. No root, no network.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

_common_dir="$(dirname -- "$(readlink --canonicalize -- "${BASH_SOURCE[0]}")")/../dist-ai-tests-common"
[ -r "${_common_dir}/genmkfile-locate.bash" ] || _common_dir="/usr/share/dist-ai-tests-common"
# shellcheck source=../dist-ai-tests-common/genmkfile-locate.bash
source "${_common_dir}/genmkfile-locate.bash"
genmkfile_require_bin
# shellcheck disable=SC2154  ## set by genmkfile_require_bin in the sourced helper
genmkfile_bin="${genmkfile_bin_path}"

test_failures=0
pass() {
  printf '%s\n' "PASS: $*"
}
fail() {
  test_failures=$(( test_failures + 1 ))
  printf '%s\n' "FAIL: $*" >&2
}

workdir="$(mktemp --directory)"
# shellcheck disable=SC2317  # reached only via the EXIT trap
cleanup() {
  safe-rm --recursive --force -- "${workdir}"
}
trap cleanup EXIT

unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_OBJECT_DIRECTORY \
  GIT_ALTERNATE_OBJECT_DIRECTORIES GIT_COMMON_DIR GIT_NAMESPACE \
  GIT_CONFIG GIT_CONFIG_PARAMETERS GIT_CONFIG_COUNT GENMKFILE_PATH
export GIT_CONFIG_GLOBAL="${workdir}/gitconfig" GIT_CONFIG_SYSTEM=/dev/null
export GIT_AUTHOR_NAME='Test' GIT_AUTHOR_EMAIL='test@example.com'
export GIT_COMMITTER_NAME='Test' GIT_COMMITTER_EMAIL='test@example.com'
unset make_git_push_branches make_git_push_remotes make_git_push_refspecs make_git_tag_push_cache_dir

## Sets: repo, first, first_tag, second
## 'master' is at 'second'. 'v1' is an annotated tag at 'first'.
make_repo() {
  repo="$(mktemp --directory --tmpdir="${workdir}")"
  git init --quiet --initial-branch=master "${repo}"
  git init --quiet --bare "${repo}/one.git"
  git init --quiet --bare "${repo}/two.git"
  git -C "${repo}" remote add one "${repo}/one.git"
  git -C "${repo}" remote add two "${repo}/two.git"
  git -C "${repo}" commit --quiet --allow-empty --message first
  git -C "${repo}" tag --annotate --message=. v1
  first="$(git -C "${repo}" rev-parse HEAD)"
  first_tag="$(git -C "${repo}" rev-parse refs/tags/v1)"
  git -C "${repo}" commit --quiet --allow-empty --message second
  second="$(git -C "${repo}" rev-parse HEAD)"
}

remote_refs() {
  git -C "${repo}/$1" for-each-ref --format='%(objectname) %(refname)'
}

## Args: <refspecs>. Sets: rc
push_refspecs() {
  rc=0
  (
    cd -- "${repo}"
    make_git_push_remotes='one two' make_git_push_refspecs="$1" \
      "${genmkfile_bin}" git-push-refspecs
  ) >"${workdir}/out" 2>&1 || rc=$?
}

## 1. The ids are pushed, not what the names point to. Refs named like the ids
##    and an ambient push.followTags change nothing.
make_repo
git -C "${repo}" config push.followTags true
git -C "${repo}" tag --annotate --message=. unlisted "${first}"
git -C "${repo}" update-ref refs/tags/v1 "${second}"
git -C "${repo}" update-ref "refs/tags/${first}" "${second}"
git -C "${repo}" update-ref "refs/heads/${first_tag}" "${second}"
push_refspecs "${first}:refs/heads/master ${first_tag}:refs/tags/v1"
expected="${first} refs/heads/master
${first_tag} refs/tags/v1"
if [ "${rc}" -eq 0 ] && [ "$(remote_refs one.git)" = "${expected}" ] \
  && [ "$(remote_refs two.git)" = "${expected}" ]; then
  pass "exactly the given objects are pushed to every remote"
else
  fail "rc ${rc}, one: '$(remote_refs one.git)', two: '$(remote_refs two.git)', output: $(cat -- "${workdir}/out")"
fi

## 2. git-push and git-tag-push do not add unlisted tags either.
make_repo
git -C "${repo}" config push.followTags true
rc=0
(
  cd -- "${repo}"
  make_git_push_remotes='one' "${genmkfile_bin}" git-push
) >"${workdir}/out" 2>&1 || rc=$?
if [ "${rc}" -eq 0 ] && [ "$(remote_refs one.git)" = "${second} refs/heads/master" ]; then
  pass "git-push pushes no tag with push.followTags"
else
  fail "git-push: rc ${rc}, remote: '$(remote_refs one.git)', output: $(cat -- "${workdir}/out")"
fi

## 3. A new tag object for the same commit is not mistaken for the pushed one.
make_repo
export make_git_tag_push_cache_dir="${workdir}/cache"
push_refspecs "${first_tag}:refs/tags/v1"
if [ "${rc}" -ne 0 ] \
  || [ "$(remote_refs one.git)" != "${first_tag} refs/tags/v1" ] \
  || [ "$(remote_refs two.git)" != "${first_tag} refs/tags/v1" ]; then
  fail "cache: the first tag was not pushed: rc ${rc}, output: $(cat -- "${workdir}/out")"
fi
git -C "${repo}" tag --annotate --force --message=again v1 "${first}" >/dev/null
second_tag="$(git -C "${repo}" rev-parse refs/tags/v1)"
git -C "${repo}/one.git" update-ref -d refs/tags/v1
git -C "${repo}/two.git" update-ref -d refs/tags/v1
push_refspecs "${second_tag}:refs/tags/v1"
if [ "${rc}" -eq 0 ] && [ "$(remote_refs one.git)" = "${second_tag} refs/tags/v1" ] \
  && [ "$(remote_refs two.git)" = "${second_tag} refs/tags/v1" ]; then
  pass "the cache tells two tag objects at the same commit apart"
else
  fail "cache: rc ${rc}, one: '$(remote_refs one.git)', two: '$(remote_refs two.git)', output: $(cat -- "${workdir}/out")"
fi
unset make_git_tag_push_cache_dir

## 4. Everything else is an error, and nothing is pushed.
make_repo
hex_name='aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
git -C "${repo}" update-ref "refs/heads/${hex_name}" "${second}"
for bad_refspec in \
  '' \
  "${first}" \
  ":refs/heads/master" \
  "${first:0:12}:refs/heads/master" \
  "refs/heads/master:refs/heads/master" \
  "+${first}:refs/heads/master" \
  "${hex_name}:refs/heads/master" \
  "${first_tag}:refs/heads/master" \
  "${first}:master" \
  "${first}:refs/remotes/one/master" \
  "${first}:refs/heads/a..b" \
  "${first}:refs/heads/master:refs/heads/other" \
  "${first}:refs/heads/master refs/tags/v1:refs/tags/v1"; do
  push_refspecs "${bad_refspec}"
  if [ "${rc}" -ne 0 ] && [ -z "$(remote_refs one.git)$(remote_refs two.git)" ] \
    && grep --quiet --extended-regexp -- "in entry '|make_git_push_refspecs (is|parses)" "${workdir}/out"; then
    pass "rejected: '${bad_refspec}'"
  else
    fail "accepted '${bad_refspec}': rc ${rc}, output: $(cat -- "${workdir}/out")"
  fi
done

if [ "${test_failures}" -ne 0 ]; then
  printf '%s\n' "FAILED: ${test_failures} assertion(s)." >&2
  exit 1
fi
printf '%s\n' "OK: git-push-refspecs pushes exactly the given objects."
