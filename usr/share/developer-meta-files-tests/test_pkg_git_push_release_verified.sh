#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## The release push (internal_git_push_atomic_all_remotes, pkg_git_push_atomic)
## must push exactly the commits and tags whose signature it verified, even if
## another process moves the branch or the tag meanwhile.
##
## Drives the REAL functions and the REAL genmkfile against a local bare remote.
## Signatures are real (throwaway ssh key). No root, no network.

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
# shellcheck source=../dist-ai-tests-common/git-ssh-signing.bash
source "${dm_helper_dir}/../dist-ai-tests-common/git-ssh-signing.bash"

## The checkouts the sourced fragment resolved.
genmkfile_share="$(dirname -- "$(readlink --canonicalize -- "${dm_helper_gm_probe}")")"
genmkfile_bin="$(readlink --canonicalize -- "${genmkfile_share}/../../bin/genmkfile")"
helper_scripts_root="$(readlink --canonicalize -- "$(dirname -- "${dm_helper_hs_probe}")/../../..")"
export HELPER_SCRIPTS_PATH="${helper_scripts_root}"
export PATH="${helper_scripts_root}/usr/bin:${PATH}"

workdir="$(mktemp --directory)"
# shellcheck disable=SC2317  # reached only via the EXIT trap
cleanup() {
  safe-rm --recursive --force -- "${workdir}"
}
trap cleanup EXIT
git_ssh_signing_setup "${workdir}"

# shellcheck disable=SC2034  # read by the sourced functions
batch_current_package_reponame='testrepo'
# shellcheck disable=SC2034  # read by the sourced functions
batch_meta_dry_run='false'
# shellcheck disable=SC2034  # read by the sourced functions
DM_PUSH_REMOTES_UNIVERSE=( release-remote )
unset make_git_tag_push_cache_dir

# shellcheck disable=SC2317  # called by the sourced functions
genmkfile() {
  GENMKFILE_PATH="${genmkfile_share}" "${genmkfile_bin}" "$@"
}

## Sets: repo, remote, signed_commit, signed_tag, unsigned_commit
## 'master' is at a signed commit with the signed tag 'v1'. The unsigned commit
## is its child and on no branch.
make_repo() {
  repo="$(mktemp --directory --tmpdir="${workdir}")"
  remote="$(mktemp --directory --tmpdir="${workdir}")"
  git init --quiet --bare "${remote}"
  git init --quiet --initial-branch=master "${repo}"
  cd -- "${repo}"
  git remote add release-remote "${remote}"
  git commit --quiet --gpg-sign --allow-empty --message signed
  git tag --sign --message=. v1
  signed_commit="$(git rev-parse HEAD)"
  signed_tag="$(git rev-parse refs/tags/v1)"
  unsigned_commit="$(git commit-tree -m unsigned -p HEAD 'HEAD^{tree}')"
}

remote_refs() {
  git -C "${remote}" for-each-ref --format='%(objectname) %(refname)'
}

expected_refs() {
  printf '%s\n' "${signed_commit} refs/heads/master" "${signed_tag} refs/tags/v1"
}

## Runs "$@" in a background job, which keeps errexit active in it.
## Sets: rc
run() {
  rc=0
  ( "$@" ) >"${workdir}/out" 2>&1 &
  wait "$!" || rc=$?
}

assert_refused() {
  if [ "${rc}" -ne 0 ] && [ -z "$(remote_refs)" ]; then
    pass "$1"
  else
    fail "$1: rc ${rc}, remote: '$(remote_refs)', output: $(cat -- "${workdir}/out")"
  fi
}

## 1. Undisturbed push.
make_repo
run internal_git_push_atomic_all_remotes
if [ "${rc}" -eq 0 ] && [ "$(remote_refs)" = "$(expected_refs)" ]; then
  pass "a signed commit and its signed tag are pushed"
else
  fail "plain push: rc ${rc}, remote: '$(remote_refs)', output: $(cat -- "${workdir}/out")"
fi

## 2. Right after the last verification another process commits, tags that
##    commit, replaces the verified tag, and creates a tag named like the
##    verified commit id.
make_repo
# shellcheck disable=SC2317  # called through the sourced function
push_while_refs_move() {
  eval "real_$(declare -f log_run_silent_if_success)"
  log_run_silent_if_success() {
    real_log_run_silent_if_success "$@" || return "$?"
    if [[ " $* " == *' verify-tag '* ]]; then
      git update-ref refs/heads/master "${unsigned_commit}"
      git update-ref refs/tags/v2 "${unsigned_commit}"
      git update-ref refs/tags/v1 "${unsigned_commit}"
      git update-ref "refs/tags/${signed_commit}" "${unsigned_commit}"
    fi
  }
  internal_git_push_atomic_all_remotes
}
run push_while_refs_move
if [ "$(git rev-parse refs/heads/master)" != "${unsigned_commit}" ]; then
  fail "the refs were not moved during the push; the test proves nothing"
elif [ "${rc}" -eq 0 ] && [ "$(remote_refs)" = "$(expected_refs)" ]; then
  pass "the verified commit and tag are pushed although both moved"
else
  fail "moving refs: rc ${rc}, remote: '$(remote_refs)', output: $(cat -- "${workdir}/out")"
fi

## 3. Unsigned objects are refused, also if the caller's '||' disables errexit.
# shellcheck disable=SC2317  # called through run
push_errexit_suppressed() {
  local push_rc=0
  internal_git_push_atomic_all_remotes || push_rc="$?"
  return "${push_rc}"
}
make_repo
git update-ref refs/heads/master "${unsigned_commit}"
git tag --sign --message=. v2 "${unsigned_commit}"
run internal_git_push_atomic_all_remotes
assert_refused "an unsigned commit with a signed tag is refused"
run push_errexit_suppressed
assert_refused "an unsigned commit is refused with errexit suppressed"

make_repo
git tag lightweight
run push_errexit_suppressed
assert_refused "an unsigned tag is refused with errexit suppressed"

make_repo
git tag --delete v1 >/dev/null
run internal_git_push_atomic_all_remotes
assert_refused "a branch without a tag at its tip is refused"

## 4. A dry run pushes nothing.
make_repo
# shellcheck disable=SC2317  # called through run
push_dry_run() {
  # shellcheck disable=SC2034  # read by the sourced functions
  batch_meta_dry_run='true'
  internal_git_push_atomic_all_remotes
}
run push_dry_run
if [ "${rc}" -eq 0 ] && [ -z "$(remote_refs)" ]; then
  pass "a dry run pushes nothing"
else
  fail "dry run: rc ${rc}, remote: '$(remote_refs)', output: $(cat -- "${workdir}/out")"
fi

## 5. 'genmkfile git-verify' checks HEAD against the policy. A commit that lands
##    after that is signed and tagged here, but was not checked. The tag named
##    like the branch must not confuse the check.
make_repo
git tag --sign --message=. master
# shellcheck disable=SC2317  # called through run
push_while_head_moves() {
  genmkfile() {
    if [ "$1" = 'git-verify' ]; then
      git commit --quiet --gpg-sign --allow-empty --message later
      git tag --sign --message=. v2
      return 0
    fi
    GENMKFILE_PATH="${genmkfile_share}" "${genmkfile_bin}" "$@"
  }
  pkg_git_push_atomic
}
run push_while_head_moves
assert_refused "a commit that lands during 'genmkfile git-verify' is refused"
if grep --quiet --fixed-strings -- 'moved' "${workdir}/out"; then
  pass "the refusal names the moved branch"
else
  fail "refused for another reason: $(cat -- "${workdir}/out")"
fi

## 6. 'genmkfile git-verify' sees another branch than the one that is pushed.
make_repo
git branch other
# shellcheck disable=SC2317  # called through run
push_while_head_switches() {
  genmkfile() {
    if [ "$1" = 'git-verify' ]; then
      git symbolic-ref HEAD refs/heads/other
      return 0
    fi
    GENMKFILE_PATH="${genmkfile_share}" "${genmkfile_bin}" "$@"
  }
  pkg_git_push_atomic
}
run push_while_head_switches
assert_refused "a branch switch during 'genmkfile git-verify' is refused"

## 7. The full release push works.
make_repo
# shellcheck disable=SC2317  # called through run
push_undisturbed() {
  genmkfile() {
    [ "$1" != 'git-verify' ] || return 0
    GENMKFILE_PATH="${genmkfile_share}" "${genmkfile_bin}" "$@"
  }
  pkg_git_push_atomic
}
run push_undisturbed
if [ "${rc}" -eq 0 ] && [ "$(remote_refs)" = "$(expected_refs)" ]; then
  pass "pkg_git_push_atomic pushes the verified commit and tag"
else
  fail "pkg_git_push_atomic: rc ${rc}, remote: '$(remote_refs)', output: $(cat -- "${workdir}/out")"
fi

if [ "${test_failures}" -ne 0 ]; then
  printf '%s\n' "FAILED: ${test_failures} assertion(s)." >&2
  exit 1
fi
printf '%s\n' "OK: the release push sends exactly what was verified."
