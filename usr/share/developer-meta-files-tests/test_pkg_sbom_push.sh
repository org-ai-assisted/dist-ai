#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## internal_sbom_push of dm-packaging-helper-script must push the SBOM archive,
## including commits whose earlier push failed, and refuse an unsigned tip. It must
## report failure although it is called where errexit is off.
##
## Drives the REAL function and the REAL genmkfile against a local bare remote.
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
unset make_git_tag_push_cache_dir

# shellcheck disable=SC2317  # called by the sourced functions
genmkfile() {
  GENMKFILE_PATH="${genmkfile_share}" "${genmkfile_bin}" "$@"
}

archive="${workdir}/archive"
remote="${workdir}/remote"
git init --quiet --bare "${remote}"
git init --quiet --initial-branch=master "${archive}"
DM_SBOM_PACKAGES_PUSH_URL="${remote}"

commit_sbom() {
  true > "${archive}/$1.cdx.json"
  printf '%s\n' '.dm-sbom-stage.*' > "${archive}/.gitignore"
  git -C "${archive}" add -- "$1.cdx.json" .gitignore
  git -C "${archive}" commit --quiet "$2" --message "sbom: $1"
}

remote_refs() {
  git -C "${remote}" for-each-ref --format='%(objectname) %(refname)'
}

archive_tip() {
  git -C "${archive}" rev-parse refs/heads/master
}

## Called as the package build does.
## Sets: rc
push() {
  rc=0
  ( internal_sbom_push "${archive}" ) >"${workdir}/out" 2>&1 || rc=1
}

assert_pushed() {
  if [ "${rc}" -eq 0 ] && [ "$(remote_refs)" = "$(archive_tip) refs/heads/master" ]; then
    pass "$1"
  else
    fail "$1: rc ${rc}, remote: '$(remote_refs)', output: $(cat -- "${workdir}/out")"
  fi
}

commit_sbom one --gpg-sign
push
assert_pushed "the first push works in an archive without a remote"

push
assert_pushed "a rerun without a new commit succeeds"

commit_sbom two --gpg-sign
DM_SBOM_PACKAGES_PUSH_URL="${workdir}/missing"
pushed_refs="$(remote_refs)"
push
if [ "${rc}" -ne 0 ] && [ "$(remote_refs)" = "${pushed_refs}" ]; then
  pass "a failed push is reported"
else
  fail "push to a missing repository: rc 0, output: $(cat -- "${workdir}/out")"
fi

commit_sbom three --gpg-sign
# shellcheck disable=SC2034  # read by the sourced function
DM_SBOM_PACKAGES_PUSH_URL="${remote}"
push
assert_pushed "the next push also sends the commits of the failed one"

git -C "${archive}" config remote.github-kicksecure.pushurl "${workdir}/missing"
git -C "${archive}" tag master
commit_sbom three-b --gpg-sign
push
assert_pushed "a leftover pushurl and a tag with the name of the branch do not matter"

pushed_refs="$(remote_refs)"
commit_sbom four --no-gpg-sign
push
if [ "${rc}" -ne 0 ] && [ "$(remote_refs)" = "${pushed_refs}" ]; then
  pass "an unsigned commit is refused"
else
  fail "unsigned commit: rc ${rc}, remote: '$(remote_refs)', output: $(cat -- "${workdir}/out")"
fi

## Deleted again, but still in the history.
git -C "${archive}" reset --quiet --hard HEAD~1
printf '%s\n' 'private' > "${archive}/notes.txt"
git -C "${archive}" add -- notes.txt
git -C "${archive}" commit --quiet --gpg-sign --message 'notes'
git -C "${archive}" rm --quiet -- notes.txt
git -C "${archive}" commit --quiet --gpg-sign --message 'no notes'
commit_sbom five --gpg-sign
push
if [ "${rc}" -ne 0 ] && [ "$(remote_refs)" = "${pushed_refs}" ]; then
  pass "a history with a file that is not an SBOM is refused"
else
  fail "foreign file in the history: rc ${rc}, remote: '$(remote_refs)', output: $(cat -- "${workdir}/out")"
fi

if [ "${test_failures}" -ne 0 ]; then
  printf '%s\n' "FAILED: ${test_failures} assertion(s)." >&2
  exit 1
fi
printf '%s\n' "OK: the SBOM archive is pushed."
