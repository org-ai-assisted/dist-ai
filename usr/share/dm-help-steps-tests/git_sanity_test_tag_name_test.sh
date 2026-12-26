#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## A tag is valid only under the name it was signed with. A ref name is not
## signed, so an old signed tag can be stored under the name of a new release.
## Signs real tags with a throwaway key and runs the real classify_tag().

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

script="${DERIVATIVE_MAKER_DIR:-${HOME}/derivative-maker}/help-steps/git_sanity_test"
if [ ! -r "${script}" ]; then
  printf '%s\n' "FATAL: git_sanity_test not found at '${script}' (set DERIVATIVE_MAKER_DIR)." >&2
  exit 1
fi

work="$(mktemp --directory)"
cleanup() {
  safe-rm --recursive --force -- "${work}"
}
trap cleanup EXIT
# shellcheck disable=SC1090
source "${script}"

git() {
  command git -c core.hooksPath=/dev/null -c commit.gpgsign=false -c user.name=test -c user.email=test@example.com "$@"
}

# shellcheck disable=SC2034
binary_build_folder_dist="${work}/build"
sq_git_policy_file="${work}/policy.toml"
sqop generate-key 'test' > "${work}/key"
sqop extract-cert < "${work}/key" > "${work}/cert"
{
  printf '%s\n' 'version = 0' '[authorization.test]' 'sign_tag = true' 'keyring = """'
  cat -- "${work}/cert"
  printf '%s\n' '"""'
} > "${sq_git_policy_file}"

git init --quiet "${work}/repo"
cd -- "${work}/repo"
git commit --quiet --allow-empty --message=test

## make_tag SIGNED_NAME MESSAGE: print the ID of a new signed tag object.
make_tag() {
  printf '%s\n' "object $(git rev-parse HEAD)" 'type commit' "tag $1" \
    'tagger test <test@example.com> 1700000000 +0000' '' "$2" > "${work}/tag"
  sqop sign "${work}/key" < "${work}/tag" > "${work}/tag.sig"
  cat -- "${work}/tag" "${work}/tag.sig" | git hash-object -t tag -w --stdin
}

failures=0
## check DESCRIPTION EXPECTED_CODE REF
check() {
  local rc=0
  classify_tag "$3" 'test' || rc="$?"
  if [ "${rc}" = "$2" ]; then
    printf '%s\n' "PASS: $1"
  else
    printf '%s\n' "FAIL: $1: expected '$2', got '${rc}'" >&2
    failures=$((failures + 1))
  fi
}

git update-ref refs/tags/1.0 "$(make_tag 1.0 release)"
git update-ref refs/tags/release/1.0 "$(make_tag release/1.0 release)"
git update-ref refs/tags/2.0 refs/tags/1.0
git update-ref refs/tags/3.0 "$(make_tag 1.0 'tag 3.0')"
check 'a tag under its signed name is accepted' 0 refs/tags/1.0
check 'a signed name with a slash is accepted' 0 refs/tags/release/1.0
check 'an old tag under a new name is refused' 3 refs/tags/2.0
check 'the new name in the tag message does not help' 3 refs/tags/3.0

## check_mode DESCRIPTION EXPECTED_CODE FUNCTION
check_mode() {
  local rc=0 output
  output="$("$3" 2>&1)" || rc="$?"
  if [ "${rc}" = "$2" ] && [[ "${output}" = *'signed under another tag name'* ]]; then
    printf '%s\n' "PASS: $1"
  else
    printf '%s\n' "FAIL: $1: got '${rc}': ${output}" >&2
    failures=$((failures + 1))
  fi
}
## Commit signatures are not part of this test.
sq_git_verify() {
  true
}
# shellcheck disable=SC2034
ref='2.0' ref_type='tag'
check_mode '--mode ref refuses the renamed tag' 1 mode_ref
git tag --delete 1.0 release/1.0 3.0 >/dev/null
# shellcheck disable=SC2034
context='test' dist_build_ignore_untagged='true'
check_mode '--mode working-tree refuses the renamed tag' 2 mode_working_tree

[ "${failures}" = 0 ]
