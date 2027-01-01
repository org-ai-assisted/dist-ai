#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## A submodule without an 'ai' branch follows the pin of the superproject's
## published master. Otherwise images are built with an outdated upstream release of
## it, and nothing reports that.
##
## Drives the REAL dm-gitlink-bump against throwaway repositories. No root, no network.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

own_dir="$(dirname -- "$(readlink --canonicalize -- "${BASH_SOURCE[0]}")")"
bin="${DM_GITLINK_BUMP:-${own_dir}/../../bin/dm-gitlink-bump}"
if ! test -x "${bin}"; then
  printf '%s\n' "FATAL: dm-gitlink-bump not found: '${bin}'" >&2
  exit 1
fi

test_root="$(mktemp --directory)"
# shellcheck disable=SC2317
cleanup() { safe-rm -r -f -- "${test_root}"; }
trap cleanup EXIT

## Hermetic: ignore host global/system config (hooksPath, identity).
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null

git_fx() { git -c core.hooksPath=/dev/null -c commit.gpgsign=false "$@"; }
set_identity() { git -C "$1" config user.email fx@example.invalid && git -C "$1" config user.name fx; }

tests_total=0
tests_failed=0
check() {
  local name want got
  name="$1" want="$2" got="$3"
  tests_total=$(( tests_total + 1 ))
  if [ "${want}" = "${got}" ]; then
    printf '%s\n' "PASS  ${name}"
  else
    tests_failed=$(( tests_failed + 1 ))
    printf '%s\n' "FAIL  ${name}: want '${want}', got '${got}'" >&2
  fi
}

## Sets super, sub and the commits c0 (pin of 'ai'), c1 (pin of the published master),
## c2 (newest commit of the submodule). The submodule is detached at c0.
make_fixture() {
  super="${test_root}/$1/super"
  sub="${super}/sub"
  mkdir --parents -- "${sub}" "${super}/build-steps.d" "${super}/help-steps"
  git_fx -C "${sub}" init -q -b master
  set_identity "${sub}"
  printf '%s\n' 0 > "${sub}/file"
  git_fx -C "${sub}" add file
  git_fx -C "${sub}" commit -q -m c0
  c0="$(git -C "${sub}" rev-parse HEAD)"
  printf '%s\n' 1 > "${sub}/file"
  git_fx -C "${sub}" commit -q -a -m c1
  c1="$(git -C "${sub}" rev-parse HEAD)"
  printf '%s\n' 2 > "${sub}/file"
  git_fx -C "${sub}" commit -q -a -m c2
  c2="$(git -C "${sub}" rev-parse HEAD)"
  git_fx -C "${sub}" update-ref refs/remotes/org-ai-assisted/master "${c2}"
  git_fx -C "${sub}" checkout -q --detach "${c0}"
  git_fx -C "${sub}" branch -q -D master

  git_fx -C "${super}" init -q -b ai
  set_identity "${super}"
  printf '%s\n' '[submodule "sub"]' '	path = sub' '	url = https://example.invalid/sub' > "${super}/.gitmodules"
  git_fx -C "${super}" add .gitmodules
  git_fx -C "${super}" update-index --add --cacheinfo "160000,${c1},sub"
  git_fx -C "${super}" commit -q -m master
  git_fx -C "${super}" update-ref refs/remotes/org-ai-assisted/master HEAD
  git_fx -C "${super}" update-index --add --cacheinfo "160000,${c0},sub"
  git_fx -C "${super}" commit -q -m ai
}

run_bump() {
  rc=0
  output="$("${bin}" --dir "${super}" "$@" 2>&1)" || rc="$?"
}
pin() { git -C "${super}" rev-parse HEAD:sub; }
head_of_sub() { git -C "${sub}" rev-parse HEAD; }

make_fixture follow
run_bump --check
check "--check reports the old pin" 3 "${rc}"
run_bump --dry-run
check "--dry-run leaves the pin" "${c0}" "$(pin)"
check "--dry-run leaves the checkout" "${c0}" "$(head_of_sub)"
run_bump
check "exit code" 0 "${rc}"
check "pin is that of master, not the newest commit" "${c1}" "$(pin)"
check "checkout follows" "${c1}" "$(head_of_sub)"
check "superproject is clean" "" "$(git -C "${super}" status --porcelain --untracked-files=no)"
run_bump --check
check "--check is content afterwards" 0 "${rc}"

make_fixture on-master
git_fx -C "${sub}" checkout -q -b master
run_bump
check "checkout on branch master: pin" "${c1}" "$(pin)"
check "checkout on branch master: branch follows" "${c1}" "$(git -C "${sub}" rev-parse refs/heads/master)"

make_fixture dirty
printf '%s\n' local > "${sub}/file"
run_bump
check "local change: pin stays" "${c0}" "$(pin)"
check "local change: kept" local "$(cat -- "${sub}/file")"
check "local change: reported" 1 "$(grep --count 'NOTE: sub (upstream-only; local work' <<< "${output}" || true)"

## Like make_fixture, but the published master pins a commit that adds the file 'new',
## and the checkout has an own file of that name.
make_collision_fixture() {
  local c3
  make_fixture "$1"
  git_fx -C "${sub}" checkout -q --detach "${c1}"
  printf '%s\n' added > "${sub}/new"
  git_fx -C "${sub}" add new
  git_fx -C "${sub}" commit -q -m c3
  c3="$(head_of_sub)"
  git_fx -C "${sub}" update-ref refs/remotes/org-ai-assisted/master "${c3}"
  git_fx -C "${super}" update-index --add --cacheinfo "160000,${c3},sub"
  git_fx -C "${super}" update-ref refs/remotes/org-ai-assisted/master \
    "$(git_fx -C "${super}" commit-tree -m master "$(git_fx -C "${super}" write-tree)")"
  git_fx -C "${super}" update-index --add --cacheinfo "160000,${c0},sub"
  git_fx -C "${sub}" checkout -q --detach "${c0}"
  printf '%s\n' mine > "${sub}/new"
}

make_collision_fixture untracked
git_fx -C "${sub}" config status.showUntrackedFiles no
run_bump
check "untracked file in the way: exit code" 0 "${rc}"
check "untracked file in the way: pin stays" "${c0}" "$(pin)"
check "untracked file in the way: kept" mine "$(cat -- "${sub}/new")"

make_collision_fixture ignored
printf '%s\n' new >> "${sub}/.git/info/exclude"
run_bump
check "ignored file in the way: refused" 1 "${rc}"
check "ignored file in the way: pin stays" "${c0}" "$(pin)"
check "ignored file in the way: kept" mine "$(cat -- "${sub}/new")"

make_fixture squash-configured
git_fx -C "${sub}" checkout -q -b master
git_fx -C "${sub}" config branch.master.mergeOptions --squash
run_bump
check "squash configured: pin" "${c1}" "$(pin)"
check "squash configured: checkout follows" "${c1}" "$(head_of_sub)"

make_fixture other-branch
git_fx -C "${sub}" checkout -q -b backport
run_bump
check "other branch: pin stays" "${c0}" "$(pin)"
check "other branch: not moved" "${c0}" "$(git -C "${sub}" rev-parse refs/heads/backport)"

make_fixture bisect
git_fx -C "${sub}" bisect start "${c2}" "${c0}" >/dev/null 2>&1
git_fx -C "${sub}" checkout -q --detach "${c0}"
run_bump
check "bisect: pin stays" "${c0}" "$(pin)"
check "bisect: checkout not moved" "${c0}" "$(head_of_sub)"

## Operations that wait for the user while 'git status --porcelain' prints nothing.
## Git reports the stop of cherry-pick and of the second revert with an exit code.
for operation in "merge --no-ff --no-commit EMPTY" "cherry-pick EMPTY" \
  "revert --no-commit EMPTY" "revert EMPTY EMPTY"; do
  make_fixture "unfinished-${operation// /-}"
  git_fx -C "${sub}" commit -q --allow-empty -m empty
  empty="$(head_of_sub)"
  git_fx -C "${sub}" checkout -q --detach "${c0}"
  read -r -a operation_args <<< "${operation//EMPTY/"${empty}"}"
  git_fx -C "${sub}" "${operation_args[@]}" >/dev/null 2>&1 || true
  check "unfinished ${operation}: fixture is clean" "" "$(git -C "${sub}" status --porcelain)"
  check "unfinished ${operation}: fixture is at c0" "${c0}" "$(head_of_sub)"
  run_bump
  check "unfinished ${operation}: exit code" 0 "${rc}"
  check "unfinished ${operation}: pin stays" "${c0}" "$(pin)"
  check "unfinished ${operation}: checkout not moved" "${c0}" "$(head_of_sub)"
done

make_fixture own-commit
git_fx -C "${sub}" commit -q --allow-empty -m own
own="$(head_of_sub)"
run_bump
check "local commit: pin stays" "${c0}" "$(pin)"
check "local commit: kept" "${own}" "$(head_of_sub)"

make_fixture unpublished
git_fx -C "${sub}" update-ref refs/remotes/org-ai-assisted/master "${c0}"
run_bump
check "pin of master not published: pin stays" "${c0}" "$(pin)"

make_fixture backward
git_fx -C "${super}" update-index --add --cacheinfo "160000,${c2},sub"
git_fx -C "${super}" commit -q -m newer
run_bump
check "pin newer than that of master: stays" "${c2}" "$(pin)"

make_fixture published-ai
git_fx -C "${sub}" update-ref refs/remotes/org-ai-assisted/ai "${c2}"
run_bump
check "published ai branch: not upstream-only, pin stays" "${c0}" "$(pin)"

if [ "${tests_failed}" -ne 0 ]; then
  printf '%s\n' "upstream_only_follows_master_test: ${tests_failed}/${tests_total} FAILED" >&2
  exit 1
fi
printf '%s\n' "upstream_only_follows_master_test: ${tests_total} pass, 0 fail, 0 skip"
