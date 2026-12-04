#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Regression test for repo-acl-lib.bash's "never ACL the whole filesystem" guard.
##
## acl_grant_repo_access / acl_revoke_repo_access canonicalize the repo path then
## `setfacl --recursive` on it. A repo that canonicalizes to '/' (an absurd but
## catastrophic LIBVIRT_DIST_REPO=/ misconfig) would recursively setfacl the ENTIRE
## filesystem. A one-line `[ "${repo}" = / ] && return 0` guard prevents it.
##
## Stubs setfacl only (records argv, touches nothing); sources the REAL
## repo-acl-lib.bash. No libvirt stack, no root, runs as any user -- so this is a
## core-lane unit test, never a 77 skip.
## CANARY: remove the guard from repo-acl-lib.bash and the '/' cases below call setfacl
## with `--recursive ... -- /` -> they go RED.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

here="$(cd -- "$(dirname -- "$(readlink --canonicalize -- "$0")")" && pwd)"
acl_lib="${here}/../dist-ai-tests-common/repo-acl-lib.bash"
[ -f "${acl_lib}" ] || { printf '%s\n' "FATAL: repo-acl-lib.bash not found at ${acl_lib}" >&2; exit 1; }

work="$(mktemp --directory -t repo-acl-guard.XXXXXX)"
# shellcheck disable=SC2317  ## runs via the EXIT trap
cleanup() {
   local rc=$?
   ## safe-rm is a required dep: a teardown failure (incl. absent safe-rm) is FATAL under
   ## errexit, never a silent exit 0 that masks it. On success, preserve the test's real rc.
   safe-rm --recursive --force -- "${work}"
   return "${rc}"
}
trap cleanup EXIT

## setfacl recorder: logs each invocation's argv so a call (or its absence) is assertable;
## never touches the real filesystem.
stub="${work}/bin"
mkdir --parents -- "${stub}"
facl_log="${work}/setfacl.log"
true > "${facl_log}"
cat > "${stub}/setfacl" <<STUB
#!/bin/bash
printf '%s\n' "\$*" >> "${facl_log}"
exit 0
STUB
chmod +x "${stub}/setfacl"
PATH="${stub}:${PATH}"

# shellcheck source=../dist-ai-tests-common/repo-acl-lib.bash
source "${acl_lib}"

pass=0
fail=0
assert() {
   local label="$1"; shift
   if "$@"; then pass=$(( pass + 1 )); printf '%s\n' "PASS: ${label}"
   else fail=$(( fail + 1 )); printf '%s\n' "FAIL: ${label}"; fi
}

user='acltestuser'

## 1. GUARD: granting on '/' must make NO setfacl call.
true > "${facl_log}"
acl_grant_repo_access "${user}" /
assert "acl_grant on / makes no setfacl call" test ! -s "${facl_log}"

## 2. GUARD: revoking on '/' must make NO setfacl call.
true > "${facl_log}"
acl_revoke_repo_access "${user}" /
assert "acl_revoke on / makes no setfacl call" test ! -s "${facl_log}"

## 3. POSITIVE: a real subdir IS granted (the recursive call fires on it), proving the
##    guard is specific to '/' and did not disable normal operation.
realdir="${work}/repo"
mkdir --parents -- "${realdir}"
## match the lib's canonicalized log form; a symlinked TMPDIR component else false-fails the grep.
realdir_canon="$(readlink --canonicalize -- "${realdir}")"
true > "${facl_log}"
acl_grant_repo_access "${user}" "${realdir}"
assert "acl_grant on a real dir calls setfacl --recursive on it" \
   grep --quiet --fixed-strings -- "--recursive --modify u:${user}:rX -- ${realdir_canon}" "${facl_log}"

## 4. GRANT on a nonexistent repo (a stale *_REPO override pointing at a removed checkout):
##    a clean no-op, no setfacl call -- source-resolution falls back to the installed files.
##    Strict mode: no `|| true` (which would run the function errexit-off and mask a bug).
##    CANARY: drop grant's `[ -e ] || return 0` and it setfacls the absent path -> log non-empty
##    -> RED.
nonexistent="${work}/stale-removed-checkout"
true > "${facl_log}"
acl_grant_repo_access "${user}" "${nonexistent}"
assert "acl_grant on a nonexistent repo makes no setfacl call" test ! -s "${facl_log}"

## 5. SECURITY: REVOKE must still fire after the checkout is removed. Grant places traverse
##    ACLs on the ancestors (/tmp, ...); if revoke short-circuits on a gone path those ACLs
##    LEAK (residual access for a recycled uid). Grant on a real dir, remove it, then revoke --
##    the ancestor loop must still emit `--remove u:user` on the surviving parent.
##    CANARY: a `[ -e ] || return 0` guard on revoke short-circuits this -> empty log -> RED.
work_canon="$(readlink --canonicalize -- "${work}")"
revdir="${work}/revoke-me"
mkdir --parents -- "${revdir}"
acl_grant_repo_access "${user}" "${revdir}"
safe-rm --recursive --force -- "${revdir}"   ## checkout vanishes before the EXIT-trap revoke
true > "${facl_log}"
acl_revoke_repo_access "${user}" "${revdir}"
assert "acl_revoke after the checkout is removed still removes the ancestor ACL" \
   grep --line-regexp --fixed-strings -- "--remove u:${user} -- ${work_canon}" "${facl_log}"

## 6. SECURITY (deeper): when MULTIPLE subtree levels are removed (the checkout AND its parent),
##    revoke must STILL clean the surviving grandparent. Grant on <work>/sub/deep, remove
##    <work>/sub entirely, revoke -- the ancestor loop must emit `--remove u:user` on <work>.
##    CANARY: `readlink --canonicalize` (plain -f) FAILS on the missing non-leaf `sub` and bails,
##    leaking <work>'s ACL -> empty log for <work> -> RED. `--canonicalize-missing` resolves it.
mkdir --parents -- "${work}/sub/deep"
acl_grant_repo_access "${user}" "${work}/sub/deep"
safe-rm --recursive --force -- "${work}/sub"   ## checkout AND its parent both vanish
true > "${facl_log}"
acl_revoke_repo_access "${user}" "${work}/sub/deep"
assert "acl_revoke after a multi-level removal still removes the surviving-ancestor ACL" \
   grep --line-regexp --fixed-strings -- "--remove u:${user} -- ${work_canon}" "${facl_log}"

printf '%s\n' "" "${pass} pass, ${fail} fail, 0 skip"
[ "${fail}" -eq 0 ]
