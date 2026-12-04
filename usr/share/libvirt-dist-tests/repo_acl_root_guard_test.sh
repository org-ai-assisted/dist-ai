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
   ## surface a teardown failure but keep the original rc (never mask the test result).
   safe-rm --recursive --force -- "${work}" \
      || printf '%s\n' "WARN: cleanup could not remove ${work}" >&2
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

## 4. NONEXISTENT repo (a stale *_REPO override pointing at a removed checkout): a clean no-op,
##    no setfacl call -- source-resolution falls back to the installed files. CANARY: without the
##    `[ -e ] || return 0` guard, the code runs setfacl on the absent path (log non-empty) or the
##    readlink aborts the errexit caller. `|| true` catches a pre-guard abort; the distinguishing
##    assertion is the EMPTY setfacl log.
nonexistent="${work}/stale-removed-checkout"
true > "${facl_log}"
acl_grant_repo_access "${user}" "${nonexistent}" || true
assert "acl_grant on a nonexistent repo makes no setfacl call" test ! -s "${facl_log}"
true > "${facl_log}"
acl_revoke_repo_access "${user}" "${nonexistent}" || true
assert "acl_revoke on a nonexistent repo makes no setfacl call" test ! -s "${facl_log}"

printf '%s\n' "" "${pass} pass, ${fail} fail, 0 skip"
[ "${fail}" -eq 0 ]
