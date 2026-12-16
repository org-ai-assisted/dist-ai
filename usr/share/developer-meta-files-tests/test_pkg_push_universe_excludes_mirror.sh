#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003  ## 3-space indent, matching the developer-meta-files-tests siblings

## Guards dm-packaging-helper-script's push-remote design: the bot mirror org
## (DM_GITHUB_MIRROR) must be SET, but must NOT be a member of
## DM_PUSH_REMOTES_UNIVERSE. DM_PUSH_REMOTES_UNIVERSE drives the all-remotes
## push-all (internal_git_push_atomic_all_remotes); the mirror is written ONLY
## by the dedicated pkg_git_push_atomic_mirror path (which already carries
## ai + main/master/trixie). A mirror left in the push-all fan-out pushes the
## superproject repo to the mirror and breaks the atomic push -- and blanking
## the var to dodge that breaks the mirror's own push/fetch/merge paths. This
## canary pins the correct shape: set AND excluded.
##
## Unit test of the REAL subject: SOURCES the actual dm-packaging-helper-script
## (source-able behind was_executed) so its real top-level globals are in force
## and the test cannot drift from a copied value. No root, no network, no build.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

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

## DM_PUSH_REMOTES_UNIVERSE is '[ -v ]'-guarded in the subject, so a value
## leaking in from the environment would mask the subject's own definition.
## Scrub both so the sourced subject sets them fresh.
unset DM_GITHUB_MIRROR DM_PUSH_REMOTES_UNIVERSE

## Resolve + source the real CHECKOUT subject via the shared fragment. Gates the
## checkout before it ships, so the installed /usr copy is explicitly NOT
## accepted: 'false' pins checkout-only even if a leaked dm_helper_allow_installed
## would otherwise enable the installed fallback (false coverage against the
## shipped copy). A missing checkout then FATALs rather than silently passing.
dm_helper_allow_installed='false'
dm_helper_dir="$(cd -- "$(dirname -- "$(readlink --canonicalize -- "$0")")" && pwd)"
# shellcheck source=../dist-ai-tests-common/dm-helper-source.bash
source "${dm_helper_dir}/../dist-ai-tests-common/dm-helper-source.bash"

## Predate check: a subject too old to define the universe at all is a clear
## FATAL, not a misleading assertion failure.
## DM_PUSH_REMOTES_UNIVERSE + DM_GITHUB_MIRROR are set by the sourced subject.
# shellcheck disable=SC2154
if ! declare -p DM_PUSH_REMOTES_UNIVERSE >/dev/null 2>&1; then
   printf '%s\n' "FATAL: subject '${subject}' did not define DM_PUSH_REMOTES_UNIVERSE." >&2
   exit 1
fi

## 1. The mirror org must be defined -- its dedicated push/fetch/merge paths
##    need it; blanking it (the old workaround) breaks them.
if [ -n "${DM_GITHUB_MIRROR:-}" ]; then
   pass "DM_GITHUB_MIRROR is set ('${DM_GITHUB_MIRROR}')"
else
   fail "DM_GITHUB_MIRROR is empty -- the mirror push/fetch/merge paths break"
fi

## 2. The mirror must NOT be in the all-remotes push universe.
mirror_in_universe='false'
for remote_item in "${DM_PUSH_REMOTES_UNIVERSE[@]}"; do
   if [ "${remote_item}" = "${DM_GITHUB_MIRROR}" ]; then
      mirror_in_universe='true'
      break
   fi
done
if [ "${mirror_in_universe}" = 'false' ]; then
   pass "DM_GITHUB_MIRROR excluded from DM_PUSH_REMOTES_UNIVERSE (${DM_PUSH_REMOTES_UNIVERSE[*]})"
else
   fail "DM_GITHUB_MIRROR '${DM_GITHUB_MIRROR}' is in DM_PUSH_REMOTES_UNIVERSE -- push-all would target the mirror (the regression)"
fi

printf '%s\n' "${pass_count} pass, ${test_failures} fail, 0 skip"
[ "${test_failures}" -eq 0 ]
