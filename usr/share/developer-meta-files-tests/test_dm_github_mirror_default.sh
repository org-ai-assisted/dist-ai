#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003  ## 3-space indent, matching the developer-meta-files-tests siblings

## Guards dm-packaging-helper-script's DM_GITHUB_MIRROR default resolution.
## DM_GITHUB_MIRROR (the bot mirror org, org-ai-assisted) must NEVER resolve
## empty: the mirror push path FATALs on an empty value, and pkg_git_remotes_add
## runs `git remote add '' ...` / `git remote set-url '' ...` with it, which
## spews "No such remote ''" once per package (63x noise) and never adds the
## mirror remote. Regression: a stray unconditional `DM_GITHUB_MIRROR=''` after
## the default -- the exact bug this guards -- blanked it even when the caller
## had exported a real value.
##
## Contract (how the REAL script resolves it):
##   unset caller      -> org-ai-assisted  (default applied)
##   empty caller      -> non-empty        (empty is never valid; coerced)
##   non-empty caller  -> that value       (override honored)
##
## Sources the REAL script (source-able via its was_executed guard) through the
## shared dm-helper-source.bash fragment, then RE-sources it in a subshell under
## each caller env and reads the resolved global. No synthetic copy, no body-cut,
## no root, no network, no build.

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

## Resolve + source the real dm-packaging-helper-script via the shared fragment
## (candidate resolution, git-var scrub, override-aware helper-scripts + genmkfile
## dep probe, then source). Sets ${subject} to the resolved path. Accept the
## installed /usr copy as a last resort too.
dm_helper_allow_installed='true'
dm_helper_dir="$(cd -- "$(dirname -- "$(readlink --canonicalize -- "$0")")" && pwd)"
# shellcheck source=../dist-ai-tests-common/dm-helper-source.bash
source "${dm_helper_dir}/../dist-ai-tests-common/dm-helper-source.bash"

## The subject always defines DM_GITHUB_MIRROR (it is a top-level var-init); if the
## resolved copy somehow lacks it entirely, say so clearly rather than mis-assert.
if [ -z "${DM_GITHUB_MIRROR+x}" ]; then
   printf '%s\n' "FATAL: resolved dm-packaging-helper-script ('${subject}') defines no DM_GITHUB_MIRROR." >&2
   exit 1
fi

## Re-source the real subject under a controlled caller env (in a subshell, so its
## globals do not leak between cases) and print the resolved DM_GITHUB_MIRROR.
resolve_under() {
   ## $1: 'unset' | 'empty' | a literal caller value.
   (
      case "${1}" in
         unset)
            unset DM_GITHUB_MIRROR
            ;;
         empty)
            export DM_GITHUB_MIRROR=''
            ;;
         *)
            export DM_GITHUB_MIRROR="${1}"
            ;;
      esac
      # shellcheck disable=SC1090  # subject path resolved at runtime
      source "${subject}" >/dev/null 2>&1
      printf '%s' "${DM_GITHUB_MIRROR-<UNSET>}"
   )
}

got="$(resolve_under unset)"
if [ "${got}" = 'org-ai-assisted' ]; then
   pass "unset caller -> ${got}"
else
   fail "unset caller -> [${got}] (want org-ai-assisted; a stray re-blank regressed the default)"
fi

got="$(resolve_under empty)"
if [ -n "${got}" ] && [ "${got}" != '<UNSET>' ]; then
   pass "empty caller -> ${got} (coerced non-empty)"
else
   fail "empty caller -> [${got}] (empty is never valid; must coerce to the mirror)"
fi

got="$(resolve_under my-fork)"
if [ "${got}" = 'my-fork' ]; then
   pass "non-empty caller override -> ${got}"
else
   fail "non-empty caller override -> [${got}] (want my-fork; override must win)"
fi

printf '%s\n' "${pass_count} pass, ${test_failures} fail, 0 skip"
[ "${test_failures}" -eq 0 ]
