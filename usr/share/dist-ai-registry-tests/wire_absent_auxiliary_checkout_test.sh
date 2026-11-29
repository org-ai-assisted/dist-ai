#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003  -- 3-space indent to match the dist-ai-registry-tests siblings.

## dist-ai-tests-all's wire() must NOT point HELPER_SCRIPTS_PATH (or the
## developer-meta-files path) at a NONEXISTENT directory when --repo-root carries a
## component but lacks the shared auxiliary helper-scripts / developer-meta-files
## sibling checkout. pkg_dir() returns a path string WITHOUT an existence check, so a
## bare -n guard would wire the missing path and the consuming subject would die 127 on
## a nonexistent repo-root path instead of falling to its production
## ${HELPER_SCRIPTS_PATH:-}/usr/libexec default. wire() nulls the auxiliary root when
## absent; this pins that. Extracts the REAL pkg_dir() + wire() from the shipped
## orchestrator (the orchestrator is not source-able; same approach as
## pkg_dir_env_override_test.sh) and drives wire() directly.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

test_dir="$(cd -- "$(dirname -- "$(readlink --canonicalize -- "$0")")" && pwd)"
orch="${test_dir}/../../bin/dist-ai-tests-all"
if [ ! -r "${orch}" ]; then
   orch='/usr/bin/dist-ai-tests-all'
fi
if [ ! -r "${orch}" ]; then
   printf '%s\n' 'FATAL: wire_absent_auxiliary_checkout_test: dist-ai-tests-all not found' >&2
   exit 1
fi

## Extract a function body -- from its header line to the first column-0 '}'.
extract_fn() {
   awk -v hdr="$1" '
      index($0, hdr) == 1 { f = 1 }
      f { print }
      f && /^\}$/ { exit }
   ' "${orch}"
}
pkg_dir_src="$(extract_fn 'pkg_dir() {')"
wire_src="$(extract_fn 'wire() {')"
if [ -z "${pkg_dir_src}" ] || [ -z "${wire_src}" ]; then
   printf '%s\n' 'FATAL: could not extract pkg_dir()/wire() from dist-ai-tests-all' >&2
   exit 1
fi
eval "${pkg_dir_src}"
eval "${wire_src}"

## Resolution context wire()/pkg_dir() read via dynamic scope.
# shellcheck disable=SC2034
component=''
# shellcheck disable=SC2034
component_root=''
# shellcheck disable=SC2034
helper_scripts_root=''
# shellcheck disable=SC2034
mydir='/opt/dist-ai/usr/bin'
wire_env=()
# shellcheck disable=SC2034
wire_args=()

work="$(mktemp --directory)"
cleanup() { safe-rm --recursive --force -- "${work}"; }
trap cleanup EXIT

pass=0
fail=0
check() {
   local label got want
   label="$1"
   got="$2"
   want="$3"
   if [ "${got}" = "${want}" ]; then
      printf '%s\n' "PASS: ${label}"
      pass=$((pass + 1))
   else
      printf '%s\n' "FAIL: ${label} (got '${got}', want '${want}')"
      fail=$((fail + 1))
   fi
}

## Return the HELPER_SCRIPTS_PATH=... element of wire_env, or 'NONE'.
wired_helper_scripts_path() {
   local e
   for e in "${wire_env[@]}"; do
      if [[ "${e}" == HELPER_SCRIPTS_PATH=* ]]; then
         printf '%s' "${e}"
         return 0
      fi
   done
   printf '%s' 'NONE'
}

## dm-qubes-template-build wires HELPER_SCRIPTS_PATH from the helper-scripts checkout.
# shellcheck disable=SC2034  # read by the eval'd wire()/pkg_dir() via dynamic scope.
repo_root="${work}"
mkdir --parents -- "${work}/packages/kicksecure/dm-qubes-template-build"

## Case 1: helper-scripts checkout ABSENT -> no override wired (falls to production).
wire dm-qubes-template-build-tests
check "absent helper-scripts: HELPER_SCRIPTS_PATH not wired at a nonexistent path" \
   "$(wired_helper_scripts_path)" 'NONE'

## Case 2: helper-scripts checkout PRESENT -> wired to the real dir.
mkdir --parents -- "${work}/packages/kicksecure/helper-scripts"
wire dm-qubes-template-build-tests
check "present helper-scripts: HELPER_SCRIPTS_PATH wired to the checkout" \
   "$(wired_helper_scripts_path)" \
   "HELPER_SCRIPTS_PATH=${work}/packages/kicksecure/helper-scripts"

printf '%s\n' "" "${pass} pass, ${fail} fail, 0 skip"
if [ "${fail}" -ne 0 ]; then
   printf '%s\n' "FAILED"
   exit 1
fi
printf '%s\n' "OK"
