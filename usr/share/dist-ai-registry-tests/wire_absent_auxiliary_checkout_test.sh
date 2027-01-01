#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003  -- 3-space indent to match the dist-ai-registry-tests siblings.

## dist-ai-tests-all's wire() must pass the auxiliary helper-scripts / developer-meta-files
## checkout path THROUGH unconditionally -- it must NOT existence-check and null it when the
## checkout is absent under --repo-root. pkg_dir() deliberately yields the checkout path
## (non-empty) even when absent, because the consuming suites treat a non-empty but unreadable
## *_PATH/*_REPO as a FAIL-CLOSED signal (set-keyboard-layout root_guard, helper-scripts-lib
## accountctl, sanitize-string resolve): they refuse to silently fall back to the installed
## /usr/libexec copy. Nulling an absent checkout would let them test the PRODUCTION tool and
## report green for a checkout that was never there -- the exact silent-pass the "missing
## required dependency is FATAL, never a silent fallback" rule forbids. This pins the
## passthrough so that regression is not re-introduced. Extracts the REAL pkg_dir() + wire()
## from the shipped orchestrator (not source-able; same approach as pkg_dir_env_override_test.sh).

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

## Clear any ambient per-subject override (DIST_AI_PKG_<NAME>, read by pkg_dir) so the
## default-path assertions below resolve deterministically regardless of the caller's env.
for __ov in ${!DIST_AI_PKG_@}; do unset "${__ov}"; done

## Resolution context wire()/pkg_dir() read via dynamic scope.
# shellcheck disable=SC2034
component=''
# shellcheck disable=SC2034
component_root=''
# shellcheck disable=SC2034
helper_scripts_root=''
## pkg_dir() dereferences this under nounset; mirror the orchestrator's top-level default.
# shellcheck disable=SC2034
genmkfile_root=''
# shellcheck disable=SC2034
mydir='/opt/dist-ai/usr/bin'
wire_env=()
# shellcheck disable=SC2034
wire_args=()

work="$(mktemp --directory)"
## Preserve the test's real exit status across cleanup: capture $? on trap entry and re-exit with
## it, so a cleanup hiccup cannot rewrite the result -- WITHOUT masking safe-rm. safe-rm is a
## required dependency; call it directly (no '|| true') so an absent/failed one is loud on stderr
## instead of silently leaving the temp tree while the result still reads green.
cleanup() {
   local rc=$?
   safe-rm --recursive --force -- "${work}"
   exit "${rc}"
}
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

## Return the $1=... element of wire_env, or 'NONE'.
wired_var() {
   local e
   for e in "${wire_env[@]}"; do
      if [[ "${e}" == "$1="* ]]; then
         printf '%s' "${e}"
         return 0
      fi
   done
   printf '%s' 'NONE'
}
wired_helper_scripts_path() {
   wired_var HELPER_SCRIPTS_PATH
}

## dm-qubes-template-build wires HELPER_SCRIPTS_PATH from the helper-scripts checkout.
# shellcheck disable=SC2034  # read by the eval'd wire()/pkg_dir() via dynamic scope.
repo_root="${work}"
mkdir --parents -- "${work}/packages/kicksecure/dm-qubes-template-build"

## Case 1: helper-scripts checkout ABSENT -> STILL wired to the (non-empty) checkout path,
## so the consuming suite fail-closes on it instead of silently testing the installed copy.
## If wire() is ever changed to null an absent auxiliary root, this case drops to 'NONE'.
wire dm-qubes-template-build-tests
check "absent helper-scripts: HELPER_SCRIPTS_PATH still wired to the checkout path (fail-closed)" \
   "$(wired_helper_scripts_path)" \
   "HELPER_SCRIPTS_PATH=${work}/packages/kicksecure/helper-scripts"

## Case 2: helper-scripts checkout PRESENT -> wired to the same real dir.
mkdir --parents -- "${work}/packages/kicksecure/helper-scripts"
wire dm-qubes-template-build-tests
check "present helper-scripts: HELPER_SCRIPTS_PATH wired to the checkout" \
   "$(wired_helper_scripts_path)" \
   "HELPER_SCRIPTS_PATH=${work}/packages/kicksecure/helper-scripts"

## Case 3: the virtualbox-host toolchain guards read kicksecure-meta-packages.
wire dist-installer-cli-tests
check "dist-installer-cli: KICKSECURE_META_PACKAGES_REPO wired to the checkout path" \
   "$(wired_var KICKSECURE_META_PACKAGES_REPO)" \
   "KICKSECURE_META_PACKAGES_REPO=${work}/packages/kicksecure/kicksecure-meta-packages"

## sdwdate-gui imports tor_control_panel: the suite must get the checkout, not the
## installed package, so the checkout comes before every other path but the subject.
PYTHONPATH='/inherited' wire sdwdate-gui-tests
check "sdwdate-gui: the tor-control-panel checkout is second in PYTHONPATH" \
   "$(wired_var PYTHONPATH | cut --delimiter=: --fields=2)" \
   "${work}/packages/kicksecure/tor-control-panel/usr/lib/python3/dist-packages"

## Case 4: standalone-component mode cannot resolve it, so it must stay unwired: an empty
## assignment would override the checkout the CI exports.
# shellcheck disable=SC2034
repo_root=''
# shellcheck disable=SC2034
component='usability-misc'
# shellcheck disable=SC2034
component_root="${work}"
wire dist-installer-cli-tests
check "dist-installer-cli, component mode: KICKSECURE_META_PACKAGES_REPO left to the caller" \
   "$(wired_var KICKSECURE_META_PACKAGES_REPO)" \
   'NONE'

printf '%s\n' "" "${pass} pass, ${fail} fail, 0 skip"
if [ "${fail}" -ne 0 ]; then
   printf '%s\n' "FAILED"
   exit 1
fi
printf '%s\n' "OK"
