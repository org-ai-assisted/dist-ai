#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Regression test for the dist_build_sign_and_tag / dist_build_ignore_unsigned
## defaults (variables.d/10_misc.bsh), verify-by-default.
##
## THE CONTRACT:
##   - dist_build_sign_and_tag defaults 'false' (signing rewrites submodule
##     HEADs + re-commits gitlinks; a normal build does not want that).
##   - dist_build_ignore_unsigned defaults 'false': signature verification is ON
##     by default. A local/dev build on its own unsigned tree opts out via
##     --allow-unsigned (forbidden for AI sessions, which must --sign-and-tag;
##     mutually exclusive with redistributable, which always verifies).
##   - An explicit value still wins over the default.
##
## Sources the REAL help-steps/variables the same way help-steps/git_sanity_test
## bootstraps it standalone (dist_build_source_run=true; source pre; source
## variables), so it tests the shipped code, not a copy. FAILS if either default
## drifts (ignore_unsigned to skip 'true', or sign_and_tag to auto-sign 'true').
##
## Needs a full derivative-maker checkout (helper-scripts submodule present);
## self-skips 77 when absent. No root, no network, no build.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

if [ -n "${DERIVATIVE_MAKER_DIR:-}" ]; then
   dm_checkout="${DERIVATIVE_MAKER_DIR}"
else
   dm_checkout="${HOME}/derivative-maker"
fi

variables_file="${dm_checkout}/help-steps/variables"
helper_scripts_git="${dm_checkout}/packages/kicksecure/helper-scripts/.git"
if [ ! -r "${variables_file}" ] || [ ! -e "${helper_scripts_git}" ]; then
   printf '%s\n' "SKIP: no full derivative-maker checkout at '${dm_checkout}' (set DERIVATIVE_MAKER_DIR); help-steps + the helper-scripts submodule are superproject artifacts." >&2
   ## style-ok: allow-skip: help-steps/variables + the helper-scripts submodule live in the derivative-maker superproject, absent in a standalone dmf component checkout
   exit 77
fi

pass() {
   printf '%s\n' "PASS: $*"
}
test_failures=0
fail() {
   printf '%s\n' "FAIL: $*" >&2
   test_failures=$((test_failures + 1))
}

workdir=""
cleanup() {
   [ -z "${workdir}" ] || safe-rm --recursive --force -- "${workdir}"
}
trap cleanup EXIT
workdir="$(mktemp --directory)"
## variables refuses a binary folder whose path lacks 'derivative-binary'
## (a guard on its own 'rm --recursive'); honour it.
bin_dir="${workdir}/derivative-binary"
## What the sourced files printed. Shown on a failure, since it holds the reason.
source_log="${workdir}/source.log"
mkdir --parents -- "${bin_dir}"

## Resolve the two flags for a given set of PRESET env assignments by sourcing
## the real variables. Echoes '<sign_and_tag> <ignore_unsigned>'. pre installs
## an EXIT trap that logs a completion line to stdout AFTER the printf, so the
## result is emitted behind a 'RESULT=' marker and filtered out here -- otherwise
## the parse grabs the trap line's trailing word. An empty result (a source that
## died before the coupling) is treated as a failure by the caller, not a pass.
resolve() {
   ## Scope the config dirs to the IN-TREE buildconfig.d. The default list also
   ## sources /etc/buildconfig-dist.d and ${HOMEVAR}/buildconfig.d, so a
   ## developer's local override decides the answer and the test reports a code
   ## regression that is not one -- observed on a host carrying a
   ## 50_sign_and_tag.conf.
   env --unset=dist_build_sign_and_tag \
       --unset=dist_build_ignore_unsigned \
       --unset=dist_build_redistributable \
       dist_build_config_dirs_list="${dm_checkout}/buildconfig.d" \
       "$@" \
       binary_build_folder_dist="${bin_dir}" \
       source_code_folder_dist="${dm_checkout}" \
       dist_build_source_run=true \
       source_log="${source_log}" \
       bash <<'INNER' | sed -n 's/^RESULT=//p'
cd "${source_code_folder_dist}/help-steps" || exit 9
## 'pre' refuses to go on without a working sudo. Reading two settings needs no root, so answer that
## check here and run nothing.
sudo() { return 0; }
source ./pre >>"${source_log}" 2>&1
source ./variables >>"${source_log}" 2>&1
printf '%s\n' "RESULT=${dist_build_sign_and_tag:-UNSET} ${dist_build_ignore_unsigned:-UNSET}"
INNER
}

assert_case() {
   local label="$1" want_sign="$2" want_ignore="$3"
   shift 3
   local got sign ignore resolve_rc
   ## Under errexit a failing 'resolve' would abort the whole test at the
   ## assignment, with no message at all: exit 1 and silence, which reads as a
   ## crash rather than as the verdict it is. Capture the status and SAY what
   ## happened instead.
   resolve_rc=0
   truncate --size=0 -- "${source_log}"
   got="$(resolve "$@")" || resolve_rc=$?
   if [ "${resolve_rc}" -ne 0 ] || [ -z "${got}" ]; then
      fail "${label}: sourcing help-steps/variables failed (rc=${resolve_rc}); no values to compare. Last output:"
      tail --lines=30 -- "${source_log}" | sed 's/^/    | /' >&2
      return 0
   fi
   sign="${got%% *}"
   ignore="${got##* }"
   if [ "${sign}" = "${want_sign}" ] && [ "${ignore}" = "${want_ignore}" ]; then
      pass "${label}: sign_and_tag=${sign} ignore_unsigned=${ignore}"
   else
      fail "${label}: got sign_and_tag=${sign} ignore_unsigned=${ignore}; want ${want_sign}/${want_ignore}"
   fi
}

## default (no presets): do not sign, and verify (ignore_unsigned=false).
assert_case "default (local/dev)"          "false" "false"
## explicit opt-in: sign, and verify.
assert_case "opt-in --sign-and-tag true"   "true"  "false" dist_build_sign_and_tag=true
## redistributable dispatch opts in: sign, and verify.
assert_case "redistributable + opt-in"     "true"  "false" dist_build_redistributable=true dist_build_sign_and_tag=true
## an explicit skip opt-out is honored over the verify default.
assert_case "explicit ignore=true honored"  "false" "true"  dist_build_ignore_unsigned=true
## an explicit verify value is honored too.
assert_case "explicit ignore=false honored" "false" "false" dist_build_ignore_unsigned=false

if [ "${test_failures}" -ne 0 ]; then
   printf '%s\n' "FAILED: ${test_failures} assertion(s)." >&2
   exit 1
fi
printf '%s\n' "OK: sign-and-tag default coupling."
