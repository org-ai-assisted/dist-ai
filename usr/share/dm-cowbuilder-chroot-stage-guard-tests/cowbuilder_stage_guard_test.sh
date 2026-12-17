#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Regression for the dm-cowbuilder-chroot-stage-tests GUARD's matching logic. Drives the REAL
## guard end-to-end against crafted fixture build-steps.d/1300_cowbuilder-setup +
## help-steps/pbuilder-chroot-script-virtualbox trees (a mktemp DERIVATIVE_MAKER_DIR) and asserts
## its exit verdict (0 all-pass / 1 any-fail). Each fixture varies ONE check and keeps the other at
## a real, valid form, so the guard's verdict isolates the check under test.
##
## THE BUGS IT GUARDS:
##   V2a logical_lines joined `\`-continuations BEFORE stripping whole-line comments, so a
##       `\`-terminated comment swallowed the following real cp line (false-red staging).
##   V2b the staging regex matched `cp`/`install` ANYWHERE on the line (a `printf ... cp ... path`
##       decoy false-GREEN) and required base_folder BEFORE check_runtime.bsh (a dir-target copy
##       false-RED).
##   V2c the neutralization regex matched the WHOLE invocation line, so a trailing
##       `# ...HELPER_SCRIPTS_PATH=...` comment false-PASSED a leaking invocation; and it accepted
##       only ""/bare, so HELPER_SCRIPTS_PATH='' false-FAILED.
## CANARY: on the pre-fix guard the false-green/false-pass cases exit 0 (should be 1) and the
## false-red cases exit 1 (should be 0), so the assertions below do not hold.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

test_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

subject=""
for candidate in "${DM_COWBUILDER_CHROOT_STAGE_TESTS:-}" \
  "${test_dir}/../../bin/dm-cowbuilder-chroot-stage-tests" \
  "/usr/bin/dm-cowbuilder-chroot-stage-tests"; do
  [ -n "${candidate}" ] || continue
  if [ -x "${candidate}" ]; then
    subject="$(readlink --canonicalize -- "${candidate}")"
    break
  fi
done
if [ -z "${subject}" ]; then
  printf '%s\n' "FATAL: dm-cowbuilder-chroot-stage-tests not found (set DM_COWBUILDER_CHROOT_STAGE_TESTS)." >&2
  exit 1
fi

work="$(mktemp --directory)"
# shellcheck disable=SC2317  ## runs via the EXIT trap
cleanup() {
  safe-rm --recursive --force -- "${work}"
}
trap cleanup EXIT

## Real, VALID forms (match derivative-maker's actual 1300_cowbuilder-setup line 320 +
## pbuilder-chroot-script-virtualbox line 167), used as the untested-check baseline in each case.
setup_valid="$(cat <<'EOF'
   check_runtime_dist_source="${source_code_folder_dist}/packages/kicksecure/helper-scripts/usr/libexec/helper-scripts/check_runtime.bsh"
   ${SUDO_TO_ROOT} cp -- "${check_runtime_dist_source}" "${base_folder}/usr/libexec/helper-scripts/check_runtime.bsh"
EOF
)"
vbox_valid='HELPER_SCRIPTS_PATH="" /usr/libexec/helper-scripts/per-uid-runtime-mount --mkdir-only --path /run/flocker --uid "dm-vbox-temp"'

## V2a fixture: a `\`-terminated whole-line comment sits IMMEDIATELY above the real cp line. On the
## pre-fix guard the continuation-join runs first and glues the comment onto the cp line, which the
## subsequent comment-strip then deletes -- the cp line vanishes (staging false-RED).
setup_continuation_comment="$(cat <<'EOF'
   check_runtime_dist_source="${source_code_folder_dist}/packages/kicksecure/helper-scripts/usr/libexec/helper-scripts/check_runtime.bsh"
   ## stage check_runtime.bsh into the chroot below \
   ${SUDO_TO_ROOT} cp -- "${check_runtime_dist_source}" "${base_folder}/usr/libexec/helper-scripts/check_runtime.bsh"
EOF
)"

## write_fixture SETUP_CONTENT VBOX_CONTENT -> a DERIVATIVE_MAKER_DIR under ${work} with the two
## build files. Prints the dir.
write_fixture() {
  local setup_content="$1" vbox_content="$2"
  local dir
  dir="$(mktemp --directory -- "${work}/dm.XXXXXX")"
  mkdir -p -- "${dir}/build-steps.d" "${dir}/help-steps"
  printf '%s\n' "${setup_content}" > "${dir}/build-steps.d/1300_cowbuilder-setup"
  printf '%s\n' "${vbox_content}" > "${dir}/help-steps/pbuilder-chroot-script-virtualbox"
  printf '%s' "${dir}"
}

## run_guard DIR -> sets GUARD_RC, GUARD_OUT.
run_guard() {
  GUARD_RC=0
  GUARD_OUT="$(DERIVATIVE_MAKER_DIR="$1" bash -- "${subject}" 2>&1)" || GUARD_RC=$?
}

pass=0
fail=0
## expect VERDICT DESC: VERDICT is 0 (guard must PASS) or 1 (guard must FAIL). Compares GUARD_RC.
expect() {
  if [ "${GUARD_RC}" -eq "$1" ]; then
    pass=$((pass + 1))
    printf '%s\n' "PASS: $2"
  else
    fail=$((fail + 1))
    printf '%s\n' "FAIL: $2 (guard exit ${GUARD_RC}, wanted $1)"
    printf '%s\n' "${GUARD_OUT}"
  fi
}

## --- baseline: real valid forms -> guard PASSES -------------------------------------------------
run_guard "$(write_fixture "${setup_valid}" "${vbox_valid}")"
expect 0 "baseline: real staging + real neutralization -> PASS"

## --- V2b false-green: a printf decoy of the path is NOT a staging copy -> guard FAILS ------------
run_guard "$(write_fixture \
  "printf '%s\\n' cp \"\${base_folder}/usr/libexec/helper-scripts/check_runtime.bsh\"" \
  "${vbox_valid}")"
expect 1 "V2b: printf decoy does NOT satisfy staging (no false-green)"

## --- V2b false-red: a dir-target copy (filename in the SOURCE) IS a staging copy -> guard PASSES -
run_guard "$(write_fixture \
  "   \${SUDO_TO_ROOT} cp -- \"\${some_src_dir}/check_runtime.bsh\" \"\${base_folder}/usr/libexec/helper-scripts/\"" \
  "${vbox_valid}")"
expect 0 "V2b: dir-target copy satisfies staging (no false-red)"

## --- V2a: a `\`-terminated comment above the real cp line must NOT swallow it -> guard PASSES ----
run_guard "$(write_fixture "${setup_continuation_comment}" "${vbox_valid}")"
expect 0 "V2a: continuation-terminated comment does not swallow the cp line (no false-red)"

## --- V2c false-pass: a trailing comment mentioning HELPER_SCRIPTS_PATH= must NOT neutralize ------
run_guard "$(write_fixture \
  "${setup_valid}" \
  '/usr/libexec/helper-scripts/per-uid-runtime-mount --mkdir-only --path /run/flocker --uid "dm-vbox-temp"  # set HELPER_SCRIPTS_PATH= elsewhere')"
expect 1 "V2c: trailing-comment mention does NOT count as neutralization (no false-pass)"

## --- V2c false-fail: HELPER_SCRIPTS_PATH='' is a valid neutralization -> guard PASSES ------------
run_guard "$(write_fixture \
  "${setup_valid}" \
  "HELPER_SCRIPTS_PATH='' /usr/libexec/helper-scripts/per-uid-runtime-mount --mkdir-only --path /run/flocker --uid \"dm-vbox-temp\"")"
expect 0 "V2c: single-quoted empty assignment counts as neutralization (no false-fail)"

## --- staging: a sudo invocation WITH options is a valid copy -> guard PASSES ---------------------
run_guard "$(write_fixture \
  "   sudo --non-interactive cp -- \"\${src}/check_runtime.bsh\" \"\${base_folder}/usr/libexec/helper-scripts/check_runtime.bsh\"" \
  "${vbox_valid}")"
expect 0 "staging: sudo with options is accepted (no false-red)"

## --- staging: an optionless flag + decoy command must NOT false-green (no sudo-operand parsing) ---
## A matcher that skipped a separate-word operand after each option would read 'echo' as -n's operand
## and false-green this line, whose real command is 'echo', not a copy. The guard must reject it.
run_guard "$(write_fixture \
  "   sudo --non-interactive echo cp \"\${base_folder}/usr/libexec/helper-scripts/check_runtime.bsh\"" \
  "${vbox_valid}")"
expect 1 "staging: 'sudo <flag> echo cp ...' runs echo, not cp -- NOT staging (no false-green)"

## --- staging: near-miss paths must NOT count (boundary-anchored) -> guard FAILS ------------------
run_guard "$(write_fixture \
  "   \${SUDO_TO_ROOT} cp -- \"\${src}/check_runtime.bsh.old\" \"\${base_folder}/usr/libexec/helper-scripts/\"" \
  "${vbox_valid}")"
expect 1 "staging: check_runtime.bsh.old is NOT check_runtime.bsh (no false-green)"
run_guard "$(write_fixture \
  "   \${SUDO_TO_ROOT} cp -- \"\${src}/check_runtime.bsh\" \"\${base_folder}/usr/libexec/helper-scripts/README\"" \
  "${vbox_valid}")"
expect 1 "staging: copy landing in README is NOT staging check_runtime.bsh (no false-green)"
run_guard "$(write_fixture \
  "   \${SUDO_TO_ROOT} cp -- \"\${src}/check_runtime.bsh\" \"\${base_folder}/usr/libexec/helper-scripts-NOT/\"" \
  "${vbox_valid}")"
expect 1 "staging: helper-scripts-NOT dir is NOT the chroot helper-scripts dir (no false-green)"

## --- neutralization: --unset= is boundary-anchored and env space/-u forms count ------------------
run_guard "$(write_fixture \
  "${setup_valid}" \
  'env --unset=HELPER_SCRIPTS_PATH_OLD /usr/libexec/helper-scripts/per-uid-runtime-mount --mkdir-only --path /run/flocker')"
expect 1 "neutralization: --unset=HELPER_SCRIPTS_PATH_OLD does NOT neutralize (no false-pass)"
run_guard "$(write_fixture \
  "${setup_valid}" \
  'env --unset HELPER_SCRIPTS_PATH /usr/libexec/helper-scripts/per-uid-runtime-mount --mkdir-only --path /run/flocker')"
expect 0 "neutralization: env --unset VAR (space form) counts (no false-fail)"
run_guard "$(write_fixture \
  "${setup_valid}" \
  'env -u HELPER_SCRIPTS_PATH /usr/libexec/helper-scripts/per-uid-runtime-mount --mkdir-only --path /run/flocker')"
expect 0 "neutralization: env -u VAR counts (no false-fail)"

printf '%s\n' "" "$(basename -- "$0"): ${pass} pass, ${fail} fail"
[ "${fail}" -eq 0 ] || exit 1
exit 0
