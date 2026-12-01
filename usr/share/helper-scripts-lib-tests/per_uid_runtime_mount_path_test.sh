#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Regression: per-uid-runtime-mount's --path validation must reject a bare
## trailing-slash base BEFORE it can widen a directory. '/run/' (e.g. '/run/' built
## from an empty name var) once slipped past the reject arm but matched the '/run/*'
## accept arm (glob '*' matches empty), so 'install --directory --mode=0711 /run/'
## changed /run ITSELF 0755 -> 0711, stripping read/list from every non-root user
## system-wide.
##
## Every case feeds a BOGUS --uid, so the subject stops at uid resolution -- AFTER
## --path validation but BEFORE the root check and any install/mount. That makes the
## canaries uid-independent (safe even when the suite runs as root) and guarantees no
## filesystem side effect: a rejected path dies at validation; an accepted path dies
## at uid resolution. Neither leg ever reaches install. Drives the REAL script via
## HELPER_SCRIPTS_REPO.
##
## Canary (FAIL-on-old / PASS-on-new): '/run/' must be rejected with the VALIDATION
## message. A tree without the fix passes '/run/' through validation (the next error
## is the uid one, not the path one) -- so the validation-message assertion fails.
##
## Exit: 0 pass | 1 fail.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

hs_root="${HELPER_SCRIPTS_REPO:-}"
## Reject an empty HELPER_SCRIPTS_REPO BEFORE building subject: an unset repo would
## leave subject at '/usr/libexec/helper-scripts/per-uid-runtime-mount' (the INSTALLED
## copy), which can exist and pass the readability check -- exercising a stale install
## instead of the checkout under test (dist-ai CLAUDE.md: drive the ACTUAL scripts from
## the checkout, never a copy). A required base unset is FATAL, never a silent fallback.
if [ -z "${hs_root}" ]; then
  printf '%s\n' "FATAL: HELPER_SCRIPTS_REPO unset -- refusing to fall back to the installed /usr/libexec copy; set it to a helper-scripts checkout." >&2
  exit 1
fi
subject="${hs_root}/usr/libexec/helper-scripts/per-uid-runtime-mount"
if [ ! -r "${subject}" ]; then
  printf '%s\n' "FATAL: per-uid-runtime-mount not readable: '${subject}'" >&2
  printf '%s\n' "set HELPER_SCRIPTS_REPO to a helper-scripts checkout." >&2
  exit 1
fi

## The validation leg must never reach a filesystem action; snapshot /run's mode so a
## regression that DID widen it is caught even if the message somehow matched.
run_mode_before="$(stat --format='%a' -- /run)"

pass_count=0
fail_count=0
ok() {
  printf '%s\n' "PASS: ${1}"
  pass_count=$(( pass_count + 1 ))
}
notok() {
  printf '%s\n' "FAIL: ${1}" >&2
  [ -n "${2:-}" ] && printf '%s\n' "      ${2}" >&2
  fail_count=$(( fail_count + 1 ))
}

## A username that cannot resolve, so the subject fails at uid resolution (before the
## root check and any install/mount), regardless of the caller's uid. Contains a
## non-digit so it is treated as a name (not a numeric uid) and looked up via getent.
bogus_uid="nosuchuser_peruidtest"

## Run the real script with the given --path and the bogus --uid; set rc and msg. The
## '|| rc=$?' keeps errexit from aborting on the expected non-zero.
run_rc=0
run_msg=""
run_path() {
  run_rc=0
  run_msg="$(bash "${subject}" --mount --path "${1}" --uid "${bogus_uid}" 2>&1 >/dev/null)" || run_rc=$?
}

## A path that must be REJECTED AT VALIDATION: non-zero exit and the "/run/<name>"
## validation message (the bogus-uid error would be different, so a passed path fails
## this assertion).
expect_validation_reject() {
  run_path "${2}"
  if [ "${run_rc}" -ne 0 ] \
    && [[ "${run_msg}" == *'must be /run/<name>'* ]]; then
    ok "${1}: rejected at --path validation"
  else
    notok "${1}: not rejected at validation" "rc=${run_rc} msg=[${run_msg}]"
  fi
}

## A path that must PASS validation: it then dies at the bogus-uid resolution, so the
## error is NOT the "/run/<name>" one. Proves the tightening did not over-reject a
## legitimate '/run/<name>'.
expect_passes_validation() {
  run_path "${2}"
  if [ "${run_rc}" -ne 0 ] && [[ "${run_msg}" != *'must be /run/<name>'* ]]; then
    ok "${1}: passed --path validation"
  else
    notok "${1}: wrongly rejected at validation" "rc=${run_rc} msg=[${run_msg}]"
  fi
}

## The canary and its siblings.
expect_validation_reject "bare trailing slash '/run/'" "/run/"
expect_validation_reject "bare '/run'"                 "/run"
expect_validation_reject "trailing slash '/run/foo/'"  "/run/foo/"
expect_validation_reject "dot segment '/run/.hidden'"  "/run/.hidden"
expect_validation_reject "empty path"                  ""

## Positive control: a legitimate single-component base still accepted.
expect_passes_validation "legit '/run/foo'" "/run/foo"

run_mode_after="$(stat --format='%a' -- /run)"
if [ "${run_mode_before}" = "${run_mode_after}" ]; then
  ok "/run mode unchanged (${run_mode_after})"
else
  notok "/run mode changed by the validation leg" "before=${run_mode_before} after=${run_mode_after}"
fi

printf '%s\n' ""
printf '%s\n' "===== per-uid-runtime-mount --path: ${pass_count} pass, ${fail_count} fail ====="
[ "${fail_count}" -eq 0 ]
