#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## tb-starter torbrowser tb_i2p: cross-identity (i2p-over-Tor) launch refusal.
##
## REGRESSION this guards: once a Tor Browser profile has been used as
## i2pbrowser (an 'i2pmarker' file is dropped in tb_browser_folder), it must
## NEVER be started again as plain torbrowser -- reusing the same profile over
## Tor would link the i2p identity to the Tor identity. tb_i2p enforces this: if
## 'i2pmarker' exists and tb_i2p_browser is not "true", it errors and 'exit 2'.
## It must NOT refuse (and must not create a marker) for a normal first-time Tor
## Browser launch. This pins the refusal condition and the no-false-refusal path.
##
## Drives the REAL torbrowser (sourced; source-able via its was_executed guard --
## the source-ability itself is guarded by check_noexec_do_test.sh in this suite)
## with 'output' stubbed to a no-op. A missing dependency is a HARD FAIL, never a
## skip.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

[ -v TB_STARTER_REPO ] || TB_STARTER_REPO=""
[ -v HELPER_SCRIPTS_REPO ] || HELPER_SCRIPTS_REPO=""

if [ -n "${TB_STARTER_REPO}" ]; then
  subject="${TB_STARTER_REPO}/usr/bin/torbrowser"
else
  subject='/usr/bin/torbrowser'
fi

if [ -n "${HELPER_SCRIPTS_REPO}" ]; then
  helper_root="${HELPER_SCRIPTS_REPO}"
else
  helper_root=""
fi
check_runtime="${helper_root}/usr/libexec/helper-scripts/check_runtime.bsh"
has_lib="${helper_root}/usr/libexec/helper-scripts/has.bsh"

## Subject + helper-scripts libs are REQUIRED: absent means tb-starter /
## helper-scripts is not checked out or installed, an environment bug -> FATAL.
if [ ! -r "${subject}" ]; then
  printf '%s\n' "FATAL: torbrowser not readable at '${subject}'" >&2
  printf '%s\n' "set TB_STARTER_REPO to a tb-starter checkout, or install tb-starter" >&2
  exit 1
fi
if [ ! -r "${check_runtime}" ] || [ ! -r "${has_lib}" ]; then
  printf '%s\n' "FATAL: helper-scripts libs not readable under '${helper_root}/usr'" >&2
  printf '%s\n' "set HELPER_SCRIPTS_REPO to a helper-scripts checkout, or install helper-scripts" >&2
  exit 1
fi

# shellcheck disable=SC1090,SC1091
source "${has_lib}"
if ! has safe-rm; then
  printf '%s\n' "FATAL: safe-rm not on PATH" >&2
  exit 1
fi

## torbrowser resolves its sourced libs via HELPER_SCRIPTS_PATH.
export HELPER_SCRIPTS_PATH="${helper_root}"

test_dir="$(mktemp --directory)"
cleanup_handler() {
  # shellcheck disable=SC2317  # reached via the EXIT trap, not a direct call.
  safe-rm --recursive --force -- "${test_dir}" || true
}
trap cleanup_handler EXIT

## Source the REAL torbrowser (no auto-run: was_executed guard).
# shellcheck disable=SC1090,SC1091
source "${subject}"

if ! declare -F tb_i2p >/dev/null; then
  printf '%s\n' "FATAL: tb_i2p not defined after sourcing '${subject}'" >&2
  exit 1
fi

## Stubs/globals the function reads. 'output' -> a no-op so the error dialog
## calls succeed without a GUI; the refusal still 'exit 2's after them.
# shellcheck disable=SC2034  # read by the sourced tb_i2p.
output="true"
# shellcheck disable=SC2034
output_opts=()
# shellcheck disable=SC2034
TITLE="tb-starter-test"

pass=0
fail=0

## Run tb_i2p in a subshell so its 'exit' does not end the runner; capture rc.
run_tb_i2p() {
  local rc=0
  ( tb_i2p >/dev/null 2>&1 ) || rc=$?
  printf '%s' "${rc}"
}

## (1) THE security property: a profile carrying 'i2pmarker', started WITHOUT
## tb_i2p_browser=true, must be refused (exit 2) -- never launched over Tor.
marked_dir="${test_dir}/marked"
mkdir --parents -- "${marked_dir}"
touch -- "${marked_dir}/i2pmarker"
# shellcheck disable=SC2034  # read by the sourced tb_i2p.
tb_browser_folder="${marked_dir}"
# shellcheck disable=SC2034
tb_i2p_browser=""
refuse_rc="$(run_tb_i2p)"
if [ "${refuse_rc}" = "2" ]; then
  pass=$((pass + 1))
  printf '%s\n' "PASS: refuses ex-i2p profile over Tor (exit 2)"
else
  fail=$((fail + 1))
  printf '%s\n' "FAIL: ex-i2p refusal (expected exit 2, got ${refuse_rc})"
fi

## (2) No false refusal: a normal Tor Browser profile (no 'i2pmarker'), started
## without tb_i2p_browser=true, returns 0 and must NOT create a marker or do any
## i2p setup.
clean_dir="${test_dir}/clean"
mkdir --parents -- "${clean_dir}"
# shellcheck disable=SC2034  # read by the sourced tb_i2p.
tb_browser_folder="${clean_dir}"
# shellcheck disable=SC2034
tb_i2p_browser=""
normal_rc="$(run_tb_i2p)"
marker_state="absent"
if [ -e "${clean_dir}/i2pmarker" ]; then
  marker_state="present"
fi
if [ "${normal_rc}" = "0" ] && [ "${marker_state}" = "absent" ]; then
  pass=$((pass + 1))
  printf '%s\n' "PASS: normal Tor Browser launch not refused, no marker created"
else
  fail=$((fail + 1))
  printf '%s\n' "FAIL: normal launch (expected rc 0 + no marker, got rc ${normal_rc}, marker ${marker_state})"
fi

printf '%s\n' ""
printf '%s\n' "$((pass + fail)) case(s), ${pass} passed, ${fail} failed"
if [ "${fail}" -ne 0 ]; then
  exit 1
fi
exit 0
