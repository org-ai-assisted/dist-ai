#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## tb-starter torbrowser check_noexec_do: noexec detection for ~/.tb.
##
## check_noexec_do decides whether tb_home_folder (~/.tb) is executable. Its
## RETURN POLARITY matches its caller check_noexec: success (0)
## means "executable, no remount needed", failure (1) means "noexec, remount".
##
## REGRESSION this guards: detecting an INHERITED noexec on a path that may not
## exist yet. check_noexec_do must report noexec when ~/.tb sits under a noexec
## mount (e.g. a noexec /home) even though ~/.tb is not its own mount line and
## often does not exist when the check runs. It uses 'findmnt --target' to resolve
## the COVERING mount and matches the OPTIONS token-wise -- but findmnt needs an
## EXISTING path (it exits non-zero on a missing one, see the findmnt stub), so
## the function must first resolve the nearest existing ANCESTOR. It also FAILS
## SAFE: any uncertainty (findmnt failure, empty / non-absolute folder) returns 1
## (noexec -> remount), never 0, which would launch TB on a noexec home. This
## pins the ancestor-resolution, the fail-safe direction, and the polarity.
##
## Drives the REAL torbrowser (sourced; it is source-able via its was_executed
## guard) with a stub findmnt. A missing dependency is a HARD FAIL, never a skip.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

tool_dir="$(cd -- "$(dirname -- "$(readlink --canonicalize -- "$0")")" && pwd)"
findmnt_stub="${tool_dir}/check_noexec_do_findmnt_stub.sh"
probe="${tool_dir}/torbrowser_source_probe.sh"

[ -v TB_STARTER_REPO ] || TB_STARTER_REPO=""
[ -v HELPER_SCRIPTS_REPO ] || HELPER_SCRIPTS_REPO=""

if [ -n "${TB_STARTER_REPO}" ]; then
  subject="${TB_STARTER_REPO}/usr/bin/torbrowser"
else
  subject='/usr/bin/torbrowser'
fi

## torbrowser sources check_runtime.bsh at load; its prefix is HELPER_SCRIPTS_PATH
## (empty -> the installed /usr). helper_root is that prefix.
if [ -n "${HELPER_SCRIPTS_REPO}" ]; then
  helper_root="${HELPER_SCRIPTS_REPO}"
else
  helper_root=""
fi
check_runtime="${helper_root}/usr/libexec/helper-scripts/check_runtime.bsh"
has_lib="${helper_root}/usr/libexec/helper-scripts/has.bsh"

## The SUBJECT (torbrowser) and the helper-scripts libs it sources are REQUIRED
## dependencies: absent means tb-starter / helper-scripts is not checked out or
## installed, an environment bug -> FATAL (exit 1), never a skip (R-220).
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
if [ ! -x "${findmnt_stub}" ] || [ ! -x "${probe}" ]; then
  printf '%s\n' "FATAL: test support scripts missing under '${tool_dir}'" >&2
  exit 1
fi

# shellcheck disable=SC1090,SC1091
source "${has_lib}"
if ! has safe-rm; then
  printf '%s\n' "FATAL: safe-rm not on PATH" >&2
  exit 1
fi

## torbrowser resolves its libs via HELPER_SCRIPTS_PATH; the probe reads SUBJECT.
export HELPER_SCRIPTS_PATH="${helper_root}"
export SUBJECT="${subject}"

test_dir="$(mktemp --directory)"
cleanup_handler() {
  ## Best-effort: a cleanup failure must not fire errexit in the trap and flip a
  ## passing run to a non-zero exit (the runner keys on the exit code).
  # shellcheck disable=SC2317  # reached via the EXIT trap, not a direct call.
  safe-rm --recursive --force -- "${test_dir}" || true
}
trap cleanup_handler EXIT

## The stub goes on PATH under the real tool name findmnt.
bindir="${test_dir}/bin"
mkdir --parents -- "${bindir}"
ln --symbolic -- "${findmnt_stub}" "${bindir}/findmnt"
export PATH="${bindir}:${PATH}"

pass=0
fail=0

## (1) Source-ability: sourcing torbrowser must not auto-run, must not leak
## strict-mode, and must define check_noexec_do + main (run in a child shell).
## Require BOTH exit 0 AND the 'PROBE-COMPLETE' sentinel: a subject that exits
## while being sourced (auto-run footer, stray top-level 'exit') would otherwise
## pass vacuously. A 'timeout' bounds an auto-running subject that never returns
## (a pre-sourceable regression would launch the real browser), so the supposedly
## network-free test cannot hang or perform real activity.
probe_rc=0
probe_out="$(timeout --kill-after=5 10 "${probe}" 2>/dev/null)" || probe_rc=$?
case "${probe_out}" in
*PROBE-COMPLETE*)
  probe_complete=1
  ;;
*)
  probe_complete=0
  ;;
esac
if [ "${probe_rc}" -eq 0 ] && [ "${probe_complete}" -eq 1 ]; then
  pass=$((pass + 1))
  printf '%s\n' "PASS: source-able (no auto-run, no strict leak, functions defined)"
else
  ## FATAL: a subject that is not source-able must not reach the behavioral
  ## 'source "${subject}"' below -- if that source auto-ran or exited, it would
  ## terminate THIS shell before the summary and report a vacuous exit 0.
  printf '%s\n' "FAIL: source probe exit ${probe_rc}, sentinel seen=${probe_complete} (expect exit 0 + sentinel)"
  printf '%s\n' "1 case(s), 0 passed, 1 failed"
  exit 1
fi

## (2) Behavior: source the REAL torbrowser and drive check_noexec_do.
# shellcheck disable=SC1090,SC1091
source "${subject}"

## Invoke check_noexec_do without aborting the strict runner on its non-zero
## return (a return is not an ERR), capturing its exit code.
run_check_noexec_do() {
  local rc=0
  if check_noexec_do; then
    rc=0
  else
    rc=$?
  fi
  printf '%s' "${rc}"
}

## desc | tb_home_folder | FINDMNT_STUB_OPTIONS | FINDMNT_STUB_RC | expect_rc
check_case() {
  local desc="$1"
  ## Read by the sourced check_noexec_do, which shellcheck cannot follow.
  # shellcheck disable=SC2034
  tb_home_folder="$2"
  export FINDMNT_STUB_OPTIONS="$3"
  export FINDMNT_STUB_RC="$4"
  local expect="$5"
  local got
  got="$(run_check_noexec_do)"
  if [ "${got}" = "${expect}" ]; then
    pass=$((pass + 1))
    printf '%s\n' "PASS: ${desc} (rc=${got})"
  else
    fail=$((fail + 1))
    printf '%s\n' "FAIL: ${desc} (expected rc=${expect}, got rc=${got})"
  fi
}

## The ~/.tb test paths below do NOT exist, so the stub findmnt exits non-zero on
## them directly; check_noexec_do must walk up to an existing ancestor (ending at
## '/'), where the stub returns the scenario OPTIONS. This is THE canary: the
## pre-fix code called findmnt on the missing ~/.tb, got a non-zero exit, and
## fail-OPENED (returned 0) -- so the noexec cases return 1 here only once the
## ancestor walk is in place.

## Inherited noexec: ~/.tb (nonexistent) sits under a noexec covering mount; the
## ancestor walk resolves it and noexec is detected -> return 1.
check_case "inherited noexec (covering mount)" \
  "/test-home/.tb" "rw,nosuid,nodev,noexec,relatime" "0" "1"

## The covering mount is its own noexec mount (the Qubes bind-mount shape) -> 1.
check_case "own noexec mount" \
  "/test-home/.tb" "rw,noexec" "0" "1"

## Covering mount WITHOUT noexec -> executable -> return 0. (Also proves the walk
## reached an EXISTING ancestor: a failed walk would fail safe to 1.)
check_case "executable (no noexec in options)" \
  "/test-home/.tb" "rw,nosuid,nodev,relatime" "0" "0"

## Only the visible mount counts, not one that it hides.
export FINDMNT_STUB_HIDDEN_OPTIONS='rw,nosuid,nodev,noexec,relatime'
check_case "executable mount hides a noexec mount" \
  "/test-home/.tb" "rw,nosuid,nodev,relatime" "0" "0"
unset FINDMNT_STUB_HIDDEN_OPTIONS

## 'noexec' must be matched as an OPTIONS token, never as a substring of the
## PATH (the original bug grepped the path). A path literally containing
## 'noexec' with exec options must still be executable -> return 0.
check_case "noexec in path, not in options" \
  "/noexec/.tb" "rw,nodev,relatime" "0" "0"

## findmnt fails even on the resolved ancestor -> fail SAFE (assume noexec) -> 1,
## never 0. Returning 0 here would launch TB on a possibly-noexec home.
check_case "findmnt failure -> fail-safe noexec" \
  "/test-home/.tb" "" "1" "1"

## An empty tb_home_folder is a caller bug: real findmnt --target '' silently
## judges '/', so guard it and fail safe -> return 1 (the stub is not reached).
check_case "empty tb_home_folder -> fail-safe noexec" \
  "" "rw,nosuid,nodev,relatime" "0" "1"

## A non-absolute folder (incl. a leading '-' that findmnt would parse as a flag)
## is a caller bug -> fail safe -> return 1.
check_case "non-absolute tb_home_folder -> fail-safe noexec" \
  "relative/.tb" "rw,nosuid,nodev,relatime" "0" "1"

## The query must target tb_home_folder's OWN covering mount, not a hardcoded
## path. Use a REAL existing ancestor (a nonexistent leaf under it) and record
## the --target the stub resolved on: a subject that hardcoded '/' would record
## '/', not this directory. The option-only cases above cannot catch that -- the
## stub returns the same options for any existing target.
real_ancestor="${test_dir}/realhome"
mkdir --parents -- "${real_ancestor}"
target_log="${test_dir}/findmnt-targets"
true > "${target_log}"
export FINDMNT_STUB_TARGET_FILE="${target_log}"
# shellcheck disable=SC2034  # read by the sourced check_noexec_do.
tb_home_folder="${real_ancestor}/.tb"
export FINDMNT_STUB_OPTIONS="rw,noexec"
export FINDMNT_STUB_RC="0"
target_rc="$(run_check_noexec_do)"
recorded_target="$(cat -- "${target_log}")"
unset FINDMNT_STUB_TARGET_FILE
if [ "${target_rc}" = "1" ] && [ "${recorded_target}" = "${real_ancestor}" ]; then
  pass=$((pass + 1))
  printf '%s\n' "PASS: queries tb_home_folder ancestor (${real_ancestor})"
else
  fail=$((fail + 1))
  printf '%s\n' "FAIL: ancestor query (expected target '${real_ancestor}' rc 1, got target '${recorded_target}' rc ${target_rc})"
fi

## check_noexec ENFORCEMENT: once check_noexec_do reports noexec (return 1),
## check_noexec MUST block the launch (exit 5) UNCONDITIONALLY. The pre-fix code
## re-gated the exit on 'mount | grep <dirname> | grep noexec', which misses an
## INHERITED noexec (no literal '/home ... noexec' mount line) -- the exact case
## check_noexec_do detects -- so Tor Browser launched on a noexec home.
## tb_user_home_dirname is a marker absent from real 'mount' output, so the
## pre-fix gate matches nothing and that code returns 0 here -> FAILS.
# shellcheck disable=SC2034  # these are read by the sourced check_noexec.
output="true"
# shellcheck disable=SC2034
output_opts=()
# shellcheck disable=SC2034
TITLE="tb-starter-test"
# shellcheck disable=SC2034
tb_title="Tor Browser"
# shellcheck disable=SC2034
tb_user_home_dirname="/zzz-check-noexec-marker-$$"
# shellcheck disable=SC2034
tb_home_folder_mount="test"

## check_noexec calls 'exit 5' on block; run it in a subshell and capture the
## code without aborting the strict runner.
run_check_noexec() {
  local rc=0
  ( check_noexec >/dev/null 2>&1 ) || rc=$?
  printf '%s' "${rc}"
}

# shellcheck disable=SC2034  # read by the sourced check_noexec_do.
tb_home_folder="${real_ancestor}/.tb"
export FINDMNT_STUB_OPTIONS="rw,noexec"
export FINDMNT_STUB_RC="0"
enforce_rc="$(run_check_noexec)"
if [ "${enforce_rc}" = "5" ]; then
  pass=$((pass + 1))
  printf '%s\n' "PASS: check_noexec blocks (exit 5) on inherited noexec"
else
  fail=$((fail + 1))
  printf '%s\n' "FAIL: check_noexec enforcement (expected exit 5 on inherited noexec, got ${enforce_rc})"
fi

## The refusal must tell the user how to allow exec, in the window and on the
## terminal.
# shellcheck disable=SC2317,SC2329  # called through the sourced check_noexec.
record_output() {
  if [ "${1:-}" = "${channel}" ]; then
    printf '%s\n' "$*"
  fi
}
# shellcheck disable=SC2034
output='record_output'
## Print what one channel shows, then the exit code. Must not be called with '||'
## or 'if': check_noexec has to run with errexit, as in torbrowser.
# shellcheck disable=SC2317,SC2329  # invoked via the EXIT trap.
report_exit_code() {
  printf '%s\n' "exit code: $?"
  exit 0
}
refusal() {
  channel="$1"
  trap report_exit_code EXIT
  check_noexec
}
message_window="$( refusal --messagex )"
message_terminal="$( refusal --messagecli )"
## The mount options could not be read: still refuse, but do not suggest lowering
## security.
export FINDMNT_STUB_RC="1"
unknown_window="$( refusal --messagex )"
unknown_terminal="$( refusal --messagecli )"
export FINDMNT_STUB_RC="0"
unknown_ok='true'
for message in "${unknown_window}" "${unknown_terminal}"; do
  if [[ "${message}" != *'could not be determined'* ]] \
    || [[ "${message}" != *'exit code: 5' ]] \
    || [[ "${message}" = *'remount-secure'* ]]; then
    unknown_ok='false'
    printf '%s\n' "wrong message: ${message}"
  fi
done
if [ "${unknown_ok}" = 'true' ]; then
  pass=$((pass + 1))
  printf '%s\n' "PASS: unknown mount state refuses without suggesting lower security"
else
  fail=$((fail + 1))
  printf '%s\n' "FAIL: unknown mount state"
fi
# shellcheck disable=SC2034
output='true'
message_ok='true'
for needle in \
  "${tb_user_home_dirname}" \
  'sudo remount-secure --set-level 2' \
  'https://www.kicksecure.com/wiki/Noexec' \
  'https://www.whonix.org/wiki/Tor_Browser#Noexec' \
  'exit code: 5'; do
  for message in "${message_window}" "${message_terminal}"; do
    if [[ "${message}" != *"${needle}"* ]]; then
      message_ok='false'
      printf '%s\n' "missing in message: ${needle}"
    fi
  done
done
if [ "${message_ok}" = 'true' ]; then
  pass=$((pass + 1))
  printf '%s\n' "PASS: refusal explains how to allow exec"
else
  fail=$((fail + 1))
  printf '%s\n' "FAIL: refusal does not explain how to allow exec"
fi

## Executable home: check_noexec_do returns 0 -> check_noexec must NOT block.
export FINDMNT_STUB_OPTIONS="rw,nosuid,nodev,relatime"
export FINDMNT_STUB_RC="0"
allow_rc="$(run_check_noexec)"
if [ "${allow_rc}" = "0" ]; then
  pass=$((pass + 1))
  printf '%s\n' "PASS: check_noexec allows launch on exec home"
else
  fail=$((fail + 1))
  printf '%s\n' "FAIL: check_noexec false-block (expected 0 on exec home, got ${allow_rc})"
fi

printf '%s\n' ""
printf '%s\n' "$((pass + fail)) case(s), ${pass} passed, ${fail} failed"
if [ "${fail}" -ne 0 ]; then
  exit 1
fi
exit 0
