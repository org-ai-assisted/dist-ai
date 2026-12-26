#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Guest text shown on the terminal, in the check log or on a card carries no control or bidi
## character, while parsers see the raw value and the guest command's exit code survives the filter.
## Drives the REAL dm-whonix-pair functions (define-only source) with a hostile guest-exec stub.
##
## style-ok: R-003 -- 3-space indent to match the sibling suites in this directory

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

here="$(cd -- "$(dirname -- "$(readlink --canonicalize -- "$0")")" && pwd)"
## DM_WHONIX_PAIR_BIN overrides the subject (the canary points it at a pre-fix export).
tool="${DM_WHONIX_PAIR_BIN:-${here}/../../bin/dm-whonix-pair}"
[ -x "${tool}" ] || { printf '%s\n' "FATAL: dm-whonix-pair not found at ${tool}" >&2; exit 1; }

# shellcheck source=../../bin/dm-whonix-pair
source "${tool}"

pass=0
fail=0
assert() {
   local label="$1"
   shift
   if "$@"; then
      pass=$(( pass + 1 ))
      printf '%s\n' "PASS: ${label}"
   else
      fail=$(( fail + 1 ))
      printf '%s\n' "FAIL: ${label}"
   fi
}

work="$(mktemp --directory --tmpdir dm-whonix-pair-guest-output.XXXXXX)"
# shellcheck disable=SC2317  ## invoked via the EXIT trap
cleanup() { safe-rm --recursive --force -- "${work}"; }
trap cleanup EXIT

esc=$'\x1b'
bidi=$'\xe2\x80\xae'
## Only printable ASCII, tab and newline may remain.
is_clean() { ! LC_ALL=C grep --quiet --perl-regexp '[^\x09\x20-\x7e]' "$1"; }
has() { grep --quiet --fixed-strings -- "$1" "$2"; }

## Guest-exec stub: GUEST_OUT on stdout, GUEST_ERR on stderr, exit GUEST_RC.
stub="${work}/guest-exec"
cat > "${stub}" <<'STUB'
#!/bin/bash
printf '%s\n' "${GUEST_OUT}"
printf '%s\n' "${GUEST_ERR}" >&2
exit "${GUEST_RC}"
STUB
chmod 0755 -- "${stub}"
# shellcheck disable=SC2034  ## consumed by the sourced tool
VBOX_EXEC_LOCAL="${stub}"
# shellcheck disable=SC2034  ## consumed by the sourced tool
vm='Whonix-Workstation-CLI'
export GUEST_OUT="${esc}]0;title"$'\x07'"out ${bidi}marker"
export GUEST_ERR="${esc}[2Jerr marker"
export GUEST_RC=0

## --- calls whose exit code is the verdict ---------------------------------------------------
rc=0
ws_tor_confirm > "${work}/tor.log" 2>&1 || rc=$?
assert "a passing guest command still passes" test "${rc}" -eq 0
assert "direct guest output is clean" is_clean "${work}/tor.log"
assert "direct guest stdout is still shown" has 'marker' "${work}/tor.log"
assert "direct guest stderr is still shown" has 'err marker' "${work}/tor.log"

GUEST_RC=7
rc=0
guest_run_shown "${stub}" > "${work}/rc.log" 2>&1 || rc=$?
assert "the guest exit code survives the filter" test "${rc}" -eq 7

## A filter that dies must not SIGPIPE the guest command into a different exit code.
mkdir --parents -- "${work}/nobin"
printf '%s\n' '#!/bin/bash' 'exit 3' > "${work}/nobin/stcat"
chmod 0755 -- "${work}/nobin/stcat"
noisy() {
   head --bytes 1000000 /dev/zero | tr '\0' 'x'
   return 5
}
rc=0
( PATH="${work}/nobin:${PATH}"; guest_run_shown noisy ) > "${work}/withheld.log" 2>&1 || rc=$?
assert "the guest exit code survives a failed filter" test "${rc}" -eq 5
assert "a failed filter withholds the text visibly" has 'withheld' "${work}/withheld.log"

## --- parsed output --------------------------------------------------------------------------
GUEST_RC=0
GUEST_OUT="{\"results\": [], \"note\": \"${bidi}\", \"leak_detected\": true, \"exit_code\": 1}"
rc=0
ws_battery '--probe enumerate' > "${work}/battery.log" 2>&1 || rc=$?
assert "the battery verdict is read from the raw JSON" test "${rc}" -eq 1
assert "the battery JSON kept for the cards is raw" test "${battery_json_last}" = "${GUEST_OUT}"
assert "the shown battery output is clean" is_clean "${work}/battery.log"

## --- failed release check: stderr, check log, card ------------------------------------------
GUEST_RC=4
GUEST_OUT="${esc}[31mERROR${esc}[0m: ${bidi}broken"$'\r'
check_log="${work}/check.log"
shot_dir="${work}/shots"
mkdir --parents -- "${shot_dir}"
rc=0
ws_func_cli_exec 4 user 'some-check' 60 > "${work}/check.out" 2>&1 || rc=$?
assert "a failed check returns the guest exit code" test "${rc}" -eq 4
assert "the shown check output is clean" is_clean "${work}/check.out"
assert "the check log is clean" is_clean "${check_log}"
assert "colour codes and CRs leave no residue" has 'ERROR: ' "${check_log}"
( mode='functional'; die 5 "check failed: ${esc}[2J${bidi}x" ) 2> "${work}/die.err" || true
assert "die shows a clean message" is_clean "${work}/die.err"
assert "the failure card is clean" is_clean "${shot_dir}/98-failure.card.txt"
assert "the failure card keeps the check output" has 'broken' "${shot_dir}/98-failure.card.txt"

run_check_report_failure 4 user 'some-check' 4 > "${work}/ocr.out" 2>&1
assert "the OCR lane's failure report is clean" is_clean "${work}/ocr.out"
assert "the OCR lane's check log is clean" is_clean "${check_log}"
assert "the OCR lane's check log keeps the output" has 'broken' "${check_log}"

printf '%s\n' "" "${pass} pass, ${fail} fail, 0 skip"
[ "${fail}" -eq 0 ] || exit 1
