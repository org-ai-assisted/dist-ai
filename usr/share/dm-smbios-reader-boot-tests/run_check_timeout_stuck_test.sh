#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Pins run_check's per-check TIMEOUT path (ocr-session.bsh): the PASS and FAIL paths both ship
## evidence, but on a timeout run_check used to do a BARE die -- the one outcome that left a
## failed check with NO screenshot to diagnose from. It must now gui_save_stuck a fresh capture
## into the published shot dir under a per-domain name (${GUI_STUCK_DIR}/${vm}-check<N>-stuck.png)
## BEFORE the die, exactly like the milestone-timeout path already does.
##
## Drives the REAL run_check from the REAL ocr-session.bsh (sourced after the REAL gui-drive.bsh,
## as its header requires), with timeout 0 so the poll loop's deadline is already past and the
## function falls straight through to the timeout tail -- no wall-clock wait. The gui_* helpers,
## GUESTCTL, die and gui_save_stuck are stubbed to record, not act. Canary-RED on a pre-fix copy
## (OCR_SESSION_BSH) whose timeout tail is a bare die: no ${saved} is written.
##
## style-ok: R-003 -- 3-space indent to match the dm-smbios-reader-boot-tests siblings.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

here="$(cd -- "$(dirname -- "$(readlink --canonicalize -- "$0")")" && pwd)"
lib="${OCR_SESSION_BSH:-${here}/ocr-session.bsh}"
gui="${here}/gui-drive.bsh"
[ -r "${lib}" ] || { printf '%s\n' "FATAL: ocr-session.bsh not found at ${lib}" >&2; exit 1; }
[ -r "${gui}" ] || { printf '%s\n' "FATAL: gui-drive.bsh not found at ${gui}" >&2; exit 1; }

work="$(mktemp --directory --tmpdir dmrt-run-check-timeout.XXXXXX)"
# shellcheck disable=SC2317  ## runs via the EXIT trap
cleanup() { safe-rm --recursive --force -- "${work}"; }
trap cleanup EXIT

saved="${work}/saved"
died="${work}/died"

## GUESTCTL stub: drain the typed stdin and succeed (the real one types into the guest terminal).
stub_dir="${work}/bin"
install -d -- "${stub_dir}"
cat > "${stub_dir}/guestctl" <<'EOF'
#!/bin/bash
cat >/dev/null 2>&1 || true
exit 0
EOF
chmod +x "${stub_dir}/guestctl"

## Globals run_check reads (ocr-session.bsh header). shot_dir/check_log are left UNSET on purpose
## (referenced as ${x:-}); the per-domain stuck name is what this test pins.
## me + RELEASE_CHECK_SESSION are read by the sourced run_check via dynamic scope -- shellcheck
## cannot see across the source, so it misreads them as unused.
# shellcheck disable=SC2034
vm='testvm'
# shellcheck disable=SC2034
me='run-check-timeout-test'
FAIL_RC=5
export GUESTCTL="${stub_dir}/guestctl"
export GUI_STUCK_DIR="${work}/shots"
install -d -- "${GUI_STUCK_DIR}"
# shellcheck disable=SC2034
declare -A RELEASE_CHECK_SESSION=( [10]='user' )

## Instant `sleep`: run_check does a fixed `sleep 3` before the poll loop; with timeout 0 the loop
## body never runs, so this only skips that one real wait.
sleep() { :; }

## Source the REAL libraries (functions only; gui-drive.bsh first, per ocr-session.bsh's header).
# shellcheck disable=SC1090
source "${gui}"
# shellcheck disable=SC1090
source "${lib}"

## Override the acting helpers AFTER sourcing (gui-drive.bsh defines the real gui_* + the real
## gui_save_stuck; helper-scripts defines the real die) so run_check records instead of driving a VM.
gui_press_enter() { :; }
gui_dpms_wake() { :; }
gui_ocr() { printf '%s' 'still booting, nothing matches here'; }
gc_run() { :; }
release_check_set_evidence() { :; }
run_check_report_failure() { :; }
gui_save_stuck() { printf '%s\n' "$1" > "${saved}"; }
die() { printf '%s\n' "rc=$1 msg=$2" > "${died}"; exit "$1"; }

pass_count=0
fail_count=0
pass() { pass_count=$(( pass_count + 1 )); printf '%s\n' "PASS: $*"; }
fail() { fail_count=$(( fail_count + 1 )); printf '%s\n' "FAIL: $*" >&2; }

## Drive run_check with timeout 0: deadline == now, the poll loop never iterates, and run_check
## falls to the timeout tail. NO_GUEST_EXEC keeps the (never-reached) gc_run probe from spawning.
## die exits the subshell, so the FAIL_RC is captured here and the recorder files survive.
rc=0
( RELEASE_CHECK_NO_GUEST_EXEC=1 run_check 10 'true' 0 ) || rc=$?

if [ "${rc}" -eq "${FAIL_RC}" ]; then
   pass "run_check timeout returns FAIL_RC (${FAIL_RC})"
else
   fail "run_check timeout returned '${rc}', want FAIL_RC '${FAIL_RC}'"
fi

if [ -s "${died}" ]; then
   pass "run_check timeout did call die"
else
   fail "run_check timeout did NOT call die"
fi

## The core regression: a stuck frame was saved BEFORE the die (the die exits, so a recorded
## ${saved} means the gui_save_stuck ran first), into the shot dir, under the per-domain name.
want="${GUI_STUCK_DIR}/${vm}-check10-stuck.png"
if [ -s "${saved}" ]; then
   pass "run_check timeout saved a stuck frame before dying (not a bare die)"
   got="$(cat -- "${saved}")"
   if [ "${got}" = "${want}" ]; then
      pass "stuck frame uses the published shot dir + per-domain name"
   else
      fail "stuck frame path '${got}', want '${want}'"
   fi
else
   fail "run_check timeout did a BARE die -- no stuck frame saved (pre-fix behavior)"
fi

printf '%s\n' "" "${pass_count} pass, ${fail_count} fail, 0 skip"
[ "${fail_count}" -eq 0 ] || exit 1
