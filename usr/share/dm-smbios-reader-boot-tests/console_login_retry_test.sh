#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Pins console_login's probe cadence on two axes:
##  A. RETRY: the success marker is confirmed ONLY from the probe's own executed output
##     (DMLOGINREADYMARK), so a probe swallowed during a slow login must be RE-fired on a later poll
##     -- otherwise, once the `login:` getty prompt scrolls off, console_login would spin to its 150s
##     deadline and die FAIL_RC on an image that in fact reached a shell. The account must be
##     submitted first (the marker frame is gated on it), so a driver that never submits cannot pass.
##  B. NO PASSWORD-PROMPT SPAM: once the account is submitted and `login:` has left the screen, a
##     `Password:` / emergency maintenance prompt is a definitive failure -- console_login must die
##     ONCE, never retype the probe into it every interval (pam_faillock would count those as failed
##     passwords and LOCK the account).
## Canary-RED: the pre-fix code gated the probe on the live `login:` prompt (axis A: never re-fired
## -> timeout) and later fired it every interval with no screen check (axis B: 10x into Password: ->
## lockout). OCR_SESSION_BSH points the canary at a pre-fix copy.
##
## `sleep` is shadowed to advance SECONDS instantly, so the real 15s interval / 150s deadline logic
## runs with no wall-clock wait and both failure modes are observed in well under a second.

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
[ -r "${lib}" ] || { printf '%s\n' "FATAL: ocr-session.bsh not found at ${lib}" >&2; exit 1; }

work="$(mktemp --directory --tmpdir dmrt-console-login.XXXXXX)"
# shellcheck disable=SC2317  ## runs via the EXIT trap
cleanup() { safe-rm --recursive --force -- "${work}"; }
trap cleanup EXIT

probes="${work}/probes"
acct="${work}/acct"
## Pass the state paths to the generated stub via the ENVIRONMENT (exported below), NOT by
## interpolating them into the script body -- a QUOTED heredoc keeps the stub free of any `$(...)` /
## `$var` the work dir (from $TMPDIR via mktemp) might carry, so an odd or hostile TMPDIR cannot
## inject into or corrupt the stub.
export DM_CLT_PROBES="${probes}" DM_CLT_ACCT="${acct}"

## Recording type-stdin stub: the probe line carries LOGINREADY (the account does not), so a probe
## emission increments the counter; the account 'user' touches the submitted flag. Anything else is a
## no-op. Drains stdin so the upstream printf never EPIPEs under the lib's pipefail.
cat > "${work}/guestctl" <<'STUB'
#!/bin/bash
if [ "$2" = 'type-stdin' ]; then
   in="$(cat)"
   case "${in}" in
      *LOGINREADY*) n="$(cat -- "${DM_CLT_PROBES}")"; printf '%s\n' "$(( n + 1 ))" > "${DM_CLT_PROBES}" ;;
      user) : > "${DM_CLT_ACCT}" ;;
   esac
fi
exit 0
STUB
chmod +x "${work}/guestctl"

## Required globals the lib reads.
vm='testvm'
me='console-login-test'
FAIL_RC=5
GUESTCTL="${work}/guestctl"

## Seams the lib calls that live in gui-drive.bsh (NOT sourced here).
die() { printf '%s\n' "${me}: DIE ${1}: ${2}" >&2; exit "${1}"; }
gui_dpms_wake() { :; }
gui_press_enter() { :; }

## Shadow sleep: advance the SECONDS fake clock instantly (integer seconds), no wall-clock wait, so
## console_login's 15s interval + 150s deadline logic runs unchanged at full speed.
sleep() { local s="${1%%.*}"; SECONDS=$(( SECONDS + ${s:-0} )); }

# shellcheck source=./ocr-session.bsh
source "${lib}"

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
      printf '%s\n' "FAIL: ${label}" >&2
   fi
}

## ------------------------------------------------------------------------------------------------
## Axis A -- RETRY: the FIRST post-login probe is "lost" (login still settling: probes==1 yields no
## marker); only a RE-fired probe (probes>=2) reaches the ready shell and echoes the marker. The
## marker frame ALSO requires the account to have been submitted (acct present), so a driver that
## fires the probe without ever submitting the account cannot false-pass.
printf '%s\n' 0 > "${probes}"
safe-rm --force -- "${acct}"
gui_ocr() {
   local n
   n="$(cat -- "${probes}")"
   if [ -e "${acct}" ] && [ "${n}" -ge 2 ]; then
      printf '%s\n' 'DMLOGINREADYMARK'
   elif [ -e "${acct}" ]; then
      printf '%s\n' '[user@host ~]%'
   else
      printf '%s\n' 'kicksecure gnu/linux login:'
   fi
}
rc=0
( console_login user ) >/dev/null 2>&1 || rc=$?
probe_count="$(cat -- "${probes}")"
assert "retry: console_login reached a shell (rc 0) after the probe was RE-fired" test "${rc}" -eq 0
assert "retry: the account was actually submitted" test -e "${acct}"
## >= 2 proves the retry: one probe at the shell, at least one more after the first was lost.
assert "retry: shell probe was re-fired after the first was lost (${probe_count} emissions)" test "${probe_count}" -ge 2

## ------------------------------------------------------------------------------------------------
## Axis B -- NO SPAM: after the account is submitted, the screen is a `Password:` prompt forever (a
## non-passwordless account / emergency boot). console_login must die FAIL_RC on the FIRST sighting
## and NEVER type the probe into it (0 emissions), so pam_faillock cannot lock the account.
printf '%s\n' 0 > "${probes}"
safe-rm --force -- "${acct}"
gui_ocr() {
   if [ -e "${acct}" ]; then
      printf '%s\n' 'password:'
   else
      printf '%s\n' 'kicksecure gnu/linux login:'
   fi
}
rc=0
( console_login user ) >/dev/null 2>&1 || rc=$?
probe_count="$(cat -- "${probes}")"
assert "password-guard: console_login dies FAIL_RC at a password prompt" test "${rc}" -eq 5
assert "password-guard: the probe is NEVER typed into the password prompt (no pam_faillock spam)" test "${probe_count}" -eq 0

[ "${fail}" -eq 0 ] || exit 1
printf '%s\n' "" "${pass} pass, ${fail} fail, 0 skip"
