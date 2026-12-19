#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Pins console_login's shell-probe RETRY: the login success marker is confirmed ONLY from the
## probe's own executed output (DMLOGINREADYMARK), so a probe swallowed during a slow (>settle)
## login or a transiently-failed keystroke must be RE-fired on a later poll -- otherwise, once the
## `login:` getty prompt scrolls off, console_login would spin to its 150s deadline and die FAIL_RC
## on an image that in fact reached a shell.
## Canary-RED: the pre-fix code gated the probe on the `login:` prompt being on screen, so after the
## account is submitted and the prompt leaves, the probe is NEVER re-fired -- the marker never lands
## and console_login times out. OCR_SESSION_BSH points the canary at a pre-fix copy.
##
## Model (causal, not scripted): a recording type-stdin stub counts probe emissions and records the
## account submission; gui_ocr returns `login:` until the account is submitted, then a bare shell
## prompt (no marker) until the SECOND probe, then the marker. So the FIRST post-login probe is
## "lost" (login still settling) and only a RE-fired probe reaches the ready shell. `sleep` is
## shadowed to advance SECONDS instantly, so the real 15s interval / 150s deadline logic runs with
## no wall-clock wait and the pre-fix deadline-timeout is observed in well under a second.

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
printf '%s\n' 0 > "${probes}"

## Recording type-stdin stub: the probe line carries LOGINREADY (the account does not), so a probe
## emission increments the counter; the account 'user' touches the submitted flag. chord/anything
## else is a no-op. Drains stdin so the upstream printf never EPIPEs under the lib's pipefail.
cat > "${work}/guestctl" <<STUB
#!/bin/bash
if [ "\$2" = 'type-stdin' ]; then
   in="\$(cat)"
   case "\${in}" in
      *LOGINREADY*) n="\$(cat -- "${probes}")"; printf '%s\n' "\$(( n + 1 ))" > "${probes}" ;;
      user) : > "${acct}" ;;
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
## Causal OCR: login: -> (account submitted) bare shell prompt -> (2nd probe) the success marker.
## The FIRST post-login probe lands while "login is still settling" (probes==1 -> no marker), so only
## a re-fired probe (probes>=2) reaches the ready shell and echoes DMLOGINREADYMARK.
gui_ocr() {
   local n
   n="$(cat -- "${probes}")"
   if [ "${n}" -ge 2 ]; then
      printf '%s\n' 'DMLOGINREADYMARK'
   elif [ -e "${acct}" ]; then
      printf '%s\n' '[user@host ~]%'
   else
      printf '%s\n' 'kicksecure gnu/linux login:'
   fi
}

## Shadow sleep: advance the SECONDS fake clock instantly (integer seconds), no wall-clock wait, so
## console_login's 15s interval + 150s deadline logic runs unchanged at full speed.
sleep() { local s="${1%%.*}"; SECONDS=$(( SECONDS + ${s:-0} )); }

# shellcheck source=./ocr-session.bsh
source "${lib}"

rc=0
( console_login user ) >/dev/null 2>&1 || rc=$?
probe_count="$(cat -- "${probes}")"

fail=0
if [ "${rc}" -eq 0 ]; then
   printf '%s\n' "ok: console_login reached a shell (rc 0) after the probe was RE-fired"
else
   printf '%s\n' "FAIL: console_login exited ${rc} (pre-fix: times out + die FAIL_RC because the probe is never re-fired once login: leaves the screen)" >&2
   fail=1
fi
## >= 2 proves the retry: one probe at the login: prompt, at least one more after it left the screen.
if [ "${probe_count}" -ge 2 ]; then
   printf '%s\n' "ok: shell probe was re-fired after login: left the screen (${probe_count} emissions)"
else
   printf '%s\n' "FAIL: probe fired only ${probe_count} time(s); a lost first probe would never be retried" >&2
   fail=1
fi

[ "${fail}" -eq 0 ] || exit 1
printf '%s\n' "" "console-login retry: all assertions passed"
