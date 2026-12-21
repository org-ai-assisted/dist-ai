#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Pins console_login against the APPEND-ONLY reality of a text console: `login:` (and a successful
## login's `Last login:` MOTD) stay on screen until a `clear` runs, so the driver must NOT re-derive
## its state from the live frame each poll. The three scenarios model a real getty where the prompt
## PERSISTS after the account is submitted:
##  A. RETRY: account submitted ONCE, then the self-clearing probe is re-fired until its marker lands
##     (a first probe is "lost" to a slow login). A driver that resubmits the account whenever
##     `login:` is visible never fires the probe (the prompt never leaves) and times out.
##  B1. A healthy boot whose console mentions "daily maintenance tasks" must NOT be treated as the
##     sulogin failure screen (the abort token is the FULL `give root password for maintenance`).
##  B2. A real sulogin / emergency prompt MUST abort immediately, with the probe NEVER typed into it.
## Canary-RED (scenario A): OCR_SESSION_BSH points at a pre-fix copy whose per-poll resubmit loops.
##
## `sleep` is shadowed to advance SECONDS instantly, so the real interval / 150s deadline logic runs
## with no wall-clock wait. The abort regex is the REAL one (ocr_boot_abort_regex, from gui-drive.bsh).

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

work="$(mktemp --directory --tmpdir dmrt-console-login.XXXXXX)"
# shellcheck disable=SC2317  ## runs via the EXIT trap
cleanup() { safe-rm --recursive --force -- "${work}"; }
trap cleanup EXIT

probes="${work}/probes"
acct="${work}/acct"
## Pass state paths to the generated stub via the ENVIRONMENT, with a QUOTED heredoc, so an odd or
## hostile $TMPDIR (which mktemp honours) cannot inject into or corrupt the stub.
export DM_CLT_PROBES="${probes}" DM_CLT_ACCT="${acct}"

## Recording type-stdin stub: the probe line carries LOGINREADY (the account does not), so a probe
## emission increments the counter; the account 'user' touches the submitted flag. Drains stdin so
## the upstream printf never EPIPEs under the lib's pipefail.
cat > "${work}/guestctl" <<'STUB'
#!/bin/bash
if [ "$2" = 'type-stdin' ]; then
   in="$(cat)"
   case "${in}" in
      *LOGINREADY*) n="$(cat -- "${DM_CLT_PROBES}")"; printf '%s\n' "$(( n + 1 ))" > "${DM_CLT_PROBES}" ;;
      user) n="$(cat -- "${DM_CLT_ACCT}" 2>/dev/null || echo 0)"; printf '%s\n' "$(( n + 1 ))" > "${DM_CLT_ACCT}" ;;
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

## gui-drive.bsh is function-only: source it for the REAL ocr_boot_abort_regex, then OVERRIDE the
## screen/keyboard seams below so no real OCR / vboxapi is touched. ocr-session.bsh defines the
## subject console_login.
# shellcheck source=./gui-drive.bsh
source "${gui}"
# shellcheck source=./ocr-session.bsh
source "${lib}"

die() { printf '%s\n' "${me}: DIE ${1}: ${2}" >&2; exit "${1}"; }
gui_dpms_wake() { :; }
gui_press_enter() { :; }
## Shadow sleep: advance the SECONDS fake clock instantly, no wall-clock wait.
sleep() { local s="${1%%.*}"; SECONDS=$(( SECONDS + ${s:-0} )); }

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

reset_state() { printf '%s\n' 0 > "${probes}"; safe-rm --force -- "${acct}"; }

## ------------------------------------------------------------------------------------------------
## Scenario A -- RETRY on an append-only console. `login:` STAYS on screen after the account is
## submitted; the first probe is lost (probes==1 still shows the shell, not the marker); only a
## re-fired probe (probes>=2) yields the marker (the probe's own clear having wiped the screen). The
## marker frame also requires the account to have been submitted, so a never-submits driver can't pass.
reset_state
gui_ocr() {
   local n
   if [ ! -e "${acct}" ]; then
      printf '%s\n' 'kicksecure gnu/linux login:'
      return 0
   fi
   n="$(cat -- "${probes}")"
   if [ "${n}" -ge 2 ]; then
      printf '%s\n' 'DMLOGINREADYMARK'
   else
      printf '%s\n' 'kicksecure gnu/linux login: user [user@host ~]%'
   fi
}
rc=0
( console_login user ) >/dev/null 2>&1 || rc=$?
probe_count="$(cat -- "${probes}")"
assert "retry: console_login reached a shell (rc 0) though login: never left the screen" test "${rc}" -eq 0
assert "retry: the account was actually submitted" test -e "${acct}"
## Single-submission: the account is typed in phase 2 ONCE; phase-3 retries re-fire only the PROBE,
## never the account (resubmitting into a persistent prompt would pam_faillock-lock it). Canary-RED
## against a resubmit-every-poll regression -- the probe-retry asserts alone pass such a regression.
assert "retry: the account was submitted EXACTLY once (not per-poll)" test "$(cat -- "${acct}")" -eq 1
assert "retry: the probe was re-fired after the first was lost (${probe_count} emissions)" test "${probe_count}" -ge 2

## ------------------------------------------------------------------------------------------------
## Scenario B1 -- a healthy boot mentioning "daily maintenance tasks" must NOT false-abort (the abort
## token is the FULL sulogin prompt, not a bare `maintenance`); console_login still reaches the shell.
reset_state
gui_ocr() {
   local n
   if [ ! -e "${acct}" ]; then
      printf '%s\n' 'kicksecure gnu/linux login:'
      return 0
   fi
   n="$(cat -- "${probes}")"
   if [ "${n}" -ge 2 ]; then
      printf '%s\n' 'DMLOGINREADYMARK'
   else
      printf '%s\n' 'login: user system is running daily maintenance tasks [user@host ~]%'
   fi
}
rc=0
( console_login user ) >/dev/null 2>&1 || rc=$?
assert "benign-maintenance: a 'daily maintenance tasks' console is NOT treated as a sulogin failure" test "${rc}" -eq 0

## ------------------------------------------------------------------------------------------------
## Scenario B2 -- a real sulogin prompt MUST abort at once (die FAIL_RC), and the probe must NEVER be
## typed into it (0 emissions), so console_login cannot spam a password/maintenance prompt.
reset_state
gui_ocr() {
   if [ ! -e "${acct}" ]; then
      printf '%s\n' 'kicksecure gnu/linux login:'
   else
      printf '%s\n' 'login: user give root password for maintenance (or press control-d to continue):'
   fi
}
rc=0
( console_login user ) >/dev/null 2>&1 || rc=$?
probe_count="$(cat -- "${probes}")"
assert "sulogin-abort: console_login dies FAIL_RC at a 'give root password for maintenance' prompt" test "${rc}" -eq 5
assert "sulogin-abort: the probe is NEVER typed into the sulogin prompt" test "${probe_count}" -eq 0

## ------------------------------------------------------------------------------------------------
## Scenario B3 -- a plain `Password:` prompt (a non-passwordless / wrong-role account) MUST abort at
## once, with the probe NEVER typed into it: this lane's account is passwordless, so a password
## prompt is a failure, and retyping the probe as a password would trip pam_faillock (account lockout).
reset_state
gui_ocr() {
   if [ ! -e "${acct}" ]; then
      printf '%s\n' 'localhost login:'
   else
      printf '%s\n' 'localhost login: user' 'Password:'
   fi
}
rc=0
( console_login user ) >/dev/null 2>&1 || rc=$?
probe_count="$(cat -- "${probes}")"
assert "password-abort: console_login dies FAIL_RC at a Password: prompt on the active line" test "${rc}" -eq 5
assert "password-abort: the probe is NEVER typed into the password prompt (no pam_faillock spam)" test "${probe_count}" -eq 0

## ------------------------------------------------------------------------------------------------
## Scenario B4 -- the Kicksecure login issue BANNER is persistent (append-only) and itself contains
## the prose "Default password: No password required." ABOVE a plain passwordless `login:` prompt.
## console_login must judge the ACTIVE prompt line, not the whole screen: a whole-screen `password:`
## match false-aborts this real passwordless login (observed live on the KVM Kicksecure-CLI lane).
## Canary-RED against the pre-fix whole-screen match.
reset_state
gui_ocr() {
   local n
   if [ ! -e "${acct}" ]; then
      printf '%s\n' 'welcome to kicksecure (tm)' 'default password: no password required. (passwordless login.)' 'localhost login:'
      return 0
   fi
   n="$(cat -- "${probes}")"
   if [ "${n}" -ge 2 ]; then
      printf '%s\n' 'DMLOGINREADYMARK' 'user@host:~$'
   else
      printf '%s\n' 'welcome to kicksecure (tm)' 'default password: no password required.' 'localhost login: user' 'user@host:~$'
   fi
}
rc=0
( console_login user ) >/dev/null 2>&1 || rc=$?
assert "banner-prose: a 'Default password:' login banner above a passwordless prompt does NOT false-abort" test "${rc}" -eq 0

## ------------------------------------------------------------------------------------------------
## Scenario B5 -- an ALREADY-logged-in shell shows the post-login `Last login:` MOTD, which carries the
## "login:" SUBSTRING but is NOT a fresh getty prompt. console_login must NOT mistake it for a prompt
## and submit the account into that shell (grok/codex worst case: submits into a sysmaint shell -> the
## release-check battery runs as the wrong role). Canary-RED against the pre-fix bare-substring match:
## it set seen_login on the "login:" inside "Last login:" and submitted the account; the fix strips the
## MOTD first, so phase 1 finds no real prompt, never submits, and times out fail-closed.
reset_state
gui_ocr() {
   printf '%s\n' 'last login: sat dec 19 12:00:00 on tty1' 'user@host:~$'
}
rc=0
( console_login user ) >/dev/null 2>&1 || rc=$?
assert "last-login-motd: a 'Last login:' MOTD is NOT mistaken for a getty prompt (account never submitted)" test ! -e "${acct}"
assert "last-login-motd: console_login dies FAIL_RC when no real login prompt ever appears" test "${rc}" -eq 5

## ------------------------------------------------------------------------------------------------
## Scenario B5b -- the banner prose "Default password: No password required." is the BOTTOM non-blank
## line at OCR time (prompt not yet redrawn). The password match is anchored to a prompt (line ENDS
## at the colon), so text after the colon is NOT a password prompt and must NOT abort a passwordless
## login. Canary-RED against a bottom-line SUBSTRING match.
reset_state
gui_ocr() {
   local n
   if [ ! -e "${acct}" ]; then
      printf '%s\n' 'localhost login:'
      return 0
   fi
   n="$(cat -- "${probes}")"
   if [ "${n}" -ge 2 ]; then
      printf '%s\n' 'DMLOGINREADYMARK' 'user@host:~$'
   else
      printf '%s\n' 'localhost login: user' 'default password: no password required. (passwordless login.)'
   fi
}
rc=0
( console_login user ) >/dev/null 2>&1 || rc=$?
assert "banner-bottom-line: 'Default password: No password required.' as the bottom line does NOT false-abort" test "${rc}" -eq 0

## ------------------------------------------------------------------------------------------------
## Scenario B6 -- OCR renders a real prompt as "Password :" (a space before the colon). The guard MUST
## still abort (0 probes), or the probe is retyped as a password every poll -> pam_faillock lockout.
## Canary-RED against a `word:` match that requires the colon immediately after the word.
reset_state
gui_ocr() {
   if [ ! -e "${acct}" ]; then
      printf '%s\n' 'localhost login:'
   else
      printf '%s\n' 'localhost login: user' 'Password :'
   fi
}
rc=0
( console_login user ) >/dev/null 2>&1 || rc=$?
probe_count="$(cat -- "${probes}")"
assert "space-before-colon: a 'Password :' prompt (OCR space) still aborts" test "${rc}" -eq 5
assert "space-before-colon: the probe is NEVER typed into the 'Password :' prompt" test "${probe_count}" -eq 0

## ------------------------------------------------------------------------------------------------
## Scenario B7 -- a real Password: prompt with a kernel/audit line printed BELOW it (concurrent boot
## writes to tty1), or a stray cursor on its own line. Matching only the bottom non-blank line would
## MISS the prompt (the audit line is now the bottom) and spam the probe into the password field.
## The per-line anchored match still aborts. Canary-RED against bottom-line-only matching.
reset_state
gui_ocr() {
   if [ ! -e "${acct}" ]; then
      printf '%s\n' 'localhost login:'
   else
      printf '%s\n' 'localhost login: user' 'Password:' '[   18.420102] audit: type=1100 pid=512 res=success'
   fi
}
rc=0
( console_login user ) >/dev/null 2>&1 || rc=$?
probe_count="$(cat -- "${probes}")"
assert "password-below-trailing-line: a Password: prompt with a kernel line below it still aborts" test "${rc}" -eq 5
assert "password-below-trailing-line: the probe is NEVER typed (no pam_faillock spam)" test "${probe_count}" -eq 0

## ------------------------------------------------------------------------------------------------
## Scenario B8 -- `login` prints "Password: " with NO trailing newline, so a concurrent kernel/audit
## printk writes INLINE on the SAME line after the colon ("Password: [..audit..]"). An end-of-line
## anchor (text-after-colon rejected) MISSES it and spams the probe; the banner discriminator catches
## it (the line carries a non-"default" password: token). Canary-RED against an end-anchored match.
reset_state
gui_ocr() {
   if [ ! -e "${acct}" ]; then
      printf '%s\n' 'localhost login:'
   else
      printf '%s\n' 'localhost login: user' 'Password: [   18.420102] audit: type=1100 pid=512 res=success'
   fi
}
rc=0
( console_login user ) >/dev/null 2>&1 || rc=$?
probe_count="$(cat -- "${probes}")"
assert "password-inline-kernel: a Password: prompt with inline kernel output still aborts" test "${rc}" -eq 5
assert "password-inline-kernel: the probe is NEVER typed (no pam_faillock spam)" test "${probe_count}" -eq 0

## ------------------------------------------------------------------------------------------------
## Scenario B9 -- OCR SPLITS the banner so "Default password:" lands on its OWN line (the "No password
## required." wraps to the next line). An end-of-line anchor matches "default password:" (nothing after
## the colon) and FALSE-ABORTS a healthy passwordless login; the discriminator excludes the "default
## password" banner line. Canary-RED against the end-anchored match.
reset_state
gui_ocr() {
   local n
   if [ ! -e "${acct}" ]; then
      printf '%s\n' 'welcome to kicksecure (tm)' 'default password:' 'no password required. (passwordless login.)' 'localhost login:'
      return 0
   fi
   n="$(cat -- "${probes}")"
   if [ "${n}" -ge 2 ]; then
      printf '%s\n' 'DMLOGINREADYMARK' 'user@host:~$'
   else
      printf '%s\n' 'default password:' 'no password required.' 'localhost login: user' 'user@host:~$'
   fi
}
rc=0
( console_login user ) >/dev/null 2>&1 || rc=$?
assert "banner-split: an OCR-split 'Default password:' own-line banner does NOT false-abort a passwordless login" test "${rc}" -eq 0

## ------------------------------------------------------------------------------------------------
## Scenario B10 -- a REJECTED login whose rejection OCRs as the SPLIT "log in incorrect" (tesseract
## splits "login"). console_login must abort fast, NOT keep retyping the probe to the deadline (which,
## on a real account, would be pam_faillock lockout). Canary-RED against the single-space
## `login[[:space:]]incorrect` match, which misses "log in incorrect".
reset_state
gui_ocr() {
   if [ ! -e "${acct}" ]; then
      printf '%s\n' 'localhost login:'
   else
      printf '%s\n' 'localhost login: user' 'log in incorrect'
   fi
}
rc=0
( console_login user ) >/dev/null 2>&1 || rc=$?
probe_count="$(cat -- "${probes}")"
assert "login-incorrect-split: aborts on OCR-split 'log in incorrect' (rc 5)" test "${rc}" -eq 5
assert "login-incorrect-split: the probe is NOT retyped to the deadline (<=1 emission)" test "${probe_count}" -le 1

## ------------------------------------------------------------------------------------------------
## Scenario B11 -- OCR MERGES the persistent banner and a REAL PAM "Password:" prompt onto ONE line
## ("Default password: No password required. Password:"). A per-line invert-match that drops any line
## containing "default password" discards the WHOLE merged line -- the real prompt with it -> false-OPEN
## -> the probe is typed as a password (pam_faillock). The unit-strip removes only the banner phrase,
## leaving the real "password:" to abort. The discriminating assert is 0 probes: the pre-fix code also
## times out to rc 5 (no marker ever), but it fires the probe first. Canary-RED against the invert-match.
reset_state
gui_ocr() {
   if [ ! -e "${acct}" ]; then
      printf '%s\n' 'localhost login:'
   else
      printf '%s\n' 'localhost login: user' 'default password: no password required. password:'
   fi
}
rc=0
( console_login user ) >/dev/null 2>&1 || rc=$?
probe_count="$(cat -- "${probes}")"
assert "banner-merged-prompt: a real Password: merged onto the banner line aborts (not false-OPEN)" test "${rc}" -eq 5
assert "banner-merged-prompt: the probe is NEVER typed (no pam_faillock spam)" test "${probe_count}" -eq 0

## ------------------------------------------------------------------------------------------------
## Scenario B12 -- OCR SPLITS the banner the OTHER way from B9: "Default" lands on one line and
## "password: No password required." on the NEXT, so the "password:" line carries NO adjacent "default".
## A per-line invert-match keyed on "default password" no longer excludes it -> false-FAILS a healthy
## passwordless login. Collapsing newlines makes the banner contiguous again before the strip.
## Canary-RED against the invert-match.
reset_state
gui_ocr() {
   local n
   if [ ! -e "${acct}" ]; then
      printf '%s\n' 'welcome to kicksecure (tm)' 'default' 'password: no password required. (passwordless login.)' 'localhost login:'
      return 0
   fi
   n="$(cat -- "${probes}")"
   if [ "${n}" -ge 2 ]; then
      printf '%s\n' 'DMLOGINREADYMARK' 'user@host:~$'
   else
      printf '%s\n' 'default' 'password: no password required.' 'localhost login: user' 'user@host:~$'
   fi
}
rc=0
( console_login user ) >/dev/null 2>&1 || rc=$?
assert "banner-split-password-line: an OCR-split banner with 'password:' on its own line does NOT false-abort" test "${rc}" -eq 0

## ------------------------------------------------------------------------------------------------
## Scenario B13 -- the banner TAIL "No password required." OCRs with noise (here "requlred"). Keying
## the strip on the full phrase would miss it, leave the banner, and false-FAIL a healthy passwordless
## login; stripping only the "Default password:" HEAD token is immune (the tail carries no colon).
## Canary-RED against a full-phrase strip.
reset_state
gui_ocr() {
   local n
   if [ ! -e "${acct}" ]; then
      printf '%s\n' 'welcome to kicksecure (tm)' 'default password: no password requlred.' 'localhost login:'
      return 0
   fi
   n="$(cat -- "${probes}")"
   if [ "${n}" -ge 2 ]; then
      printf '%s\n' 'DMLOGINREADYMARK' 'user@host:~$'
   else
      printf '%s\n' 'default password: no password requlred.' 'localhost login: user' 'user@host:~$'
   fi
}
rc=0
( console_login user ) >/dev/null 2>&1 || rc=$?
assert "banner-tail-ocr-noise: OCR noise in 'No password required' does NOT false-abort a passwordless login" test "${rc}" -eq 0

## ------------------------------------------------------------------------------------------------
## Scenario B14 (agy, SERIOUS) -- a systemd console line ending in the WORD "default" (the Tor unit
## "tor@default") OCR-merged ABOVE a REAL PAM "Password:" prompt. The newline-collapse joins them to
## "...tor@default password:"; a banner strip WITHOUT a leading word boundary eats "default password:"
## -- the ONLY "password:" token -- so the fail-closed guard FAILS OPEN and types the probe into the
## password prompt every poll (pam_faillock lockout). The (^|[[:space:]]) boundary scopes the strip to
## a STANDALONE "Default" (banner), so the real prompt survives and the guard aborts ONCE with 0 probes.
## Discriminating assert is 0 probes (pre-fix also times out to rc 5, but fires the probe first).
## Canary-RED against the boundary-less strip.
reset_state
gui_ocr() {
   if [ ! -e "${acct}" ]; then
      printf '%s\n' 'kicksecure gnu/linux login:'
   else
      printf '%s\n' '[  ok  ] started tor@default' 'password:'
   fi
}
rc=0
( console_login user ) >/dev/null 2>&1 || rc=$?
probe_count="$(cat -- "${probes}")"
assert "systemd-default-above-password: a real Password: under a 'tor@default' line aborts (not false-OPEN)" test "${rc}" -eq 5
assert "systemd-default-above-password: the probe is NEVER typed into the password prompt (no pam_faillock spam)" test "${probe_count}" -eq 0

[ "${fail}" -eq 0 ] || exit 1
printf '%s\n' "" "${pass} pass, ${fail} fail, 0 skip"
