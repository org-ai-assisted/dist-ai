#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003  ## 3-space indent to match the dm-calamares-install-tests siblings

## Pins dm-calamares-install's kvm_greeter_type_login MOTD suppression. The OCR'd wlgreet screen
## carries a "Last login:" MOTD banner whose "login:" substring matches the login-prompt regex. The
## function strips the banner BEFORE matching so it does not type the account before wlgreet paints.
## The strips are single-space literals, so a FIRST whitespace-collapse is what makes them cover the
## variants Tesseract actually emits: a double-space "Last  login:" and a newline-wrapped
## "Last\nlogin:". RED before the collapse: those variants survive the literal strips, match the
## regex, and the account is typed on the MOTD frame (OCR call 1) instead of waiting for the real
## prompt (call 2).
##
## Drives the REAL function (sourced define-only). gui_ocr is overridden to feed scripted frames;
## GUESTCTL records WHICH OCR call drove the type. No VM, no root.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

test_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
subject=""
for candidate in "${DM_CALAMARES_INSTALL:-}" \
   "${test_dir}/../../bin/dm-calamares-install" \
   "/usr/bin/dm-calamares-install"; do
   [ -n "${candidate}" ] || continue
   if [ -x "${candidate}" ]; then
      subject="$(readlink --canonicalize -- "${candidate}")"
      break
   fi
done
[ -n "${subject}" ] || { printf '%s\n' "FATAL: dm-calamares-install not found" >&2; exit 1; }

work="$(mktemp --directory)"
# shellcheck disable=SC2317  ## runs via the EXIT trap
cleanup() { safe-rm --recursive --force -- "${work}"; }
trap cleanup EXIT

# shellcheck disable=SC1090
source "${subject}"

pass=0; fail=0
check() { if [ "$2" -eq 0 ]; then pass=$(( pass + 1 )); printf '%s\n' "PASS: $1"; else fail=$(( fail + 1 )); printf '%s\n' "FAIL: $1"; fi; }

## GUESTCTL stub: consume the typed account, append the CURRENT OCR call index to the type log.
guestctl_stub="${work}/guestctl-stub"
cat > "${guestctl_stub}" <<'STUB'
#!/bin/bash
cat >/dev/null
printf '%s\n' "$(cat -- "${OCR_COUNT_FILE}" 2>/dev/null || printf 0)" >> "${TYPE_LOG}"
STUB
chmod +x "${guestctl_stub}"
export GUESTCTL="${guestctl_stub}"

## Globals + function overrides. gui_ocr returns the scripted frame for the current call; sleep is a
## no-op so the loop spins instantly; kvm_snap / gui_press_enter are inert; die records and returns.
## Read by the sourced kvm_greeter_type_login (invisible to shellcheck).
# shellcheck disable=SC2034
me='test'
# shellcheck disable=SC2034
vm='testvm'
# shellcheck disable=SC2034
FAIL_RC=5
export OCR_COUNT_FILE="${work}/ocr-count"
export TYPE_LOG="${work}/type-log"
FRAMES=()
## gui_ocr runs inside the subject's `$(gui_ocr)` command substitution (a SUBSHELL), so the call
## index must live in a FILE to advance across calls -- an in-memory counter would reset every call
## and replay frame 1 forever. FRAMES is inherited read-only by the subshell, which is all we need.
# shellcheck disable=SC2317  ## called from the sourced function
gui_ocr() {
   local i
   i="$(cat -- "${OCR_COUNT_FILE}" 2>/dev/null || printf '%s' 0)"
   i=$(( i + 1 ))
   printf '%s' "${i}" > "${OCR_COUNT_FILE}"
   [ "${i}" -le "${#FRAMES[@]}" ] || i="${#FRAMES[@]}"
   printf '%s' "${FRAMES[$(( i - 1 ))]}"
}
# shellcheck disable=SC2317
sleep() { :; }
# shellcheck disable=SC2317
kvm_snap() { :; }
# shellcheck disable=SC2317
gui_press_enter() { :; }
# shellcheck disable=SC2317
die() {
   printf '%s\n' "DIE ${2:-}" >> "${TYPE_LOG}.die"
   return 0
}

run_scenario() {
   true > "${OCR_COUNT_FILE}"
   true > "${TYPE_LOG}"
   true > "${TYPE_LOG}.die"
   FRAMES=("$@")
   kvm_greeter_type_login user 47 greeter >/dev/null 2>&1 || true
}
first_type_call() { head -1 -- "${TYPE_LOG}" 2>/dev/null || true; }

## --- inverse sanity: a genuine prompt on frame 1 still types immediately (strip is not over-eager) ---
run_scenario 'username:'
got=0; [ "$(first_type_call)" = "1" ] || got=1
check "greeter: a real prompt on frame 1 types the account at once" "${got}"

## --- double-space MOTD must NOT be mistaken for the prompt; type waits for the real frame 2 ---
run_scenario $'last  login: tue dec 20 10:00' 'username:'
got=0; [ "$(first_type_call)" = "2" ] || got=1
check "greeter: double-space 'Last  login:' is suppressed; types on the real prompt" "${got}"

## --- newline-wrapped MOTD likewise suppressed ---
run_scenario $'last\nlogin: tue dec 20 10:00' 'username:'
got=0; [ "$(first_type_call)" = "2" ] || got=1
check "greeter: newline-wrapped 'Last\\nlogin:' is suppressed; types on the real prompt" "${got}"

## --- OCR-split 'autologin:' boot message (double-spaced) must not be read as the prompt either ---
## (A global whitespace squeeze would turn 'autolog  in:' into a matching 'autolog in:'; the targeted
## (last|auto)...log...in strip removes it regardless of the internal spacing.)
run_scenario $"account 'sysmaint' autolog  in: 'yes'" 'username:'
got=0; [ "$(first_type_call)" = "2" ] || got=1
check "greeter: OCR-split 'autolog  in:' boot message is suppressed; types on the real prompt" "${got}"

## --- REGRESSION (agy): a REAL prompt whose host name ends in 'auto'/'last' must be DETECTED on frame
## 1, not eaten as the autologin/Last-login MOTD. RED pre-fix: the boundary-less strip ate 'auto login:'
## / 'last login:' leaving 'host-', no match -> the account typed only on the later generic frame (2).
run_scenario 'kicksecure-auto login:' 'username:'
got=0; [ "$(first_type_call)" = "1" ] || got=1
check "greeter: a real 'host-auto login:' prompt is NOT stripped; types on frame 1" "${got}"
run_scenario 'buildhost-last login:' 'username:'
got=0; [ "$(first_type_call)" = "1" ] || got=1
check "greeter: a real 'host-last login:' prompt is NOT stripped; types on frame 1" "${got}"

## --- REGRESSION (grok): an 'autologin:' MOTD token OCR-GLUED to a non-whitespace char (a quote) must
## still be suppressed. RED pre-fix: the (^|[[:space:]]) boundary required whitespace, so "'autologin:"
## survived and 'login:' matched -> typed on frame 1. The (^|[^-A-Za-z0-9.]) boundary fires on the quote.
run_scenario $"account 'sysmaint'autologin: 'yes'" 'username:'
got=0; [ "$(first_type_call)" = "2" ] || got=1
check "greeter: an apostrophe-glued 'autologin:' MOTD is suppressed; types on the real prompt" "${got}"

## --- REGRESSION (codex): a real 'login:' prompt whose host name CONTAINS the MOTD substrings glued to
## it (host 'lastloginauto') must be DETECTED on frame 1, not eaten. RED on a RIGHT-boundary-less strip:
## 'lastlogin' inside 'lastloginauto' matched -> 'auto login:' then stripped -> whole prompt erased ->
## timeout. The right boundary ([^-A-Za-z0-9._]|$) refuses the match because 'a' follows 'lastlogin'.
run_scenario 'lastloginauto login:' 'username:'
got=0; [ "$(first_type_call)" = "1" ] || got=1
check "greeter: a host whose name glues the MOTD substrings ('lastloginauto login:') is NOT stripped; frame 1" "${got}"

## --- REGRESSION (codex): a real prompt whose host name joins 'auto' with an UNDERSCORE ('buildhost_auto',
## e.g. an OCR misread of 'buildhost-auto') must be DETECTED on frame 1. RED when '_' is absent from the
## boundary class: '_auto login:' is stripped leaving 'buildhost_' -> no match -> timeout. '_' is a
## hostname char, so (^|[^-A-Za-z0-9._]) does not treat it as a word boundary.
run_scenario 'buildhost_auto login:' 'username:'
got=0; [ "$(first_type_call)" = "1" ] || got=1
check "greeter: a real 'buildhost_auto login:' prompt (underscore-joined) is NOT stripped; frame 1" "${got}"

## --- REGRESSION (agy): BOTH banners in ONE frame -- the greetd "autologin:" setup line AND a persisting
## "Last login:" MOTD (the exact pair the function header anticipates). Each is a standalone MOTD token;
## both must be suppressed so the frame is not mistaken for the prompt. RED on a SINGLE-pass strip: the
## first match consumes the one delimiter between the tokens, the second ('last login:') loses its left
## boundary and survives, its 'login:' matches -> typed on frame 1. The strip-until-stable loop clears both.
run_scenario $"account 'sysmaint' autologin: last login: tue dec 20" 'username:'
got=0; [ "$(first_type_call)" = "2" ] || got=1
check "greeter: TWO adjacent banners ('autologin: last login:') are both suppressed; types on the real prompt" "${got}"

printf '%s\n' "" "$(basename -- "$0"): ${pass} pass, ${fail} fail"
[ "${fail}" -eq 0 ] || exit 1
exit 0
