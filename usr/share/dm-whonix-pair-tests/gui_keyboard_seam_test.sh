#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Pins gui-drive.bsh's backend-aware keyboard seam (the KVM functional-lane port): the shared OCR
## GUI helpers must inject keys through the SAME scancodes on vbox (VBoxManage keyboardputscancode,
## byte-identical to the pre-port stream) and through the shared name-based `chord` verb on kvm
## (kvm-ctl-local has no raw make/break replay). Sources the REAL tool define-only, stubs the
## GUESTCTL + VBOXMANAGE recorders, and drives each helper on each backend.
##   - gui_dpms_wake         -> vbox: keyboardputscancode 2a aa ; kvm: GUESTCTL chord shift
##   - gui_press_enter       -> vbox: keyboardputscancode 1c 9c ; kvm: GUESTCTL chord enter
##   - gui_open_terminal_shortcut -> vbox: keyboardputscancode 1d 38 14 94 b8 9d ; kvm: chord ctrl alt t
##   - the kvm arm NEVER shells VBoxManage (a recorder proves the absence).
## No VM, no root, no network.

## style-ok: R-003 -- 3-space indent to match the existing dm-whonix-pair-tests siblings.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

here="$(cd -- "$(dirname -- "$(readlink --canonicalize -- "$0")")" && pwd)"
tool="${here}/../../bin/dm-whonix-pair"
[ -x "${tool}" ] || { printf '%s\n' "FAIL: dm-whonix-pair not found at ${tool}" >&2; exit 1; }

work="$(mktemp -d -t dmwp-kbd.XXXXXX)"
# shellcheck disable=SC2317  ## runs via the EXIT trap
cleanup() {
   local rc=$?
   safe-rm --recursive --force -- "${work}" || true
   return "${rc}"
}
trap cleanup EXIT

ctl_log="${work}/ctl.log"
vbox_log="${work}/vbox.log"
true > "${ctl_log}"; true > "${vbox_log}"

stub="${work}/bin"
mkdir -p -- "${stub}"
## GUESTCTL recorder: logs 'ctl <vm> <args...>' so a chord's verb + keys are assertable.
cat > "${stub}/guestctl-rec" <<STUB
#!/bin/bash
printf '%s\n' "\$*" >> "${ctl_log}"
exit 0
STUB
chmod +x "${stub}/guestctl-rec"
## VBoxManage recorder: the kvm arm must NEVER shell it; record any call so a stray one is caught.
cat > "${stub}/vbox-rec" <<STUB
#!/bin/bash
printf '%s\n' "\$*" >> "${vbox_log}"
exit 0
STUB
chmod +x "${stub}/vbox-rec"

# shellcheck source=../../bin/dm-whonix-pair
source "${tool}"

vm='TestVM'
GUESTCTL="${stub}/guestctl-rec"
VBOXMANAGE="${stub}/vbox-rec"

pass=0
fail=0
assert() {
   local label="$1"; shift
   if "$@"; then pass=$(( pass + 1 )); printf '%s\n' "PASS: ${label}"
   else fail=$(( fail + 1 )); printf '%s\n' "FAIL: ${label}"; fi
}
## EXACT whole-log match. Each assertion truncates the log and drives ONE helper, so the log holds
## exactly the one command that helper ran -- comparing the COMPLETE recorded log rejects an extra
## key (a doubled scancode) and an extra recorder call alike. A substring check would pass a
## `keyboardputscancode 1c 9c 1c 9c` (Enter twice) regression; this does not.
equals() { local got; got="$(cat -- "$1")"; [ "${got}" = "$2" ]; }

## === vbox arm: raw make/break scancodes via VBoxManage, byte-identical to the pre-port stream. ===
target='virtualbox'
true > "${ctl_log}"; true > "${vbox_log}"
gui_dpms_wake
assert "vbox gui_dpms_wake -> ONLY keyboardputscancode 2a aa" \
   equals "${vbox_log}" "controlvm ${vm} keyboardputscancode 2a aa"
true > "${vbox_log}"
gui_press_enter
assert "vbox gui_press_enter -> ONLY keyboardputscancode 1c 9c" \
   equals "${vbox_log}" "controlvm ${vm} keyboardputscancode 1c 9c"
true > "${vbox_log}"
gui_open_terminal_shortcut
assert "vbox gui_open_terminal_shortcut -> ONLY keyboardputscancode 1d 38 14 94 b8 9d" \
   equals "${vbox_log}" "controlvm ${vm} keyboardputscancode 1d 38 14 94 b8 9d"
assert "vbox arm never routes keyboard through GUESTCTL" test ! -s "${ctl_log}"

## === kvm arm: the shared name-based chord via GUESTCTL; NEVER VBoxManage. ===
target='kvm'
true > "${ctl_log}"; true > "${vbox_log}"
gui_dpms_wake
assert "kvm gui_dpms_wake -> ONLY GUESTCTL chord shift" equals "${ctl_log}" "${vm} chord shift"
true > "${ctl_log}"
gui_press_enter
assert "kvm gui_press_enter -> ONLY GUESTCTL chord enter" equals "${ctl_log}" "${vm} chord enter"
true > "${ctl_log}"
gui_open_terminal_shortcut
assert "kvm gui_open_terminal_shortcut -> ONLY GUESTCTL chord ctrl alt t" equals "${ctl_log}" "${vm} chord ctrl alt t"
assert "kvm keyboard arm never shells VBoxManage" test ! -s "${vbox_log}"

## REGRESSION (errexit-safety): open_terminal's retry loop re-fires gui_open_terminal_shortcut as
## a BARE call under active errexit; a GUESTCTL chord returning nonzero before the guest console is
## ready must NOT abort the loop (the retry is what handles readiness). The kvm branch is best-effort
## (|| true on the GUESTCTL call), so the function returns 0 even when the chord fails -- a function
## that always succeeds cannot abort an errexit caller. CANARY: remove that `|| true` from the SUBJECT
## (gui-drive.bsh) and the function returns the chord's nonzero -> rc != 0 -> this FAILs.
cat > "${stub}/guestctl-fail" <<'STUB'
#!/bin/bash
exit 7
STUB
chmod +x "${stub}/guestctl-fail"
GUESTCTL="${stub}/guestctl-fail"
rc=0
gui_open_terminal_shortcut || rc=$?
assert "kvm gui_open_terminal_shortcut is errexit-safe (returns 0 when the chord fails)" \
   test "${rc}" -eq 0

printf '%s\n' "" "${pass} pass, ${fail} fail, 0 skip"
[ "${fail}" -eq 0 ] || exit 1
