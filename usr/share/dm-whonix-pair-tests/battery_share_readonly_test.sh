#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## dm-whonix-pair kvm leak-arm: the battery 9p share must be locked READONLY in the guest
## (kvm_battery_share_readonly), matching the vbox arm's VBoxManage --readonly share, so the battery
## delivery channel is UNFORGEABLE (the WS cannot rewrite the binaries it is about to run) while exec
## is preserved. Fail-closed: a share still writable, not the expected 9p, unmounted, exec-stripped,
## or whose verify read fails is an untrustworthy oracle -> SETUP_RC, never a silent pass. Also pins
## that kvm_boot_workstation_sysmaint actually CALLS the lock after the mount exists. Sources the real
## dm-whonix-pair define-only (EOF guard) with a stubbed vbox/kvm-exec-local; no VM, no root.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

here="$(cd -- "$(dirname -- "$(readlink --canonicalize -- "$0")")" && pwd)"
## Overridable subject (convention): a canary run points DM_WHONIX_PAIR at the PRE-fix dm-whonix-pair
## to prove the call-site + function assertions below fail without the readonly lock.
tool="${DM_WHONIX_PAIR:-${here}/../../bin/dm-whonix-pair}"
[ -x "${tool}" ] || { printf '%s\n' "FAIL: dm-whonix-pair not found at ${tool}" >&2; exit 1; }

work="$(mktemp --directory)"
# shellcheck disable=SC2317  ## runs via the EXIT trap
cleanup() { safe-rm --recursive --force -- "${work}"; }
trap cleanup EXIT

## Stub the guest exec primitive (VBOX_EXEC_LOCAL -> kvm-exec-local under --target kvm). Dispatch on
## the --cmd text: the function issues findmnt FSTYPE, then the bind+remount, then findmnt VFS-OPTIONS.
##   FSTYPE read  -> STUB_DIR/fstype   (exit 1 if STUB_DIR/fstype_fail: not a mountpoint)
##   VFS read     -> STUB_DIR/vfsopts  (exit 1 if STUB_DIR/vfsopts_fail)
##   mount/remount-> record to STUB_DIR/mountcmd (exit 1 if STUB_DIR/remount_fail)
cat > "${work}/vbe" <<'STUB'
#!/bin/bash
case "$*" in
   *FSTYPE*)      [ -e "${STUB_DIR}/fstype_fail" ]  && exit 1; cat -- "${STUB_DIR}/fstype"  2>/dev/null ;;
   *VFS-OPTIONS*) [ -e "${STUB_DIR}/vfsopts_fail" ] && exit 1; cat -- "${STUB_DIR}/vfsopts" 2>/dev/null ;;
   *mount*)       printf '%s\n' "$*" >> "${STUB_DIR}/mountcmd"; [ -e "${STUB_DIR}/remount_fail" ] && exit 1; exit 0 ;;
   *)             exit 0 ;;
esac
STUB
chmod +x "${work}/vbe"
export STUB_DIR="${work}"
export VBOX_EXEC_LOCAL="${work}/vbe"

# shellcheck source=../../bin/dm-whonix-pair
source "${tool}"

pass=0
fail=0
check() { if [ "$2" -eq 0 ]; then pass=$(( pass + 1 )); printf '%s\n' "PASS: ${1}"; else fail=$(( fail + 1 )); printf '%s\n' "FAIL: ${1}"; fi }
has() { case "$2" in *"$1"*) return 0 ;; *) return 1 ;; esac }

## ${ws} names the guest the function drives; GUEST_SHARE_MOUNT / SETUP_RC / me come from the tool.
# shellcheck disable=SC2034  ## read as ${ws} inside the sourced function
ws='TESTWS'

## reset the stub control files to the happy default (9p, locked ro, exec preserved).
set_happy() {
   safe-rm --force -- "${work}/fstype_fail" "${work}/vfsopts_fail" "${work}/remount_fail" 2>/dev/null || true
   true > "${work}/mountcmd"
   printf '%s' '9p'                        > "${work}/fstype"
   printf '%s' 'ro,nosuid,nodev,relatime'  > "${work}/vfsopts"
}

## --- happy path: 9p mounted, locked readonly, exec kept -> rc 0 + the right mount commands --------
set_happy
rc=0; ( kvm_battery_share_readonly ) >/dev/null 2>&1 || rc=$?
check 'readonly lock succeeds on a 9p share that remounts ro (exec kept)' "${rc}"
set_happy; ( kvm_battery_share_readonly ) >/dev/null 2>&1 || true
mc="$(cat -- "${work}/mountcmd" 2>/dev/null)"
rc=0; has "mount --bind ${GUEST_SHARE_MOUNT} ${GUEST_SHARE_MOUNT}" "${mc}" || rc=1
check 'lock binds the mountpoint onto itself (mount --bind)' "${rc}"
rc=0; has "remount,bind,ro ${GUEST_SHARE_MOUNT}" "${mc}" || rc=1
check 'lock remounts the bind readonly (remount,bind,ro)' "${rc}"

## exec preserved WITHOUT a noexec flag present -> still PASS (the battery CLI must run).
set_happy; printf '%s' 'ro,nosuid,nodev' > "${work}/vfsopts"
rc=0; ( kvm_battery_share_readonly ) >/dev/null 2>&1 || rc=$?
check 'readonly+exec (ro, no noexec) is accepted' "${rc}"

## --- fail-closed cases ----------------------------------------------------------------------------
## Not mounted (findmnt FSTYPE fails) -> SETUP, and NO mount mutation attempted first.
set_happy; true > "${work}/fstype_fail"
rc=0; ( kvm_battery_share_readonly ) >/dev/null 2>&1 || rc=$?
check "unmounted share -> SETUP_RC(${SETUP_RC}), the 9p did not auto-mount" "$([ "${rc}" = "${SETUP_RC}" ] && printf '%s' 0 || printf '%s' 1)"
rc=0; [ ! -s "${work}/mountcmd" ] || rc=1
check 'unmounted share: no bind/remount attempted (fail-closed before mutating)' "${rc}"

## Wrong fstype (not 9p) -> SETUP, refuse to lock the wrong mount.
set_happy; printf '%s' 'ext4' > "${work}/fstype"
rc=0; ( kvm_battery_share_readonly ) >/dev/null 2>&1 || rc=$?
check "non-9p mount at the mountpoint -> SETUP_RC(${SETUP_RC}) (wrong mount, refused)" "$([ "${rc}" = "${SETUP_RC}" ] && printf '%s' 0 || printf '%s' 1)"

## The remount command itself fails -> SETUP.
set_happy; true > "${work}/remount_fail"
rc=0; ( kvm_battery_share_readonly ) >/dev/null 2>&1 || rc=$?
check "remount command failure -> SETUP_RC(${SETUP_RC})" "$([ "${rc}" = "${SETUP_RC}" ] && printf '%s' 0 || printf '%s' 1)"

## Verify shows the share is STILL writable (ro absent) -> SETUP: a forgeable channel must not pass.
set_happy; printf '%s' 'rw,nosuid,nodev,relatime' > "${work}/vfsopts"
rc=0; ( kvm_battery_share_readonly ) >/dev/null 2>&1 || rc=$?
check "share still writable after remount (rw, no ro) -> SETUP_RC(${SETUP_RC}), forgeable refused" "$([ "${rc}" = "${SETUP_RC}" ] && printf '%s' 0 || printf '%s' 1)"

## Verify shows noexec -> SETUP: the battery CLI could not run (unrunnable channel).
set_happy; printf '%s' 'ro,noexec,nosuid,nodev' > "${work}/vfsopts"
rc=0; ( kvm_battery_share_readonly ) >/dev/null 2>&1 || rc=$?
check "readonly but noexec -> SETUP_RC(${SETUP_RC}), the battery CLI cannot run" "$([ "${rc}" = "${SETUP_RC}" ] && printf '%s' 0 || printf '%s' 1)"

## The verify read itself fails -> SETUP (cannot confirm the lock took).
set_happy; true > "${work}/vfsopts_fail"
rc=0; ( kvm_battery_share_readonly ) >/dev/null 2>&1 || rc=$?
check "VFS-OPTIONS read failure -> SETUP_RC(${SETUP_RC}), lock unverifiable" "$([ "${rc}" = "${SETUP_RC}" ] && printf '%s' 0 || printf '%s' 1)"

## --- CANARY: kvm_boot_workstation_sysmaint must LOCK the share (fails on the pre-fix code) --------
## On the pre-fix dm-whonix-pair the function does not exist and the boot never locks the share, so a
## root WS could rewrite the battery binaries between attach and run (forgeable). Run via DM_WHONIX_PAIR.
rc=0; declare -F kvm_battery_share_readonly >/dev/null || rc=1
check 'kvm_battery_share_readonly is defined' "${rc}"
body="$(awk '/^kvm_boot_workstation_sysmaint\(\) \{/,/^}/' "${tool}")"
## || true: on the pre-fix tool these patterns are absent -- a failed grep must cleanly leave the
## var empty (-> the ordering check FAILs), not abort the canary run under errexit/pipefail.
p_wait="$(printf '%s\n' "${body}" | grep -n 'wait_guestcontrol_ready' | head -1 | cut -d: -f1)" || true
p_lock="$(printf '%s\n' "${body}" | grep -n 'kvm_battery_share_readonly' | head -1 | cut -d: -f1)" || true
p_snap="$(printf '%s\n' "${body}" | grep -n 'story_snap 25' | head -1 | cut -d: -f1)" || true
rc=0; { [ -n "${p_lock}" ] && [ -n "${p_wait}" ] && [ -n "${p_snap}" ] && [ "${p_wait}" -lt "${p_lock}" ] && [ "${p_lock}" -lt "${p_snap}" ]; } || rc=1
check 'kvm_boot_workstation_sysmaint locks the share AFTER the mount and BEFORE the desktop snap' "${rc}"

printf '%s\n' "" "$(basename -- "$0"): ${pass} pass, ${fail} fail"
[ "${fail}" -eq 0 ] || exit 1
exit 0
