#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Pins dm-whonix-pair's KVM clean-live base preparation (kvm_ensure_clean_live + the
## kvm_restore_fresh three-layer overlay). The live bake BOOTS guests (dev-root, warm Tor) and runs
## only where AMD-V/KVM is available; this suite stubs the external seams (virt-customize, virt-cat,
## qemu-img, the guest-exec/virsh/sysmaint-select/guestcontrol/poweroff helpers) and asserts the
## ORCHESTRATION a no-VM unit test CAN pin:
##   - bake-step ORDER: copy pristine -> serial console -> nullok assert -> boot sysmaint -> dev-root
##     -> power off -> (GW) warm Tor -> power off -> mark prepared.
##   - IDEMPOTENCY: a prepared marker short-circuits the whole bake (no re-boot, no re-provision).
##   - warm vs nowarm: the GW warms Tor (second boot + systemcheck + second power-off); the WS does NOT.
##   - kvm_restore_fresh backs the per-run overlay onto the CLEAN-LIVE base when present, else pristine.
##   - fail-closed: a missing nullok and a failed serial bake each die SETUP_RC.
## Sources the REAL script define-only (EOF guard); no VM, no root.

## style-ok: R-003 -- 3-space indent to match the existing dm-whonix-pair-tests siblings.
## every stub below is reached indirectly (the sourced tool, or a "${VIRT_CUSTOMIZE}" /
## "${VBOX_EXEC_LOCAL}" command-name seam), so SC2317 "unreachable" is expected file-wide.
# shellcheck disable=SC2317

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

## --- recording stubs for the external seams -------------------------------------------------------
work="$(mktemp --directory)"
cleanup() { safe-rm --recursive --force -- "${work}" 2>/dev/null || true; }
trap cleanup EXIT
RECORD="${work}/record"
true > "${RECORD}"
rec() { printf '%s\n' "$1" >> "${RECORD}"; }

## Pristine pool source (distinct from any overlay path -> kvm_restore_fresh takes the else branch).
PRISTINE="${work}/pristine.qcow2"
true > "${PRISTINE}"

## The bake's offline-image tools: record + materialize the destination the next step reads.
stub_virt_customize() { rec 'virt-customize'; }
## nullok present by default (a sub-test flips it to the absent case).
NULLOK_LINE='auth [success=1 default=ignore] pam_unix.so nullok try_first_pass'
stub_virt_cat() { rec 'virt-cat'; printf '%s\n' "${NULLOK_LINE}"; }
stub_qemu_img() {
   local sub="$1" base='' prev='' last='' x
   shift
   for x in "$@"; do
      [ "${prev}" = '-b' ] && base="${x}"
      prev="${x}"
      last="${x}"
   done
   case "${sub}" in
      convert)
         rec 'qemu-convert'
         true > "${last}"
         ;;
      create)
         rec "qemu-create -b ${base}"
         true > "${last}"
         ;;
      *)
         rec "qemu-${sub}"
         ;;
   esac
}
stub_vbox_exec() {
   local role='' cmd=''
   while [ "$#" -gt 0 ]; do
      case "$1" in
         --role)
            role="$2"
            shift 2
            ;;
         --cmd)
            cmd="$2"
            shift 2
            ;;
         *)
            shift
            ;;
      esac
   done
   case "${cmd}" in
      *dev-root*)
         rec "exec:${role}:dev-root"
         ;;
      *systemcheck*)
         rec "exec:${role}:tor"
         ;;
      *)
         rec "exec:${role}:other"
         ;;
   esac
}
VIRT_CUSTOMIZE='stub_virt_customize'
VIRT_CAT='stub_virt_cat'
QEMU_IMG='stub_qemu_img'
VBOX_EXEC_LOCAL='stub_vbox_exec'

## The orchestration helpers kvm_ensure_clean_live / kvm_restore_fresh call -- record + succeed. Real
## safe-rm (the shadow) handles the bake's temp cleanup, so no stub is needed for it.
kvm_clean_poweroff() { rec 'poweroff'; }
kvm_dom_edit() { rec 'dom-edit'; }
select_installed_sysmaint_offline() { rec 'sysmaint-select'; }
virsh_session() { case "$1" in start) rec 'virsh-start' ;; *) rec "virsh:$1" ;; esac; }
wait_guestcontrol_ready() { rec "wait-guestctl:$1"; }
assert_vm_running() { return 0; }
kvm_disk_source_path() { printf '%s\n' "${PRISTINE}"; }

## --- helpers over the record ----------------------------------------------------------------------
line_of()  { grep --line-number --max-count=1 --fixed-strings -- "$1" "${RECORD}" 2>/dev/null | cut -d: -f1; }
before()   { local a b; a="$(line_of "$1")"; b="$(line_of "$2")"; [ -n "${a}" ] && [ -n "${b}" ] && [ "${a}" -lt "${b}" ]; }
has()      { grep --quiet --fixed-strings -- "$1" "${RECORD}"; }
hasnt()    { ! grep --quiet --fixed-strings -- "$1" "${RECORD}"; }
count()    { grep --count --fixed-strings -- "$1" "${RECORD}" || true; }

## ================================================================================================
## 1. GW bake (warm): full step order + Tor warm.
## ================================================================================================
true > "${RECORD}"
KVM_OVERLAY_DIR="${work}/pool-gw"
mkdir --parents -- "${KVM_OVERLAY_DIR}"
kvm_ensure_clean_live Whonix-Gateway warm

gw_clean_live="$(kvm_clean_live_path Whonix-Gateway)"
gw_marker="$(kvm_clean_live_marker Whonix-Gateway)"

assert "GW bake: pristine COPIED to a standalone clean-live base (qemu-img convert)" has 'qemu-convert'
assert "GW bake: clean-live base file exists after convert" test -f "${gw_clean_live}"
assert "GW bake: copy BEFORE the serial-console bake" before 'qemu-convert' 'virt-customize'
assert "GW bake: serial console BEFORE the nullok assert" before 'virt-customize' 'virt-cat'
assert "GW bake: nullok assert BEFORE the sysmaint boot" before 'virt-cat' 'virsh-start'
assert "GW bake: sysmaint guestcontrol BEFORE dev-root" before 'wait-guestctl:sysmaint' 'exec:sysmaint:dev-root'
assert "GW bake: dev-root runs in the SYSMAINT session" has 'exec:sysmaint:dev-root'
assert "GW bake: dev-root BEFORE the power off" before 'exec:sysmaint:dev-root' 'poweroff'
assert "GW bake: Tor warmed in the USER session" has 'exec:user:tor'
assert "GW bake: user guestcontrol BEFORE the Tor warm" before 'wait-guestctl:user' 'exec:user:tor'
assert "GW bake: dev-root (sysmaint) BEFORE the Tor warm (user)" before 'exec:sysmaint:dev-root' 'exec:user:tor'
assert "GW bake: TWO power-cycles (after dev-root, after Tor warm)" test "$(count 'poweroff')" -eq 2
assert "GW bake: prepared marker written LAST (bake complete)" test -f "${gw_marker}"

## ================================================================================================
## 2. Idempotency: a prepared marker short-circuits the entire bake.
## ================================================================================================
true > "${RECORD}"
idem_rc=0
kvm_ensure_clean_live Whonix-Gateway warm || idem_rc=$?
assert "idempotent: second call returns 0" test "${idem_rc}" -eq 0
assert "idempotent: NO re-bake (record stays empty)" test ! -s "${RECORD}"

## ================================================================================================
## 3. WS bake (nowarm): dev-root yes, Tor warm NO.
## ================================================================================================
true > "${RECORD}"
KVM_OVERLAY_DIR="${work}/pool-ws"
mkdir --parents -- "${KVM_OVERLAY_DIR}"
kvm_ensure_clean_live Whonix-Workstation nowarm

assert "WS bake: dev-root still provisioned (sysmaint session)" has 'exec:sysmaint:dev-root'
assert "WS bake: NO Tor warm (WS has no direct Tor)" hasnt 'exec:user:tor'
assert "WS bake: NO user-session guestcontrol wait" hasnt 'wait-guestctl:user'
assert "WS bake: exactly ONE power-cycle (no Tor warm boot)" test "$(count 'poweroff')" -eq 1
assert "WS bake: prepared marker written" test -f "$(kvm_clean_live_marker Whonix-Workstation)"

## ================================================================================================
## 4. kvm_restore_fresh backs the per-run overlay onto the CLEAN-LIVE base, never pristine.
## ================================================================================================
true > "${RECORD}"
KVM_OVERLAY_DIR="${work}/pool-restore"
mkdir --parents -- "${KVM_OVERLAY_DIR}"
rf_clean_live="$(kvm_clean_live_path Whonix-Gateway)"
true > "${rf_clean_live}"                     ## the prepared base exists (kvm_ensure_clean_live ran)
kvm_restore_fresh Whonix-Gateway
rf_expected="$(readlink --canonicalize-missing -- "${rf_clean_live}")"
assert "restore_fresh: overlay backing is the clean-live base (kvm_base_path)" \
   test "${kvm_base_path[Whonix-Gateway]}" = "${rf_expected}"
assert "restore_fresh: qemu-img create used -b <clean-live base>" has "qemu-create -b ${rf_expected}"
assert "restore_fresh: backing is NOT the pristine pool volume" \
   test "${kvm_base_path[Whonix-Gateway]}" != "$(readlink --canonicalize-missing -- "${PRISTINE}")"

## ================================================================================================
## 5. non-leak fallback: with NO prepared clean-live base, restore_fresh backs onto the pristine
##    source. The leak lane's base is GUARANTEED by kvm_ensure_clean_live (which dies if it cannot
##    bake -- cases 1/6/7); restore_fresh itself never fabricates a provisioning-less leak base.
## ================================================================================================
true > "${RECORD}"
KVM_OVERLAY_DIR="${work}/pool-nobase"
mkdir --parents -- "${KVM_OVERLAY_DIR}"
## no clean-live file created -> the else branch must fall back to the pristine source.
kvm_restore_fresh Whonix-Gateway
assert "restore_fresh (no clean-live base): backs onto the pristine source (non-leak path)" \
   test "${kvm_base_path[Whonix-Gateway]}" = "$(readlink --canonicalize-missing -- "${PRISTINE}")"

## ================================================================================================
## 6. fail-closed: nullok absent in the base dies SETUP_RC.
## ================================================================================================
NULLOK_LINE='auth [success=1 default=ignore] pam_unix.so try_first_pass'   ## nullok REMOVED
nullok_rc=0
( kvm_assert_nullok "${PRISTINE}" ) >/dev/null 2>&1 || nullok_rc=$?
assert "assert_nullok: absent nullok dies SETUP_RC(${SETUP_RC})" test "${nullok_rc}" -eq "${SETUP_RC}"
NULLOK_LINE='auth [success=1 default=ignore] pam_unix.so nullok try_first_pass'   ## restore

## ================================================================================================
## 7. fail-closed: a failed serial-console bake dies SETUP_RC.
## ================================================================================================
stub_virt_customize() { return 1; }          ## virt-customize fails
serial_rc=0
( kvm_bake_serial_console "${PRISTINE}" ) >/dev/null 2>&1 || serial_rc=$?
assert "bake_serial_console: virt-customize failure dies SETUP_RC(${SETUP_RC})" test "${serial_rc}" -eq "${SETUP_RC}"
stub_virt_customize() { rec 'virt-customize'; }   ## restore

printf '%s\n' "clean_live_prep_test.sh: ${pass} pass, ${fail} fail"
[ "${fail}" -eq 0 ]
