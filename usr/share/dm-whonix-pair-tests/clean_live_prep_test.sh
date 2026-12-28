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
stub_virt_customize() { rec "virt-customize $*"; }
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
         ! test -e "$(kvm_clean_live_marker Whonix-Gateway)" || rec 'convert-under-marker'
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
## Record the ARGS: the warm-boot NIC link-up edit is a kvm_dom_edit, so its argv is what pins the
## codex-found ordering (link up BEFORE the Tor warm boot).
kvm_dom_edit() { rec "dom-edit $*"; }
select_installed_sysmaint_offline() { rec 'sysmaint-select'; }
## domstate emits 'shut off' so vm_state resolves to poweroff -> the pre-rebuild poweroff guard in
## kvm_ensure_clean_live is a no-op in the normal cases (case 8d overrides this to model a live domain).
virsh_session() { case "$1" in start) rec 'virsh-start' ;; domstate) printf '%s\n' 'shut off' ;; *) rec "virsh:$1" ;; esac; }
wait_guestcontrol_ready() { rec "wait-guestctl:$1"; }
assert_vm_running() { return 0; }
kvm_disk_source_path() { printf '%s\n' "${PRISTINE}"; }

## kvm_ensure_clean_live keys its started-flag (crash-safety) + warm branch on the gw/ws globals that
## a real run sets; set them so the recorded-base + started-flag assertions below can observe them.
gw='Whonix-Gateway'
ws='Whonix-Workstation'
## This suite exercises the KVM lane; target drives vm_state's arm (the pre-rebuild poweroff guard
## in kvm_ensure_clean_live reads it via virsh_session domstate, which the stub above answers).
target='kvm'

## Capture the REAL kvm_overlay_backing so case 14 can unit-test it after cases 11/12 override it.
real_kvm_overlay_backing="$(declare -f kvm_overlay_backing)"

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
## codex-found fail-closed edge: the warm boot needs real egress, but a prior leak run leaves the
## external NIC link DOWN in the persistent config; a provenance re-bake would then warm Tor with the
## NIC down and time out (SETUP). The bake must force the NIC up BEFORE the warm boot.
assert "GW bake: external NIC forced UP before the Tor warm boot (link-up edit present)" has 'ua-extnic --link up'
assert "GW bake: the link-up edit runs AFTER dev-root (it is warm-boot prep, not an earlier edit)" \
   before 'exec:sysmaint:dev-root' 'ua-extnic --link up'
assert "GW bake: the link-up edit runs BEFORE the Tor warm (so Tor can bootstrap)" \
   before 'ua-extnic --link up' 'exec:user:tor'
assert "GW bake: TWO power-cycles (after dev-root, after Tor warm)" test "$(count 'poweroff')" -eq 2
assert "GW bake: prepared marker written LAST (bake complete)" test -f "${gw_marker}"
assert "GW bake: records the TRUE pristine in kvm_base_path (failed-bake on_exit restores it, no wedge)" \
   test "${kvm_base_path[Whonix-Gateway]}" = "$(readlink --canonicalize-missing -- "${PRISTINE}")"
assert "GW bake: marks the VM started (a mid-bake die powers it off via on_exit)" test "${gw_started}" = 'true'
assert "GW bake: serial bake does NOT swallow in-guest failures (no '|| true' on the run-commands)" hasnt '|| true'
assert "GW bake: serial bake runs update-grub so console=ttyS0 lands in grub.cfg" has 'update-grub'

## ================================================================================================
## 2. Idempotency: a prepared marker short-circuits the entire bake -- BUT only while the domain is
##    still defined at the prepared base (the steady state after a run, on_exit having repointed it).
## ================================================================================================
true > "${RECORD}"
## Model that steady state: the domain points at the clean-live base, not the pristine pool volume.
kvm_disk_source_path() { printf '%s\n' "$(kvm_clean_live_path "$1")"; }
idem_rc=0
kvm_ensure_clean_live Whonix-Gateway warm || idem_rc=$?
assert "idempotent: second call returns 0" test "${idem_rc}" -eq 0
assert "idempotent: NO re-bake (record stays empty)" test ! -s "${RECORD}"
kvm_disk_source_path() { printf '%s\n' "${PRISTINE}"; }   ## restore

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
assert "WS bake: NO external-NIC link-up edit (nowarm needs no egress)" hasnt 'ua-extnic --link up'
assert "WS bake: exactly ONE power-cycle (no Tor warm boot)" test "$(count 'poweroff')" -eq 1
assert "WS bake: prepared marker written" test -f "$(kvm_clean_live_marker Whonix-Workstation)"
assert "WS bake: marks the WS started (on_exit powers it off on a mid-bake die)" test "${ws_started}" = 'true'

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
## 5b. crash-recovery under errexit: the domain is pinned at a LEFTOVER overlay whose backing cannot
##     be resolved (kvm_overlay_backing returns non-zero). kvm_restore_fresh must die SETUP_RC (a
##     provisioning failure), NOT abort with a bare rc=1 -- which image_test_verdict_from_rc maps to a
##     release-blocking leak FAIL. The caller assigns on the LHS of `|| die`; a bare assignment would
##     abort under errexit on the non-zero return before the guard ran.
## ================================================================================================
true > "${RECORD}"
KVM_OVERLAY_DIR="${work}/pool-stale-nobacking"
mkdir --parents -- "${KVM_OVERLAY_DIR}"
rfx_overlay="$(kvm_overlay_path Whonix-Gateway)"
kvm_disk_source_path() { printf '%s\n' "${rfx_overlay}"; }   ## domain pinned at the leftover overlay
kvm_overlay_backing() { return 1; }                          ## backing cannot be resolved
## Call as a PLAIN statement under errexit (a backgrounded subshell + EXIT-trap captures the true exit
## code): `( ... ) || rc=$?` would put the call on the LHS of || and run its body with errexit OFF,
## masking the very bare-assignment abort this guards -- the same masking that hid it from case 14.
rfx_rcfile="${work}/rfx_rc"
rfx_rc_trap() { printf '%s\n' "$?" > "${rfx_rcfile}"; }   ## R-051: trap names a function; $? is the exit at trap time
( trap rfx_rc_trap EXIT; kvm_restore_fresh Whonix-Gateway >/dev/null 2>&1 ) &
wait "$!" || true
rfx_rc="$(< "${rfx_rcfile}")"
assert "restore_fresh (stale overlay, no backing): dies SETUP_RC, not a misclassified rc=1 leak FAIL" \
   test "${rfx_rc}" -eq "${SETUP_RC}"
eval "${real_kvm_overlay_backing}"                           ## restore the REAL function
kvm_disk_source_path() { printf '%s\n' "${PRISTINE}"; }      ## restore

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
stub_virt_customize() { rec "virt-customize $*"; }   ## restore

## ================================================================================================
## 8. crash-safety (both reviewers): a prior bake that died after the repoint leaves the domain pinned
##    at clean-live, so a retry resolves pristine == clean_live. The retry MUST refuse -- never
##    safe-rm its OWN source then die on an empty convert (the permanent wedge). The clean-live file
##    must SURVIVE. OLD code did not refuse (proceeded, re-baking from the wrong self-source).
## ================================================================================================
true > "${RECORD}"
KVM_OVERLAY_DIR="${work}/pool-wedge"
mkdir --parents -- "${KVM_OVERLAY_DIR}"
wedge_clean_live="$(kvm_clean_live_path Whonix-Gateway)"
true > "${wedge_clean_live}"                  ## the partial bake's clean-live file already exists
## Simulate the domain pinned at clean-live (what kvm_disk_source_path returns after a failed bake).
kvm_disk_source_path() { printf '%s\n' "${wedge_clean_live}"; }
wedge_rc=0
( kvm_ensure_clean_live Whonix-Gateway warm ) >/dev/null 2>&1 || wedge_rc=$?
assert "wedge guard: pristine == clean-live is REFUSED (SETUP_RC), not silently re-baked" \
   test "${wedge_rc}" -eq "${SETUP_RC}"
assert "wedge guard: the clean-live base is NOT self-deleted (no permanent wedge)" test -f "${wedge_clean_live}"
kvm_disk_source_path() { printf '%s\n' "${PRISTINE}"; }   ## restore

## ================================================================================================
## 8b. kvm_clean_live_recover_pristine (pure, no VM): the durable-origin recovery decision. A usable
##     origin names a readable DISTINCT disk; a missing/empty record, one naming the clean-live base
##     itself, or one naming a vanished disk is NOT recoverable (the caller then fails closed).
## ================================================================================================
rec_dir="$(mktemp -d -t dmwp-recover.XXXXXX)"
rec_clean_live="$(readlink --canonicalize-missing -- "${rec_dir}/clean-live.qcow2")"; true > "${rec_clean_live}"
rec_true="${rec_dir}/true-pristine.qcow2"; true > "${rec_true}"
rec_origin="${rec_dir}/origin"
printf '%s\n' "${rec_true}" > "${rec_origin}"
rec_rc=0; rec_out="$(kvm_clean_live_recover_pristine "${rec_origin}" "${rec_clean_live}")" || rec_rc=$?
assert "recover: a readable DISTINCT origin is returned" \
   test "${rec_out}" = "$(readlink --canonicalize-missing -- "${rec_true}")"
safe-rm --force -- "${rec_origin}"; rec_rc=0
( kvm_clean_live_recover_pristine "${rec_origin}" "${rec_clean_live}" ) >/dev/null 2>&1 || rec_rc=$?
assert "recover: a MISSING origin record is not recoverable (non-zero)" test "${rec_rc}" -ne 0
true > "${rec_origin}"; rec_rc=0
( kvm_clean_live_recover_pristine "${rec_origin}" "${rec_clean_live}" ) >/dev/null 2>&1 || rec_rc=$?
assert "recover: an EMPTY origin record is not recoverable (non-zero)" test "${rec_rc}" -ne 0
printf '%s\n' "${rec_clean_live}" > "${rec_origin}"; rec_rc=0
( kvm_clean_live_recover_pristine "${rec_origin}" "${rec_clean_live}" ) >/dev/null 2>&1 || rec_rc=$?
assert "recover: an origin naming the clean-live base itself is refused (non-zero)" test "${rec_rc}" -ne 0
printf '%s\n' "${rec_dir}/gone.qcow2" > "${rec_origin}"; rec_rc=0
( kvm_clean_live_recover_pristine "${rec_origin}" "${rec_clean_live}" ) >/dev/null 2>&1 || rec_rc=$?
assert "recover: an origin naming a VANISHED disk is not recoverable (non-zero)" test "${rec_rc}" -ne 0
## a DIRECTORY origin is refused -- a dir is not a disk image (the -f regular-file check).
mkdir --parents -- "${rec_dir}/adir"; printf '%s\n' "${rec_dir}/adir" > "${rec_origin}"; rec_rc=0
( kvm_clean_live_recover_pristine "${rec_origin}" "${rec_clean_live}" ) >/dev/null 2>&1 || rec_rc=$?
assert "recover: a DIRECTORY origin is refused (non-zero)" test "${rec_rc}" -ne 0
## a HARDLINK alias to the clean-live base is refused -- inode compare (-ef), not a string compare,
## so a second name for the same inode cannot slip the clean-live self-source past the guard.
ln -- "${rec_clean_live}" "${rec_dir}/alias.qcow2"
printf '%s\n' "${rec_dir}/alias.qcow2" > "${rec_origin}"; rec_rc=0
( kvm_clean_live_recover_pristine "${rec_origin}" "${rec_clean_live}" ) >/dev/null 2>&1 || rec_rc=$?
assert "recover: a HARDLINK alias to the clean-live base is refused (inode compare)" test "${rec_rc}" -ne 0
safe-rm --recursive --force -- "${rec_dir}"

## ================================================================================================
## 8c. crash-recovery via the durable origin: the domain is pinned at clean-live by a SIGKILLed bake
##     (on_exit never repointed it, so the in-memory kvm_base_path is lost), BUT the origin record
##     names the true pristine (still on disk). ensure MUST recover -- re-point to the recorded
##     pristine and re-bake -- instead of case 8's permanent wedge. Re-bake seeds from the RECORDED
##     pristine, and that pristine (the convert source) is preserved.
## ================================================================================================
true > "${RECORD}"
KVM_OVERLAY_DIR="${work}/pool-recover"
mkdir --parents -- "${KVM_OVERLAY_DIR}"
rcv_clean_live="$(readlink --canonicalize-missing -- "$(kvm_clean_live_path Whonix-Gateway)")"
true > "${rcv_clean_live}"                           ## the partial bake's clean-live file already exists
rcv_true="${work}/recover-true-pristine.qcow2"; true > "${rcv_true}"   ## the real pristine still on disk
printf '%s\n' "${rcv_true}" > "$(kvm_clean_live_origin Whonix-Gateway)"   ## durable origin from the pre-kill bake
kvm_disk_source_path() { printf '%s\n' "${rcv_clean_live}"; }   ## domain pinned at clean-live (post-SIGKILL)
rcv_rc=0
kvm_ensure_clean_live Whonix-Gateway warm || rcv_rc=$?
assert "crash-recovery: pinned-at-clean-live WITH a valid origin RECOVERS (re-bake, not a wedge)" \
   test "${rcv_rc}" -eq 0
assert "crash-recovery: re-baked SEEDING from the RECORDED pristine, not the clean-live self-source" \
   test "${kvm_base_path[Whonix-Gateway]}" = "$(readlink --canonicalize-missing -- "${rcv_true}")"
assert "crash-recovery: the re-bake ran (convert), not a short-circuit" has 'qemu-convert'
assert "crash-recovery: the recorded true pristine is preserved (convert source, never deleted)" \
   test -f "${rcv_true}"
kvm_disk_source_path() { printf '%s\n' "${PRISTINE}"; }   ## restore

## ================================================================================================
## 8d. running-domain safety: if the domain is NOT powered off when the base rebuild begins, ensure
##     MUST clean-poweroff FIRST -- never safe-rm + qemu-img convert a disk backing a LIVE qemu
##     (corruption, and the rm would not reclaim the still-open image). The pre-rebuild guard reads
##     vm_state; here domstate reports 'running'. Assert the poweroff is recorded BEFORE the convert.
## ================================================================================================
true > "${RECORD}"
KVM_OVERLAY_DIR="${work}/pool-running"
mkdir --parents -- "${KVM_OVERLAY_DIR}"
virsh_session() { case "$1" in start) rec 'virsh-start' ;; domstate) printf '%s\n' 'running' ;; *) rec "virsh:$1" ;; esac; }
run_rc=0
kvm_ensure_clean_live Whonix-Gateway warm || run_rc=$?
assert "running-domain: rebuild succeeds" test "${run_rc}" -eq 0
assert "running-domain: the clean poweroff ran before the destructive convert" before 'poweroff' 'qemu-convert'
## restore the normal shut-off stub so the later cases record no extra poweroff
virsh_session() { case "$1" in start) rec 'virsh-start' ;; domstate) printf '%s\n' 'shut off' ;; *) rec "virsh:$1" ;; esac; }

## ================================================================================================
## 9. Staleness (false-green oracle): marker + clean-live exist, but provisioning has REPOINTED the
##    domain at a NEW disk (a freshly placed pool volume for a new build). Reusing the stale base would
##    boot the OLD image and silently PASS a leaking new one. ensure MUST invalidate + re-bake from the
##    new disk, not short-circuit. OLD code short-circuited on the marker alone.
## ================================================================================================
true > "${RECORD}"
KVM_OVERLAY_DIR="${work}/pool-stale"
mkdir --parents -- "${KVM_OVERLAY_DIR}"
stale_clean_live="$(kvm_clean_live_path Whonix-Gateway)"
true > "${stale_clean_live}"; true > "$(kvm_clean_live_marker Whonix-Gateway)"   ## a prepared-but-stale base
new_pool="${work}/new-build-pool.qcow2"; true > "${new_pool}"
kvm_disk_source_path() { printf '%s\n' "${new_pool}"; }   ## provisioning repointed the domain at the new build
stale_rc=0
kvm_ensure_clean_live Whonix-Gateway warm || stale_rc=$?
assert "staleness: re-bake succeeds" test "${stale_rc}" -eq 0
assert "staleness: the marker is gone before the base is rebuilt" hasnt 'convert-under-marker'
assert "staleness: did NOT short-circuit on the stale marker -- the base was re-baked (convert ran)" has 'qemu-convert'
assert "staleness: re-baked SEEDING from the new pool volume, not the stale clean-live" \
   test "${kvm_base_path[Whonix-Gateway]}" = "$(readlink --canonicalize-missing -- "${new_pool}")"
kvm_disk_source_path() { printf '%s\n' "${PRISTINE}"; }   ## restore

## ================================================================================================
## 10. nullok fail-closed TIGHTENING: a COMMENTED-OUT nullok directive and the distinct nullok_secure
##     token must NOT satisfy the check -- only a LIVE `pam_unix.so nullok` option. The old `.*nullok`
##     regex wrongly passed both, green-lighting a build that actually dropped login nullok.
## ================================================================================================
nk_img="${work}/pristine.qcow2"
NULLOK_LINE='#auth [success=1 default=ignore] pam_unix.so nullok
auth [success=1 default=ignore] pam_unix.so nullok_secure try_first_pass'
nk_rc=0
( kvm_assert_nullok "${nk_img}" ) >/dev/null 2>&1 || nk_rc=$?
assert "nullok tighten: a commented nullok + a live nullok_secure is REFUSED (SETUP_RC)" \
   test "${nk_rc}" -eq "${SETUP_RC}"
## A '#' MID-LINE starts a PAM comment, so a nullok after it is commentary, not an option.
NULLOK_LINE='auth [success=1 default=ignore] pam_unix.so try_first_pass # nullok'
nk2_rc=0
( kvm_assert_nullok "${nk_img}" ) >/dev/null 2>&1 || nk2_rc=$?
assert "nullok tighten: a nullok after a MID-LINE '#' comment is REFUSED (SETUP_RC)" \
   test "${nk2_rc}" -eq "${SETUP_RC}"
NULLOK_LINE='auth [success=1 default=ignore] pam_unix.so nullok try_first_pass'   ## restore default

## ================================================================================================
## 11. Dirty-overlay seed: no marker, but the domain points at a LEFTOVER disposable overlay (a prior
##     run SIGKILLed before on_exit cleaned up). ensure MUST seed the clean-live base from the overlay's
##     BACKING (the real base), never flatten the dirty half-written overlay into the frozen base.
##     (Overrides kvm_overlay_backing; case 12 re-overrides it next.)
## ================================================================================================
true > "${RECORD}"
KVM_OVERLAY_DIR="${work}/pool-dirty"
mkdir --parents -- "${KVM_OVERLAY_DIR}"
dirty_overlay="$(readlink --canonicalize-missing -- "$(kvm_overlay_path Whonix-Gateway)")"
true > "${dirty_overlay}"
dirty_backing="${work}/dirty-backing-pool.qcow2"; true > "${dirty_backing}"
kvm_disk_source_path() { printf '%s\n' "${dirty_overlay}"; }   ## domain pinned at the leftover overlay
kvm_overlay_backing() { printf '%s\n' "${dirty_backing}"; }    ## its backing = the real base
dirty_rc=0
kvm_ensure_clean_live Whonix-Gateway warm || dirty_rc=$?
assert "dirty-overlay: bake succeeds" test "${dirty_rc}" -eq 0
assert "dirty-overlay: seeded from the overlay BACKING, never the dirty overlay itself" \
   test "${kvm_base_path[Whonix-Gateway]}" = "$(readlink --canonicalize-missing -- "${dirty_backing}")"

## ================================================================================================
## 12. Provenance invalidation FAILS CLOSED at the prepared base (never a wedge, never a silent reuse):
##     a marker from an OLDER bake (a DIFFERENT script sha) while the domain still points at the prepared
##     base -- via a live overlay backing it (a), or DIRECTLY (b) -- must NOT be reused (staleness alone
##     WOULD reuse) AND must NOT delete the base. No durable origin is recorded in THIS scenario (contrast
##     case 8c), so there is no recoverable pristine when pinned at the base: it dies SETUP with the base
##     intact; a re-import (re-provision) or a recorded origin is what re-bakes. Deleting the base here
##     would brick the exact tool-redeploy steady state the stamp targets.
## ================================================================================================
prov_stale='sha-from-an-older-buggy-bake'
## (a) domain pinned at a live overlay whose REAL backing is the clean-live base.
true > "${RECORD}"
KVM_OVERLAY_DIR="${work}/pool-prov-a"
mkdir --parents -- "${KVM_OVERLAY_DIR}"
prova_clean_live="$(readlink --canonicalize-missing -- "$(kvm_clean_live_path Whonix-Gateway)")"
prova_marker="$(kvm_clean_live_marker Whonix-Gateway)"
prova_overlay="$(readlink --canonicalize-missing -- "$(kvm_overlay_path Whonix-Gateway)")"
true > "${prova_clean_live}"; true > "${prova_overlay}"
printf '%s\n' "${prov_stale}" > "${prova_marker}"
kvm_disk_source_path() { printf '%s\n' "${prova_overlay}"; }     ## at the base's overlay (staleness would REUSE)
kvm_overlay_backing() { printf '%s\n' "${prova_clean_live}"; }   ## its REAL backing = the clean-live base
prova_rc=0
( kvm_ensure_clean_live Whonix-Gateway warm ) >/dev/null 2>&1 || prova_rc=$?
assert "provenance: stale marker at the base's overlay is NOT reused -- fails closed (SETUP_RC)" \
   test "${prova_rc}" -eq "${SETUP_RC}"
assert "provenance: fail-closed does NOT delete the base (overlay backing it; re-import recovers)" \
   test -f "${prova_clean_live}"
assert "provenance: no re-bake from a non-resolvable pristine (no convert)" hasnt 'qemu-convert'
## (b) domain pinned DIRECTLY at the clean-live base.
true > "${RECORD}"
KVM_OVERLAY_DIR="${work}/pool-prov-b"
mkdir --parents -- "${KVM_OVERLAY_DIR}"
provb_clean_live="$(readlink --canonicalize-missing -- "$(kvm_clean_live_path Whonix-Gateway)")"
provb_marker="$(kvm_clean_live_marker Whonix-Gateway)"
true > "${provb_clean_live}"
printf '%s\n' "${prov_stale}" > "${provb_marker}"
kvm_disk_source_path() { printf '%s\n' "${provb_clean_live}"; }   ## pinned DIRECTLY at the base
provb_rc=0
( kvm_ensure_clean_live Whonix-Gateway warm ) >/dev/null 2>&1 || provb_rc=$?
assert "provenance: stale marker at the base directly is NOT reused -- fails closed (SETUP_RC)" \
   test "${provb_rc}" -eq "${SETUP_RC}"
assert "provenance: fail-closed does NOT delete the base (pinned directly; re-import recovers)" \
   test -f "${provb_clean_live}"
kvm_disk_source_path() { printf '%s\n' "${PRISTINE}"; }   ## restore

## ================================================================================================
## 13. Canonicalization: a SYMLINK component in KVM_OVERLAY_DIR must not make the idempotent compare
##     mis-fire. clean_live is canonicalized to the SAME form as the domain's (canonical) disk path, so a
##     prepared base is REUSED, not deleted + re-baked (which on the raw-string compare also wedged).
## ================================================================================================
true > "${RECORD}"
canon_real="${work}/canon-real"
mkdir --parents -- "${canon_real}"
ln --symbolic --force --no-dereference -- "${canon_real}" "${work}/canon-link"
KVM_OVERLAY_DIR="${work}/canon-link"                       ## a SYMLINKED overlay dir
canon_clean_live="$(readlink --canonicalize-missing -- "$(kvm_clean_live_path Whonix-Gateway)")"   ## CANONICAL
true > "${canon_clean_live}"
printf '%s\n' "$(sha256sum -- "${tool}" | cut -d' ' -f1):sysmaint" > "$(kvm_clean_live_marker Whonix-Gateway)"   ## current provenance
## steady state: the domain is defined at the CANONICAL clean-live path (what on_exit stores).
kvm_disk_source_path() { printf '%s\n' "${canon_clean_live}"; }
canon_rc=0
kvm_ensure_clean_live Whonix-Gateway warm || canon_rc=$?
assert "canonicalize: reuse succeeds despite the symlinked KVM_OVERLAY_DIR" test "${canon_rc}" -eq 0
assert "canonicalize: the prepared base is REUSED, not deleted + re-baked (RECORD empty)" test ! -s "${RECORD}"
assert "canonicalize: the clean-live base is NOT deleted" test -f "${canon_clean_live}"
## The same GUI-baked base must not serve a CLI run: root for 'user' is already enabled in it.
mode='functional'
interface='cli'
canon_rc=0
( kvm_ensure_clean_live Whonix-Gateway warm ) >/dev/null 2>&1 || canon_rc=$?
assert "cross-interface: a GUI-baked base is NOT reused by a CLI run -- fails closed (SETUP_RC)" \
   test "${canon_rc}" -eq "${SETUP_RC}"
interface='gui'
mode='leak'
canon_rc=0
( kvm_ensure_clean_live Whonix-Gateway warm ) >/dev/null 2>&1 || canon_rc=$?
assert "cross-interface: the refused CLI run leaves the base usable for a GUI run" test "${canon_rc}" -eq 0
kvm_disk_source_path() { printf '%s\n' "${PRISTINE}"; }    ## restore

## ================================================================================================
## 14. kvm_overlay_backing FAILS (non-zero) on a backing-LESS image, so every caller's `|| die` fires.
##     The sed|head pipe alone exits 0 on no match -> empty -> the caller runs readlink on '' (exit 1 ->
##     a FAIL verdict for what is actually a provisioning SETUP failure).
## ================================================================================================
eval "${real_kvm_overlay_backing}"   ## restore the REAL function (cases 11/12 overrode it)
qemu_info_json() { case "$1" in info) printf '%s\n' "${OVERLAY_INFO_JSON}" ;; *) return 0 ;; esac; }
saved_qemu_img="${QEMU_IMG}"
QEMU_IMG='qemu_info_json'
OVERLAY_INFO_JSON='{ "format": "qcow2" }'                  ## NO full-backing-filename
ob_rc=0
kvm_overlay_backing /some/overlay.qcow2 >/dev/null 2>&1 || ob_rc=$?
assert "overlay_backing: a backing-LESS image returns NON-ZERO (the caller's || die fires)" test "${ob_rc}" -ne 0
OVERLAY_INFO_JSON='{ "full-backing-filename": "/pool/base.qcow2" }'
assert "overlay_backing: a backed image returns its backing path (rc 0)" \
   test "$(kvm_overlay_backing /some/overlay.qcow2)" = '/pool/base.qcow2'
QEMU_IMG="${saved_qemu_img}"

## ================================================================================================
## 15. serial-console bake SURFACES virt-customize's stderr on failure instead of swallowing it.
##     The real root cause (supermin cannot read a 0700 /boot or /lib/modules as the non-root user)
##     was hidden by `>/dev/null 2>&1`, turning a one-line fix into a diagnostic round. A re-added
##     swallow must FAIL this (canary: the stub's stderr marker is absent from the surfaced failure).
## ================================================================================================
vc_stderr_fail() {
   printf '%s\n' 'VCUSTOMIZE_STDERR_CANARY supermin Sys_error /boot Permission denied' >&2
   return 1
}
grep_has() { grep --quiet --fixed-strings -- "$1" <<< "$2"; }
bake_rc=0
bake_out="$( ( VIRT_CUSTOMIZE='vc_stderr_fail' kvm_bake_serial_console "${work}/fake-bake.qcow2" ) 2>&1 )" || bake_rc=$?
assert "serial bake: virt-customize stderr is SURFACED on failure (not swallowed to /dev/null)" \
   grep_has 'VCUSTOMIZE_STDERR_CANARY' "${bake_out}"
assert "serial bake: a failed serial bake still dies SETUP_RC" test "${bake_rc}" -eq "${SETUP_RC}"

## ================================================================================================
## 16. The CLI edition has no sysmaint boot entry or account: its bake must stay in the user session.
## ================================================================================================
true > "${RECORD}"
KVM_OVERLAY_DIR="${work}/pool-cli"
mkdir --parents -- "${KVM_OVERLAY_DIR}"
mode='functional'
interface='cli'
kvm_ensure_clean_live Whonix-Workstation nowarm
assert "cli bake: no sysmaint boot entry is requested" hasnt 'sysmaint-select'
assert "cli bake: waits for the user session" has 'wait-guestctl:user'
assert "cli bake: nothing runs as sysmaint" hasnt 'exec:sysmaint'
assert "cli bake: prepared marker written" test -f "$(kvm_clean_live_marker Whonix-Workstation)"
interface='gui'
mode='leak'

printf '%s\n' "clean_live_prep_test.sh: ${pass} pass, ${fail} fail"
[ "${fail}" -eq 0 ]
