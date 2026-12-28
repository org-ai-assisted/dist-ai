#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Pins dm-whonix-pair's VBOX clean-live snapshot bake (vbox_ensure_clean_live), the vbox parallel
## of kvm_ensure_clean_live. The live bake BOOTS a guest (sysmaint, dev-root) and runs only where
## AMD-V is available; this suite stubs the external seams (VBoxManage, the sysmaint-select /
## guestcontrol / poweroff / disk-path helpers, the guest-exec channel) and asserts the
## ORCHESTRATION a no-VM unit test CAN pin:
##   - bake-step ORDER (snapshot absent): power off -> sysmaint select -> boot -> wait sysmaint ->
##     dev-root force -> clean power off -> snapshot take (stamped with this script's provenance).
##   - IDEMPOTENCY: a clean-live snapshot whose description == this script's provenance short-
##     circuits the whole bake (no boot, no take, no delete).
##   - STALE provenance (a snapshot baked by a different tool version): deleted, then re-baked --
##     a leak oracle must never restore a base baked by a buggy version.
## Sources the REAL script define-only (the BASH_SOURCE==$0 guard); no VM, no root.

## style-ok: R-003 -- 3-space indent to match the existing dm-whonix-pair-tests siblings.
## every stub below is reached indirectly (the sourced tool, or a "${VBOXMANAGE}" /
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
## check LABEL CMD... -- runs the predicate directly (no printf true/false subshell), mirroring
## clean_live_prep_test.sh.
check() {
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
is_true() { [ "$1" = 'true' ]; }

## --- recording stubs for the external seams -------------------------------------------------------
work="$(mktemp --directory)"
cleanup() { safe-rm --recursive --force -- "${work}" 2>/dev/null || true; }
trap cleanup EXIT
RECORD="${work}/record"
true > "${RECORD}"
rec() { printf '%s\n' "$1" >> "${RECORD}"; }

## This script's provenance -- what vbox_ensure_clean_live stamps the snapshot description with and
## re-reads to decide idempotency (BASH_SOURCE[0] inside the function is the tool file, not us).
PROV_SHA="$(sha256sum -- "${tool}" | cut -d' ' -f1)"
## vbox_ensure_clean_live folds ${mode} into the provenance (the baked WS boot role is mode-dependent)
## and the session of the bake, so the stamp is "<sha>:<mode>:<role>". Cases 1-5 run with the sourced default mode=leak; case 6/7 flip it.
PROV="${PROV_SHA}:leak:sysmaint"

## Controllable `snapshot <dom> list --machinereadable` output (empty = no snapshot).
SNAPLIST=""

## VBoxManage seam: record the mutating ops; answer `snapshot ... list` from SNAPLIST.
stub_vboxmanage() {
   case "$1" in
      snapshot)
         ## argv: snapshot <dom> <sub> [name] [--description <desc>]
         case "$3" in
            list)
               printf '%s\n' "${SNAPLIST}"
               ;;
            delete)
               rec "snap-delete:$4"
               ;;
            take)
               ## snapshot <dom> take <name> --description <desc>
               rec "snap-take:$4:desc=$6"
               ;;
            restore)
               rec "snap-restore:$4"
               ## Restoring the offline clean-live leaves the VM powered off.
               VMSTATE='poweroff'
               ;;
            *)
               rec "snap:$3"
               ;;
         esac
         ;;
      controlvm)
         rec "controlvm:$2:$3"
         ## Model VBox: `controlvm poweroff` needs a RUNNING session; it does NOT clear a
         ## saved/aborted-saved VM (only discardstate does), so only running -> poweroff here.
         if [ "$3" = poweroff ] && [ "${VMSTATE}" = running ]; then VMSTATE='poweroff'; fi
         ;;
      discardstate)
         rec "discardstate:$2"
         ## saved/aborted-saved -> poweroff (what lets wait_vm_off settle).
         VMSTATE='poweroff'
         ;;
      unregistervm)
         rec "unregistervm:$2"
         ;;
      startvm)
         rec "startvm:$2"
         ;;
      *)
         rec "vbox:$*"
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
      *)
         rec "exec:${role}:other"
         ;;
   esac
}

VBOXMANAGE='stub_vboxmanage'
VBOX_EXEC_LOCAL='stub_vbox_exec'

## The orchestration helpers vbox_ensure_clean_live calls -- record + succeed.
installed_disk_path() { printf '%s\n' "${work}/disk.vmdk"; }
select_installed_sysmaint_offline() { rec "sysmaint-select:$3"; }
wait_vm_off() { rec "wait-off:$1"; }
wait_guestcontrol_ready() { rec "wait-guestctl:$1"; }
clean_poweroff() { rec "clean-poweroff"; }

## Globals a real run sets; vbox_ensure_clean_live keys its started-flag + the gw/ws branch on them.
gw='Whonix-Gateway-LXQt'
ws='Whonix-Workstation-LXQt'
gw_started='false'
ws_started='false'
## This suite exercises the VBOX lane.
target='virtualbox'
## Modeled VM power state (stub_vboxmanage transitions it; the gated wait_vm_off in case 8 reads it).
## Default poweroff: cases 1-7 import/leave the VM off, so the simple wait_vm_off stub always settles.
VMSTATE='poweroff'

## --- helpers over the record ----------------------------------------------------------------------
line_of() { grep --line-number --max-count=1 --fixed-strings -- "$1" "${RECORD}" 2>/dev/null | cut -d: -f1; }
before()  { local a b; a="$(line_of "$1")"; b="$(line_of "$2")"; [ -n "${a}" ] && [ -n "${b}" ] && [ "${a}" -lt "${b}" ]; }
has()     { grep --quiet --fixed-strings -- "$1" "${RECORD}"; }
hasnt()   { ! grep --quiet --fixed-strings -- "$1" "${RECORD}"; }
count()        { grep --count --fixed-strings -- "$1" "${RECORD}" || true; }
last_line_of() { grep --line-number --fixed-strings -- "$1" "${RECORD}" | tail -1 | cut -d: -f1; }
## The LEAK WS bakes a SECOND sysmaint-select (next_entry=persistent-sysmaint) into the flat base
## AFTER the clean power off and BEFORE the snapshot take, so the restored snapshot boots sysmaint
## with no per-run offline select on the unreadable diff child.
ws_presnap_select() {
   local sel pow take
   sel="$(last_line_of 'sysmaint-select:vmdk')"
   pow="$(line_of 'clean-poweroff')"
   take="$(line_of 'snap-take')"
   [ -n "${sel}" ] && [ -n "${pow}" ] && [ -n "${take}" ] && [ "${sel}" -gt "${pow}" ] && [ "${sel}" -lt "${take}" ]
}

## ================================================================================================
## 1. Snapshot ABSENT -> full bake, correct step ORDER, provenance-stamped take.
## ================================================================================================
SNAPLIST=""
gw_started='false'
true > "${RECORD}"
vbox_ensure_clean_live "${gw}"

check "absent: powers off before the bake boot" before 'wait-off' 'startvm'
check "absent: selects sysmaint offline before boot" before 'sysmaint-select:vmdk' 'startvm'
check "absent: boots then waits for guestcontrol as sysmaint" before "startvm:${gw}" 'wait-guestctl:sysmaint'
check "absent: runs dev-root as sysmaint" has 'exec:sysmaint:dev-root'
check "absent: dev-root runs before the clean power off" before 'exec:sysmaint:dev-root' 'clean-poweroff'
check "absent: clean power off before the snapshot take" before 'clean-poweroff' 'snap-take'
check "absent: takes the clean-live snapshot stamped with this tool's provenance" \
   has "snap-take:clean-live:desc=${PROV}"
check "absent: does NOT delete a snapshot (none existed)" hasnt 'snap-delete'
check "absent: marks the GW started (so a later die powers it off via on_exit)" \
   is_true "${gw_started}"
check "absent(gw): no pre-snapshot sysmaint-select baked (count == 1; the GW defaults to user)" \
   [ "$(count 'sysmaint-select:vmdk')" = 1 ]

## ================================================================================================
## 2. Snapshot PRESENT, provenance MATCH -> no-op (idempotent).
## ================================================================================================
SNAPLIST="$(printf '%s\n' 'CurrentSnapshotName="clean-live"' 'SnapshotName="clean-live"' "SnapshotDescription=\"${PROV}\"")"
gw_started='false'
true > "${RECORD}"
vbox_ensure_clean_live "${gw}"

check "match: no boot (bake short-circuited)" hasnt 'startvm'
check "match: no snapshot take" hasnt 'snap-take'
check "match: no snapshot delete" hasnt 'snap-delete'
check "match: no dev-root" hasnt 'exec:sysmaint:dev-root'

## ================================================================================================
## 3. Snapshot PRESENT, STALE provenance -> delete + re-bake (never silently reuse).
## ================================================================================================
SNAPLIST="$(printf '%s\n' 'SnapshotName="clean-live"' 'SnapshotDescription="0000000000000000000000000000000000000000000000000000000000000000"')"
gw_started='false'
true > "${RECORD}"
vbox_ensure_clean_live "${gw}"

check "stale: deletes the stale snapshot" has 'snap-delete:clean-live'
check "stale: RESTORES the pristine snapshot before deleting (re-bake not from dirty Current State)" \
   before 'snap-restore:clean-live' 'snap-delete:clean-live'
check "stale: deletes BEFORE re-taking" before 'snap-delete' 'snap-take'
check "stale: re-bakes (boots + dev-root)" has 'exec:sysmaint:dev-root'
check "stale: re-takes stamped with the CURRENT provenance" \
   has "snap-take:clean-live:desc=${PROV}"

## ================================================================================================
## 4. The WS bakes the same way + marks ws_started (per-VM started flag).
## ================================================================================================
SNAPLIST=""
ws_started='false'
true > "${RECORD}"
vbox_ensure_clean_live "${ws}"

check "ws: takes the clean-live snapshot" has "snap-take:clean-live:desc=${PROV}"
check "ws: marks the WS started" is_true "${ws_started}"
check "ws(leak): bakes a SECOND sysmaint-select into the snapshot (count == 2)" \
   [ "$(count 'sysmaint-select:vmdk')" = 2 ]
check "ws(leak): the pre-snapshot sysmaint-select runs after the clean power off, before the take" \
   ws_presnap_select

## ================================================================================================
## 5. A bake-time sysmaint-select provisioning failure must REMAP to SETUP_RC (INCONCLUSIVE), never
##    leak through as the raw FAIL_RC -- a provisioning failure is not an anonymity leak, and
##    image_test_verdict_from_rc maps any non-0/non-2 rc to FAIL. Canary: the pre-fix UNWRAPPED
##    call let select_installed_sysmaint_offline's internal die FAIL_RC exit 5 straight out.
## ================================================================================================
SNAPLIST=""
gw_started='false'
true > "${RECORD}"
## Fail the offline sysmaint-select the way select_installed_mode_offline does (die FAIL_RC).
select_installed_sysmaint_offline() { die "${FAIL_RC}" "stub: boot-mode action absent"; }
rc=0
( vbox_ensure_clean_live "${gw}" ) >/dev/null 2>&1 || rc=$?
check "sysmaint-select failure remaps to SETUP_RC (not a false leak FAIL)" [ "${rc}" = "${SETUP_RC}" ]
## Restore the succeeding stub (harmless for the final summary, but keep the seam consistent).
select_installed_sysmaint_offline() { rec "sysmaint-select:$3"; }

## ================================================================================================
## 6. The WS under mode=functional (the inst lane boots USER first) must NOT bake sysmaint-default --
##    only the leak WS does. Guards the mode gate: a dom==ws-only gate would wrongly bake here and
##    break boot_workstation_user.
## ================================================================================================
SNAPLIST=""
ws_started='false'
mode='functional'
true > "${RECORD}"
vbox_ensure_clean_live "${ws}"
check "ws(functional): no sysmaint pre-select baked (count == 1; the inst lane boots user)" \
   [ "$(count 'sysmaint-select:vmdk')" = 1 ]
check "ws(functional): snapshot stamped with the functional-mode provenance" \
   has "snap-take:clean-live:desc=${PROV_SHA}:functional:sysmaint"

## ================================================================================================
## 6b. The CLI edition has no sysmaint boot entry or account: its bake must stay in the user session.
## ================================================================================================
interface='cli'
for dom in "${gw}" "${ws}"; do
   true > "${RECORD}"
   vbox_ensure_clean_live "${dom}"
   check "cli ${dom}: no sysmaint boot entry is requested" hasnt 'sysmaint-select'
   check "cli ${dom}: waits for the user session" has 'wait-guestctl:user'
   check "cli ${dom}: confirms root as user, without dev-root" has 'exec:user:other'
   check "cli ${dom}: nothing runs as sysmaint" hasnt 'exec:sysmaint'
   check "cli ${dom}: takes the snapshot" has 'snap-take:clean-live'
done
interface='gui'
mode='leak'

## ================================================================================================
## 7. CROSS-MODE REUSE GUARD -- a LEAK-baked clean-live must NOT be silently reused by a FUNCTIONAL
##    run on the SAME pair: the baked WS boot role is mode-dependent, so reuse would boot the wrong
##    role and hang into a SETUP timeout. mode is folded into the provenance, so the functional run
##    sees a mismatch and re-bakes. Canary: capture the desc LEAK actually stamped under THIS code,
##    feed it back as the present snapshot, switch to functional, require a delete. Without mode in
##    the provenance the two descs are byte-identical -> the snapshot is reused (no delete).
## ================================================================================================
SNAPLIST=""
ws_started='false'
mode='leak'
true > "${RECORD}"
vbox_ensure_clean_live "${ws}"
leak_desc="$(grep --only-matching --max-count=1 --extended-regexp 'snap-take:clean-live:desc=.*' "${RECORD}" | sed 's/^snap-take:clean-live:desc=//')"
check "cross-mode: leak stamped a non-empty provenance desc" [ -n "${leak_desc}" ]
## Present that leak-baked snapshot to a functional run on the same pair.
SNAPLIST="$(printf '%s\n' 'SnapshotName="clean-live"' "SnapshotDescription=\"${leak_desc}\"")"
ws_started='false'
mode='functional'
true > "${RECORD}"
vbox_ensure_clean_live "${ws}"
check "cross-mode: a leak-baked snapshot is DELETED by a functional run (not reused into the wrong role)" \
   has 'snap-delete:clean-live'

## 7b. The same for the edition: a GUI bake enabled root for 'user', so a CLI run on it could not fail.
SNAPLIST=""
true > "${RECORD}"
vbox_ensure_clean_live "${ws}"
gui_desc="$(grep --only-matching --max-count=1 --extended-regexp 'snap-take:clean-live:desc=.*' "${RECORD}" | sed 's/^snap-take:clean-live:desc=//')"
check "cross-interface: the GUI run stamped a non-empty provenance desc" [ -n "${gui_desc}" ]
SNAPLIST="$(printf '%s\n' 'SnapshotName="clean-live"' "SnapshotDescription=\"${gui_desc}\"")"
interface='cli'
true > "${RECORD}"
rc=0
( vbox_ensure_clean_live "${ws}" ) >/dev/null 2>&1 || rc=$?
check "cross-interface: a CLI run refuses a GUI-baked pair (SETUP_RC)" [ "${rc}" = "${SETUP_RC}" ]
check "cross-interface: it does not re-bake from the GUI snapshot" hasnt 'snap-take'
## A CLI bake of another tool version has no such root in it, so it is re-baked as usual.
SNAPLIST="$(printf '%s\n' 'SnapshotName="clean-live"' 'SnapshotDescription="0000:functional:user"')"
true > "${RECORD}"
vbox_ensure_clean_live "${ws}"
check "cross-interface: a stale CLI bake is re-baked by a CLI run" before 'snap-delete:clean-live' 'snap-take:clean-live'
interface='gui'
mode='leak'

## ================================================================================================
## 8. SAVED / ABORTED-SAVED stale VM -> discardstate must run BEFORE the off-wait, else the re-bake
##    wedges. `controlvm poweroff` needs a running session and cannot clear a saved VM, and wait_vm_off
##    accepts only poweroff/aborted, so without the pre-wait discardstate it dies SETUP_RC on every
##    retry (reachable: a stale ONLINE snapshot, a run interrupted between restore and discardstate,
##    or a savestate). Canary: the pre-fix code (no pre-wait discardstate) leaves VMSTATE=saved, so the
##    gated wait_vm_off below fails and vbox_ensure_clean_live dies SETUP_RC (rc != 0).
## ================================================================================================
SNAPLIST="$(printf '%s\n' 'SnapshotName="clean-live"' 'SnapshotDescription="0000000000000000000000000000000000000000000000000000000000000000"')"
gw_started='false'
mode='leak'
VMSTATE='saved'
true > "${RECORD}"
## Gated off-wait: settles only once something (discardstate / restore) took the VM to poweroff.
wait_vm_off() { [ "${VMSTATE}" = 'poweroff' ] || return 1; rec "wait-off:$1"; }
rc=0
( vbox_ensure_clean_live "${gw}" ) >/dev/null 2>&1 || rc=$?
check "saved-state stale VM re-bakes without wedging (rc 0, not a SETUP wedge)" [ "${rc}" = 0 ]
check "saved-state: discardstate precedes the off-wait (clears saved -> poweroff first)" \
   before 'discardstate:' 'wait-off'
## Restore the unconditional off-wait stub + default power state (defensive; this is the last case).
wait_vm_off() { rec "wait-off:$1"; }
VMSTATE='poweroff'

printf '%s\n' "" "$(basename -- "$0"): ${pass} pass, ${fail} fail"
[ "${fail}" -eq 0 ] || exit 1
exit 0
