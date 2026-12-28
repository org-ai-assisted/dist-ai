#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Pins dm-whonix-pair's KVM leak-lane backend CONSTRUCTION (no VM, no root, no network): source
## the REAL script define-only, stub virsh / qemu-img / dm-shared-apt-repo / the guest-exec seam /
## select_installed_sysmaint_offline, and drive each kvm arm asserting the delegated commands and
## the libvirt-domain XML it defines. The REAL kvm-dom-leak-edit.py transform runs (not stubbed),
## so the asserted define XML is the actual transform output. The live boot/capture is Phase 4.
##
## Covered:
##   - vm_poweroff kvm -> virsh destroy (not VBoxManage).
##   - restore_fresh kvm -> qemu-img create -b <base> overlay, then a define swapping the disk to
##     the overlay (file source); no VBoxManage. The pristine base is captured.
##   - boot_gateway kvm -> the two-boot pin dance: boot 1 defines link=down + NO filter-dump, boot
##     2 defines link=up + the filter-dump qemu:commandline (netdev hostua-extnic, alias ua-extnic,
##     the pcap path); virsh start twice; the guard pin rides the exec seam.
##   - boot_workstation_sysmaint kvm -> dm-shared-apt-repo --target kvm attach with the battery dir
##     as the share source, and select_installed_sysmaint_offline(overlay, '', qcow2, base).
##   - on_exit kvm -> virsh destroy (not sharedfolder remove); disks restored to the base.
##   - story_pair_defined kvm -> virsh facts, not VBoxManage.
##   - FUNCTIONAL arms: boot_gateway_functional (single boot, link up, NO filter-dump, warm clean-
##     live), boot_workstation_user (user boot, NO sysmaint select; --local-repo -> kvm 9p attach),
##     ws_func_reboot_sysmaint (clean-poweroff + sysmaint offline select on the overlay + restart).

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

work="$(mktemp -d -t dmwp-kvm.XXXXXX)"
# shellcheck disable=SC2317  ## runs via the EXIT trap
cleanup() {
   ## Capture rc + tolerate a cleanup failure + restore rc: a non-zero safe-rm as the trap's LAST
   ## command would clobber a passing run under errexit (never a safe-rm||rm fallback).
   local rc=$?
   safe-rm --recursive --force -- "${work}" || true
   return "${rc}"
}
trap cleanup EXIT

## Stub bin dir on PATH: virsh, qemu-img, dm-shared-apt-repo, the guest-exec seam.
stub="${work}/bin"
mkdir -p -- "${stub}"
virsh_log="${work}/virsh.log"
defines="${work}/defines.xml"
qemu_log="${work}/qemu-img.log"
vbox_log="${work}/vbox.log"
share_log="${work}/share.log"
true > "${virsh_log}"; true > "${defines}"; true > "${qemu_log}"; true > "${share_log}"

## virsh stub: records the subcommand, emits realistic output per verb, and SAVES every `define`
## stdin (the transformed domain XML) so the construction is assertable.
cat > "${stub}/virsh" <<STUB
#!/bin/bash
## Drop the leading --connect <uri> that virsh_session always passes.
[ "\$1" = '--connect' ] && shift 2
printf '%s\n' "\$*" >> "${virsh_log}"
sub="\$1"; shift
case "\${sub}" in
   domstate) printf '%s\n' "\${STUB_DOMSTATE-shut off}" ;;
   dumpxml)
      ## A realistic domain: a pool-volume disk + the external type=user/passt NIC + the internal
      ## type=udp NIC. The volume name follows the domain so vol-path echoes a per-domain base.
      [ "\$1" = '--inactive' ] && shift   ## persistent-config edits pass --inactive
      dom="\$1"
      ## Only the Workstation carries the 9p battery 'shared' fsdev (attached for the battery);
      ## the teardown detach must strip it from the WS persistent config.
      case "\${dom}" in
         *Workstation*) vol='Whonix-Workstation.qcow2'; fs="<filesystem type='mount' accessmode='mapped'><source dir='\${STUB_FS_SOURCE-/battery}'/><target dir='shared'/></filesystem>" ;;
         *) vol='Whonix-Gateway.qcow2'; fs='' ;;
      esac
      cat <<XML
<domain type='kvm'>
  <name>\${dom}</name>
  <devices>
    <disk type='volume' device='disk'>
      <driver name='qemu' type='qcow2'/>
      <source pool='default' volume='\${vol}'/>
      <backingStore/>
      <target dev='vda' bus='virtio'/>
    </disk>
    <interface type='\${STUB_EXT_IFACE_TYPE-user}'>
      <backend type='passt'/>
      <model type='virtio'/>
    </interface>
    <interface type='udp'>
      <source address='127.0.0.1' port='5577'><local address='127.0.0.1' port='6688'/></source>
      <model type='virtio'/>
    </interface>
    \${fs}
  </devices>
</domain>
XML
      ;;
   vol-path) printf '%s\n' "/pool/\$3" ;;   ## args: --pool <pool> <vol>
   define)   cat -- /dev/stdin >> "${defines}"; printf '\n--DEFINE--\n' >> "${defines}" ;;
   start|destroy|shutdown) : ;;
   dominfo)  printf '%s\n' 'State:          shut off' 'CPU(s):         2' ;;
   domblklist) printf '%s\n' ' Target   Source' '--------------' ' vda      /pool/base.qcow2' ;;
   *) : ;;
esac
exit 0
STUB
chmod +x "${stub}/virsh"

## qemu-img stub: record create; emit a backing for `info` (the crash-recovery path).
cat > "${stub}/qemu-img" <<STUB
#!/bin/bash
printf '%s\n' "\$*" >> "${qemu_log}"
if [ "\$1" = 'info' ]; then printf '%s\n' '{ "full-backing-filename": "/pool/base.qcow2" }'; fi
exit 0
STUB
chmod +x "${stub}/qemu-img"

## dm-shared-apt-repo stub: record argv + the LOCAL_APT_REPOSITORY_BASE env the attach is steered by.
cat > "${stub}/dm-shared-apt-repo" <<STUB
#!/bin/bash
printf 'argv=%s base=%s\n' "\$*" "\${LOCAL_APT_REPOSITORY_BASE:-<unset>}" >> "${share_log}"
exit 0
STUB
chmod +x "${stub}/dm-shared-apt-repo"

## Guest-exec seam stub (bound to kvm-exec-local by resolve_backend): always succeeds, so
## wait_guestcontrol_ready + gw_pin_guards complete without a VM.
cat > "${stub}/kvm-exec-local" <<'STUB'
#!/bin/bash
exit 0
STUB
chmod +x "${stub}/kvm-exec-local"

## VBoxManage recorder: the kvm arms must NEVER shell VBoxManage. Record any call so a stray one is
## CAUGHT -- grepping only the virsh/qemu/define logs would pass VACUOUSLY, since a VBoxManage call
## lands in none of them. The kvm path must leave this log empty.
cat > "${stub}/VBoxManage" <<STUB
#!/bin/bash
printf '%s\n' "\$*" >> "${vbox_log}"
STUB
chmod +x "${stub}/VBoxManage"

export PATH="${stub}:${PATH}"

## Source the real script define-only (EOF guard). Set the backend + seams BEFORE calling the arms.
# shellcheck source=../../bin/dm-whonix-pair
source "${tool}"

target='kvm'
VIRSH='virsh'
QEMU_IMG='qemu-img'
DM_SHARED_APT_REPO='dm-shared-apt-repo'
## Bind VBOXMANAGE to the recorder stub so a stray kvm-arm VBoxManage call is recorded, not silently
## shelled to a real (or absent) binary that no log would catch.
VBOXMANAGE="${stub}/VBoxManage"
## The virsh stub reads STUB_DOMSTATE from its environment (a child process), so export it. Default
## 'shut off' (== the stub's own fallback) so every case sees a stopped domain unless it overrides.
export STUB_DOMSTATE='shut off'
## The external NIC type the stub dumpxml emits (default 'user'/passt). A non-user value lets a test
## exercise the "no external interface" path (the helper's --link/--extnic-alias then SystemExit).
export STUB_EXT_IFACE_TYPE='user'
## Deterministic, writable overlay dir (qemu-img is stubbed, so nothing is actually created).
KVM_OVERLAY_DIR="${work}/images"
mkdir -p -- "${KVM_OVERLAY_DIR}"
share_dir="${work}/battery-share"
mkdir -p -- "${share_dir}"
## The WS stub dumpxml emits the 'shared' fsdev with this source (defaults to /battery). Point it at
## share_dir so the teardown's source-identity detach (source == share_dir) matches our own attach.
export STUB_FS_SOURCE="${share_dir}"
resolve_backend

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
contains() { grep --quiet --fixed-strings -- "$2" "$1"; }
absent()   { ! grep --quiet --fixed-strings -- "$2" "$1"; }
## The virsh define stub appends a '--DEFINE--' marker after each define; emit the LAST define's XML.
## An ABSENCE check against the whole accumulated file is defeated by an earlier (restore) define
## that legitimately still carries the 'shared' fs, so isolate the final define to test it honestly.
last_define() { awk 'BEGIN { RS = "\n--DEFINE--\n" } NF { last = $0 } END { printf "%s", last }' "$1"; }

gw_overlay="$(kvm_overlay_path "${gw}")"
ws_overlay="$(kvm_overlay_path "${ws}")"

## 0. resolve_backend CREATES an absent KVM_OVERLAY_DIR. It is the qemu:///session default image
## pool -- absent until a volume is created, so a fresh session user hits it empty and the first
## clean-live origin-record write died SETUP. resolve_backend mkdir -p's it (the one kvm gate main()
## runs before any disk write), so the safe path needs no pre-provision step. Isolated nested path +
## save/restore so the suite's own overlay writes still land in work/images. Canary-RED on the
## pre-fix resolve_backend (no mkdir -> the dir stays absent).
save_overlay_dir="${KVM_OVERLAY_DIR}"
KVM_OVERLAY_DIR="${work}/fresh-session/nested/images"
[ ! -d "${KVM_OVERLAY_DIR}" ] || { printf '%s\n' "FAIL: precondition -- fresh overlay dir already exists" >&2; exit 1; }
resolve_backend
assert "resolve_backend creates an absent KVM_OVERLAY_DIR (fresh session, no pre-provision)" \
   test -d "${KVM_OVERLAY_DIR}"
## 0b. FINDING #5: the pool holds guest-disk overlays, so resolve_backend must keep it PRIVATE to
## this user -- umask 022 would leave it 0755 (and the qcow2s 0644), letting another local user read
## VM disks. Deterministic canary (umask-independent): force 0755, re-run, require 0700. Canary-RED
## on the pre-fix resolve_backend (no chmod -> stays 0755).
chmod 0755 -- "${KVM_OVERLAY_DIR}"
resolve_backend
assert "resolve_backend keeps KVM_OVERLAY_DIR mode 0700 (guest disks not world-readable)" \
   test "$(stat -c '%a' -- "${KVM_OVERLAY_DIR}")" = 700
KVM_OVERLAY_DIR="${save_overlay_dir}"

## 1. vm_poweroff kvm -> virsh destroy, never VBoxManage.
true > "${virsh_log}"
vm_poweroff "${gw}"
assert "vm_poweroff kvm issues virsh destroy" contains "${virsh_log}" "destroy ${gw}"

## 2. restore_fresh kvm: qemu-img create overlay backed by the resolved pristine base, then a
## define swapping the disk to the overlay; the base is captured; no VBoxManage anywhere.
true > "${qemu_log}"; true > "${defines}"
restore_fresh "${gw}"
assert "restore_fresh creates the overlay backed by the pristine base" \
   contains "${qemu_log}" "create -f qcow2 -b /pool/Whonix-Gateway.qcow2 -F qcow2 ${gw_overlay}"
assert "restore_fresh captured the pristine base" test "${kvm_base_path["${gw}"]}" = '/pool/Whonix-Gateway.qcow2'
assert "restore_fresh defines the disk swapped to the overlay (file source)" \
   contains "${defines}" "<source file=\"${gw_overlay}\""
## H: the stale <backingStore/> inherited from the pool-volume base must be stripped, else libvirt
## honors it over the overlay header and boots a blank disk. Canary-RED on a swap that kept it.
assert "restore_fresh strips the stale backingStore so libvirt re-probes the overlay backing" \
   absent "${defines}" '<backingStore'
## F4a: persistent-config edits dumpxml --inactive, so a still-running domain's LIVE disk source can
## never clobber a repoint. Canary-RED on a bare dumpxml.
assert "kvm dom edits read the INACTIVE (persistent) config (dumpxml --inactive)" \
   contains "${virsh_log}" "dumpxml --inactive"

## 2b. kvm_restore_disks. The persistent-config edits (repoint + filter-dump strip + GW link
## reconnect) are INACTIVE-config edits -- harmless to a still-running domain, and DISARMING a
## leftover filter-dump -- so they run UNCONDITIONALLY; only the destructive overlay DELETE is gated
## on a confirmed stop. Capture both bases first (restore_fresh).
restore_fresh "${ws}" >/dev/null 2>&1 || true
restore_fresh "${gw}" >/dev/null 2>&1 || true

## STOPPED: repoint define + GW link reconnect, and the overlay is deleted. (qemu-img is stubbed, so
## the overlay never really exists -- touch it so the delete is observable.)
true > "${defines}"
true > "${gw_overlay}"
STUB_DOMSTATE='shut off'
kvm_restore_disks
assert "kvm_restore_disks repoints the GW disk to its pristine base" \
   contains "${defines}" "<source file=\"/pool/Whonix-Gateway.qcow2\""
assert "kvm_restore_disks reconnects the GW external NIC (link up)" \
   contains "${defines}" '<link state="up"'
assert "kvm_restore_disks deletes the overlay when the domain is stopped" test ! -e "${gw_overlay}"

## RUNNING (a failed destroy): STILL repoints + disarms the filter-dump (so a later normal start
## cannot silently resume capture), but KEEPS the overlay (no unlink under a live QEMU). Canary-RED
## both on skipping the repoint (filter-dump stays armed) and on deleting a live overlay.
true > "${defines}"
true > "${gw_overlay}"
STUB_DOMSTATE='running'
kvm_restore_disks
assert "kvm_restore_disks STILL repoints a running domain (disarms the filter-dump)" \
   contains "${defines}" "<source file=\"/pool/Whonix-Gateway.qcow2\""
assert "kvm_restore_disks KEEPS a running domain's overlay (no live unlink)" test -e "${gw_overlay}"
safe-rm --force -- "${gw_overlay}" 2>/dev/null || true
STUB_DOMSTATE='shut off'

## 2b-crashed. A libvirt 'crashed' domain (on_crash=preserve, or a wedged one) reports vm_state
## 'aborted', but its QEMU is STILL ALIVE holding the disk -- so the overlay must NOT be unlinked.
## Only a true 'shut off'->poweroff is safe to delete under. Canary-RED on a gate that treats
## 'aborted' as deletable (the old poweroff|aborted predicate).
true > "${defines}"
true > "${gw_overlay}"
STUB_DOMSTATE='crashed'
kvm_restore_disks
assert "kvm_restore_disks STILL repoints a crashed domain (disarms the filter-dump)" \
   contains "${defines}" "<source file=\"/pool/Whonix-Gateway.qcow2\""
assert "kvm_restore_disks KEEPS a crashed domain's overlay (QEMU may still hold it)" test -e "${gw_overlay}"
safe-rm --force -- "${gw_overlay}" 2>/dev/null || true
STUB_DOMSTATE='shut off'

## 2c. The disk repoint is DECOUPLED from the GW --link up: a GW with NO external (type='user') NIC
## makes --link up fail, but the disk must STILL be repointed (and the overlay still cleaned). Canary-
## RED on combining --disk-file and --link up into one edit (the whole edit then SystemExits, vetoed).
true > "${defines}"
true > "${gw_overlay}"
STUB_EXT_IFACE_TYPE='bridge'
kvm_restore_disks
assert "GW disk repoint is NOT vetoed by a failing --link up (no type=user NIC)" \
   contains "${defines}" "<source file=\"/pool/Whonix-Gateway.qcow2\""
STUB_EXT_IFACE_TYPE='user'

## boot_gateway / boot_workstation_sysmaint now prepare the clean-live base first (serial console,
## dev-root, warm Tor). That live bake has its own suite (clean_live_prep_test.sh) and is orthogonal
## to the NIC/pin/attach mechanics under test here, so stub it to a recorded no-op (no VM, no
## virt-customize) and assert the hook fires with the right warm/nowarm role.
clean_live_calls="${work}/clean_live_calls"; true > "${clean_live_calls}"
## Materialize the clean-live base like the real bake does, so kvm_restore_fresh backs the overlay onto
## it (the production path) rather than falling back to the pristine pool volume -- otherwise the pinned
## base below would assert a pre-clean-live behavior the live tool never takes.
# shellcheck disable=SC2317  ## called by the sourced kvm_boot_* functions
kvm_ensure_clean_live() { printf '%s\n' "$1 $2" >> "${clean_live_calls}"; true > "$(kvm_clean_live_path "$1")"; }

## 3. boot_gateway kvm: boot 1 = link down + NO filter-dump; boot 2 = link up + the filter-dump
## oracle; two virsh starts; the pin rides the exec seam (no die).
true > "${virsh_log}"; true > "${defines}"; true > "${qemu_log}"
nictrace_pcap=''
boot_gateway
assert "boot_gateway marks the Gateway started" test "${gw_started}" = 'true'
assert "boot_gateway boot 1 defines the external NIC link DOWN" contains "${defines}" '<link state="down"'
assert "boot_gateway boot 2 defines the external NIC link UP" contains "${defines}" '<link state="up"'
assert "boot_gateway adds the external-NIC alias ua-extnic" contains "${defines}" '<alias name="ua-extnic"'
assert "boot_gateway boot 2 attaches the filter-dump on netdev hostua-extnic" \
   contains "${defines}" 'filter-dump,id=f0,netdev=hostua-extnic,file='
assert "boot_gateway baked the live pcap path into the filter-dump" \
   contains "${defines}" "file=${nictrace_pcap}"
assert "boot_gateway starts the Gateway twice (pin boot + traced boot)" \
   test "$(grep -c "start ${gw}" "${virsh_log}")" -eq 2
assert "boot_gateway prepares the GW clean-live base first (warm Tor)" \
   contains "${clean_live_calls}" "${gw} warm"

## 4. boot_workstation_sysmaint kvm: share attach is delegated with the battery dir as source, and
## the SYSMAINT grubenv select is called with the overlay + qcow2 + the pinned base.
sso_log="${work}/sso.log"; true > "${sso_log}"
## Override the sourced grub-select so no privleap/VM is touched; record its args.
# shellcheck disable=SC2317  ## called by boot_workstation_sysmaint
select_installed_sysmaint_offline() { printf '%s\n' "$*" > "${sso_log}"; }
true > "${share_log}"; true > "${virsh_log}"
boot_workstation_sysmaint
assert "boot_workstation_sysmaint delegates the kvm share attach" \
   contains "${share_log}" '--target kvm attach'
assert "share attach is steered at the battery dir (LOCAL_APT_REPOSITORY_BASE=share_dir)" \
   contains "${share_log}" "base=${share_dir}"
assert "boot_workstation_sysmaint selects SYSMAINT offline on the overlay + the CLEAN-LIVE base" \
   test "$(cat -- "${sso_log}")" = "${ws_overlay}  qcow2 $(readlink --canonicalize-missing -- "$(kvm_clean_live_path "${ws}")")"
assert "boot_workstation_sysmaint marks the Workstation started" test "${ws_started}" = 'true'
assert "boot_workstation_sysmaint prepares the WS clean-live base first (no Tor warm)" \
   contains "${clean_live_calls}" "${ws} nowarm"

## 5. story_pair_defined kvm: virsh facts, never VBoxManage. (story_card is a no-op without
## shot_dir, so drive a shot_dir to exercise the body, then assert the virsh calls.)
true > "${virsh_log}"
shot_dir="${work}/story"
mkdir -p -- "${shot_dir}"
story_pair_defined
shot_dir=''
assert "story_pair_defined queries virsh dominfo (not VBoxManage)" contains "${virsh_log}" "dominfo ${gw}"

## 6. on_exit kvm: destroy (not sharedfolder remove) + restore each disk to its base + detach OUR
## battery share by SOURCE identity. Drive it as a function (not the trap); it must not call
## VBoxManage. STUB_FS_SOURCE == share_dir, so the WS 'shared' fsdev is OURS. The LAST define is the
## WS share-detach (kvm_restore_disks + the GW link reconnect come first): it alone does NOT repoint
## the disk (keeps the pool-volume source) AND must OMIT the 'shared' fs. Check the ISOLATED last
## define so the absence is real -- an earlier restore define legitimately still carries the fs.
true > "${virsh_log}"; true > "${defines}"
# shellcheck disable=SC2034  ## read by the sourced guard_teardown: these cases model a run that ended normally
run_finished='true'
( on_exit ) >/dev/null 2>&1 || true
assert "on_exit kvm destroys the Workstation" contains "${virsh_log}" "destroy ${ws}"
## #50 steady state: the per-run overlay backs onto the prepared CLEAN-LIVE base, so teardown repoints
## the disk to that base (not the pristine pool volume) -- the next run reuses it with no re-point. The
## overlay absorbs every run's writes, so the clean-live base stays immutable between runs.
assert "on_exit kvm restores each disk to its clean-live base" contains "${defines}" '-dmwp-clean-live.qcow2"'
last_define "${defines}" > "${work}/last-define.xml"
## Anchor the isolated define to the WORKSTATION by name FIRST: the GW --link up define (produced by
## kvm_restore_disks just before the WS detach) also has a pool-volume disk and no 'shared' fs, so
## without this a teardown that detached the GW instead -- or dropped the WS detach entirely -- would
## leave that GW define last and pass both checks below vacuously. Canary-RED if the last define is
## not the WS's.
assert "on_exit WS detach define is the WORKSTATION's (not the GW link-reconnect define)" \
   contains "${work}/last-define.xml" "<name>${ws}</name>"
assert "on_exit WS detach define keeps the pool-volume disk (does not repoint it)" \
   contains "${work}/last-define.xml" '<source pool='
assert "on_exit WS detach define OMITS the 'shared' filesystem (the detach took effect)" \
   absent "${work}/last-define.xml" 'target dir="shared"'

## 6b. --detach-filesystem[-source] transform (REAL helper via the kvm_dom_edit dumpxml->edit->define
## path): strips only the <filesystem> matching BOTH target AND our source, keeps the rest. Canary-RED
## on the pre-fix helper (no such flag -> the edit fails and nothing is defined).
true > "${defines}"
kvm_dom_edit "${ws}" --detach-filesystem shared --detach-filesystem-source "${share_dir}" || true
assert "detach-filesystem re-defines the WS (the edit succeeded)" contains "${defines}" '<disk'
## ElementTree serializes attributes with DOUBLE quotes, so the removal is only meaningfully tested
## against target dir="shared" (a single-quoted probe is vacuously absent and would pass a no-op).
assert "detach-filesystem removed the matching 9p shared target" absent "${defines}" 'target dir="shared"'
assert "detach-filesystem left the other devices intact (udp tunnel NIC kept)" \
   contains "${defines}" 'type="udp"'

## 6c. Source identity (the pre-existing-user-share guard): a detach whose source does NOT match the
## fsdev's leaves it in place, so teardown never strips a user's OWN 'shared' share (the round-3
## regression) -- and, read from the live domain XML, it is correct even when a kill (the dm-vm-lock
## TTL SIGTERM) beats any in-script flag (the round-4 race). Driven directly through the REAL helper
## (on_exit always re-defines the WS, so the removal must be tested at the helper, not the define
## count). Canary-RED on a target-only (sourceless) detach, which removes regardless of source.
true > "${defines}"
kvm_dom_edit "${ws}" --detach-filesystem shared --detach-filesystem-source '/not/our/source' || true
assert "detach-filesystem KEEPS a 'shared' fsdev whose source is not ours" \
   contains "${defines}" 'target dir="shared"'

## 6d. on_exit KEEPS share_dir when the 'shared' detach FAILED: the WS fsdev still references it, so
## deleting the host dir would dangle it. Force the detach (and restore) edits to fail (helper ->
## false) and assert the dir survives. Canary-RED on an unconditional share_dir rm.
mkdir -p -- "${share_dir}"
kdle_save="${KVM_DOM_LEAK_EDIT}"
KVM_DOM_LEAK_EDIT='/bin/false'
( on_exit ) >/dev/null 2>&1 || true
KVM_DOM_LEAK_EDIT="${kdle_save}"
assert "on_exit KEEPS share_dir when the share-detach redefine failed" test -d "${share_dir}"

## 6e. on_exit KEEPS share_dir when the WS is still RUNNING (a failed destroy): the live QEMU still
## holds the 9p source open, and the inactive detach does not release it, so the host dir must not be
## removed. Canary-RED on a delete gated only on the (inactive) detach success, not a confirmed stop.
mkdir -p -- "${share_dir}"
STUB_DOMSTATE='running'
( on_exit ) >/dev/null 2>&1 || true
STUB_DOMSTATE='shut off'
assert "on_exit KEEPS share_dir when the WS is still running" test -d "${share_dir}"

## 6f. on_exit KEEPS share_dir when the WS is 'crashed' (vm_state 'aborted'): on_crash=preserve keeps
## QEMU alive still holding the 9p source, so 'aborted' must NOT be treated as safe-to-delete. Canary-
## RED on a ws_off gate that accepts 'aborted' (the old poweroff|aborted predicate).
mkdir -p -- "${share_dir}"
STUB_DOMSTATE='crashed'
( on_exit ) >/dev/null 2>&1 || true
STUB_DOMSTATE='shut off'
assert "on_exit KEEPS share_dir when the WS is crashed (QEMU may still hold the 9p source)" test -d "${share_dir}"

## 6g. FUNCTIONAL --local-repo teardown: kvm_boot_workstation_user attaches a PERSISTENT 9p 'shared'
## fsdev whose source is the REAL repo dir, and share_dir is EMPTY in functional mode -- so the
## share_dir-keyed detach above never fires. on_exit must still detach the 'shared' fsdev (by TAG,
## since we attached it) so a later virsh start does not dangle, and must NOT delete the repo dir.
## Canary-RED on the pre-fix on_exit (no local_repo branch): the leaked fsdev stays in the WS config.
real_repo="${work}/real-local-repo"
mkdir -p -- "${real_repo}"
save_share_dir="${share_dir}"
share_dir=''          ## functional mode: share_dir is never set
local_repo='whonix'   ## we attached the 'shared' fsdev
true > "${defines}"
STUB_DOMSTATE='shut off'
( on_exit ) >/dev/null 2>&1 || true
## Isolate the LAST define naming the WORKSTATION (kvm_restore_disks re-defines both domains and
## the GW link-up define carries no 'shared' either, so the global last_define would pass vacuously
## on pre-fix code). Pre-fix: the last WS define is the disk-repoint, which KEEPS 'shared' -> RED.
awk -v ws="<name>${ws}</name>" 'BEGIN { RS = "\n--DEFINE--\n" } index($0, ws) { last = $0 } END { printf "%s", last }' \
   "${defines}" > "${work}/last-ws-define-lr.xml"
assert "on_exit (functional --local-repo) re-defines the WS (the detach ran)" \
   contains "${work}/last-ws-define-lr.xml" "<name>${ws}</name>"
assert "on_exit (functional --local-repo) detaches the leaked 'shared' fsdev by tag" \
   absent "${work}/last-ws-define-lr.xml" 'target dir="shared"'
assert "on_exit (functional --local-repo) NEVER deletes the real repo dir" test -d "${real_repo}"
local_repo=''
share_dir="${save_share_dir}"

## 7. kvm-dom-leak-edit.py edge cases (the REAL helper, crafted input): the filter-dump edits work
## at ARG level inside ONE shared qemu:commandline (libvirt permits a single one), QEMU-escape the
## pcap, and never clobber an unrelated commandline. Each is canary-RED on the pre-fix helper.
ns="xmlns:qemu='http://libvirt.org/schemas/domain/qemu/1.0'"
occ() { printf '%s' "$1" | grep -o -- "$2" | wc -l; }
## F: a domain already carrying an unrelated qemu:commandline must end with exactly ONE after we
## add our filter-dump -- two would make virsh define reject the domain.
with_cmdline="<domain ${ns}><devices><interface type='user'/></devices><qemu:commandline><qemu:arg value='-machine'/><qemu:arg value='smm=off'/></qemu:commandline></domain>"
out_f="$(printf '%s' "${with_cmdline}" | "${KVM_DOM_LEAK_EDIT}" --filter-dump "${work}/t.pcap")"
assert "filter-dump add keeps a SINGLE qemu:commandline (no duplicate)" \
   test "$(occ "${out_f}" '<qemu:commandline>')" -eq 1
assert "filter-dump add preserves the unrelated -machine arg" \
   test "$(occ "${out_f}" 'smm=off')" -eq 1
assert "filter-dump add attaches our object in that commandline" \
   test "$(occ "${out_f}" 'filter-dump,id=f0')" -eq 1
## G: clearing our filter-dump from a SHARED commandline removes only our arg pair, never the
## unrelated args nor the commandline element.
shared="<domain ${ns}><devices/><qemu:commandline><qemu:arg value='-machine'/><qemu:arg value='smm=off'/><qemu:arg value='-object'/><qemu:arg value='filter-dump,id=f0,netdev=hostua-extnic,file=/old.pcap'/></qemu:commandline></domain>"
out_g="$(printf '%s' "${shared}" | "${KVM_DOM_LEAK_EDIT}" --no-filter-dump)"
assert "clear filter-dump keeps the unrelated -machine arg" test "$(occ "${out_g}" 'smm=off')" -eq 1
assert "clear filter-dump removes our object" test "$(occ "${out_g}" 'filter-dump')" -eq 0
assert "clear filter-dump keeps the still-non-empty commandline" \
   test "$(occ "${out_g}" '<qemu:commandline>')" -eq 1
## F1: id is matched as an EXACT comma-delimited property, never a substring -- an unrelated object
## whose id merely STARTS with f0 (id=f01) must survive. Canary-RED on a substring match (id=f0 in
## id=f01) that wrongly deletes it.
idf01="<domain ${ns}><devices/><qemu:commandline><qemu:arg value='-object'/><qemu:arg value='filter-dump,id=f01,netdev=other,file=/x.pcap'/></qemu:commandline></domain>"
out_f1="$(printf '%s' "${idf01}" | "${KVM_DOM_LEAK_EDIT}" --no-filter-dump)"
assert "clear filter-dump keeps an unrelated id=f01 object (exact-id match, not substring)" \
   test "$(occ "${out_f1}" 'id=f01')" -eq 1
## F2: EVERY our id=f0 object is removed, not only the first -- a stray duplicate (which QEMU would
## reject at start) must never survive. Canary-RED on a remove-first-only that leaves /b.pcap.
dupf0="<domain ${ns}><devices/><qemu:commandline><qemu:arg value='-object'/><qemu:arg value='filter-dump,id=f0,netdev=hostua-extnic,file=/a.pcap'/><qemu:arg value='-object'/><qemu:arg value='filter-dump,id=f0,netdev=hostua-extnic,file=/b.pcap'/></qemu:commandline></domain>"
out_f2="$(printf '%s' "${dupf0}" | "${KVM_DOM_LEAK_EDIT}" --no-filter-dump)"
assert "clear filter-dump removes ALL our id=f0 objects (not just the first)" \
   test "$(occ "${out_f2}" 'filter-dump')" -eq 0
## I: a comma in the pcap path is QEMU-escaped (',,'), else it splits the -object into a second
## file=/netdev= and redirects the capture to a different path than the canary reads.
out_i="$(printf '%s' "<domain ${ns}><devices><interface type='user'/></devices></domain>" | "${KVM_DOM_LEAK_EDIT}" --filter-dump "${work}/a,b.pcap")"
assert "comma in the pcap path is QEMU-escaped to ',,'" \
   test "$(occ "${out_i}" "file=${work}/a,,b.pcap")" -eq 1

## 8. B: an EMPTY domstate (the query failed) must NOT be read as powered off -- kvm_clean_poweroff
## must still attempt a shutdown, never short-circuit return 0 (which would let kvm_restore_fresh
## unlink and recreate a LIVE disk). Stub wait_vm_off so only the decision is exercised.
wait_vm_off() { return 0; }
true > "${virsh_log}"
STUB_DOMSTATE='' kvm_clean_poweroff "${gw}"
assert "kvm_clean_poweroff on an EMPTY state attempts a shutdown (fail-closed, not assumed off)" \
   contains "${virsh_log}" "shutdown ${gw}"

## 8. B-crashed: a 'crashed' domain (on_crash=preserve, or wedged) keeps QEMU ALIVE holding the disk,
## so kvm_clean_poweroff must NOT short-circuit on it either -- it must attempt a shutdown/destroy to
## force the live QEMU down before kvm_restore_fresh unlinks the disk. Canary-RED on treating
## 'crashed' as powered off (the old crashed->aborted map + a poweroff|aborted short-circuit).
true > "${virsh_log}"
STUB_DOMSTATE='crashed' kvm_clean_poweroff "${gw}"
assert "kvm_clean_poweroff on a crashed domain attempts a shutdown (does not assume off)" \
   contains "${virsh_log}" "shutdown ${gw}"

## 9. C: kvm_restore_disks must NOT delete the overlay when no base was recorded (a prior run died
## before kvm_restore_fresh captured it) -- deleting it leaves the domain pointed at a missing disk
## and drops the only base record. Canary-RED on an unconditional rm.
true > "${defines}"
orphan_overlay="$(kvm_overlay_path "${gw}")"
true > "${orphan_overlay}"
kvm_base_path=()
kvm_restore_disks
assert "kvm_restore_disks keeps the overlay when no base was recorded" test -e "${orphan_overlay}"
assert "kvm_restore_disks does not repoint a disk whose base it cannot resolve" \
   absent "${defines}" '<source file='

## === FUNCTIONAL lane kvm arms (boot_gateway_functional / boot_workstation_user / the functional
## ws_func_reboot_sysmaint). Same stubs; the GUI terminal-reach (wait_ready/open_terminal) is
## orthogonal OCR plumbing, so stub it to a no-op and assert the boot/NIC/select mechanics. ===

## F1. boot_gateway_functional kvm: a SINGLE plain boot with the external NIC UP and NO filter-dump
## (functional runs no leak oracle -- no two-boot pin dance, no trace), warm clean-live.
true > "${virsh_log}"; true > "${defines}"; true > "${qemu_log}"; true > "${clean_live_calls}"
gw_started='false'
boot_gateway_functional
assert "boot_gateway_functional marks the Gateway started" test "${gw_started}" = 'true'
assert "boot_gateway_functional defines the external NIC link UP" contains "${defines}" '<link state="up"'
assert "boot_gateway_functional attaches NO filter-dump (no leak oracle)" absent "${defines}" 'filter-dump'
assert "boot_gateway_functional starts the Gateway ONCE (no pin dance)" \
   test "$(grep -c "start ${gw}" "${virsh_log}")" -eq 1
assert "boot_gateway_functional prepares the GW clean-live base warm" \
   contains "${clean_live_calls}" "${gw} warm"

## F2. boot_workstation_user kvm: boots the DEFAULT user session -- NO sysmaint grubenv select -- and
## without --local-repo performs NO share attach. nowarm clean-live.
true > "${sso_log}"; true > "${share_log}"; true > "${virsh_log}"; true > "${clean_live_calls}"
ws_started='false'
local_repo=""
boot_workstation_user
assert "boot_workstation_user marks the Workstation started" test "${ws_started}" = 'true'
assert "boot_workstation_user does NOT select the SYSMAINT entry (boots user)" test ! -s "${sso_log}"
assert "boot_workstation_user attaches NO share without --local-repo" test ! -s "${share_log}"
assert "boot_workstation_user prepares the WS clean-live base nowarm" \
   contains "${clean_live_calls}" "${ws} nowarm"

## F2b. boot_workstation_user --local-repo: the kvm (9p) share attach is delegated via --target kvm,
## steered at the resolved repo base.
true > "${share_log}"; true > "${virsh_log}"
local_repo='whonix'
local_repo_base="${work}/localrepo"
boot_workstation_user
assert "boot_workstation_user --local-repo delegates the kvm (9p) share attach" \
   contains "${share_log}" '--target kvm attach'
assert "boot_workstation_user --local-repo steers the attach at the resolved base" \
   contains "${share_log}" "base=${work}/localrepo"
local_repo=""
local_repo_base=""

## F3. ws_func_reboot_sysmaint kvm: clean-poweroff the WS, reselect SYSMAINT offline on the overlay
## (qcow2 + the clean-live base), restart, reach a terminal (stubbed). Only the WS is touched.
# shellcheck disable=SC2317  ## called by ws_func_reboot_sysmaint
wait_ready() { :; }
# shellcheck disable=SC2317  ## called by ws_func_reboot_sysmaint
open_terminal() { :; }
true > "${sso_log}"; true > "${virsh_log}"
STUB_DOMSTATE='running' ws_func_reboot_sysmaint
assert "ws_func_reboot_sysmaint kvm clean-powers-off the WS (shutdown)" \
   contains "${virsh_log}" "shutdown ${ws}"
assert "ws_func_reboot_sysmaint kvm reselects SYSMAINT offline on the overlay + clean-live base" \
   test "$(cat -- "${sso_log}")" = "${ws_overlay}  qcow2 $(readlink --canonicalize-missing -- "$(kvm_clean_live_path "${ws}")")"
assert "ws_func_reboot_sysmaint kvm restarts the Workstation" contains "${virsh_log}" "start ${ws}"

## 10. NOTHING in the kvm path shelled VBoxManage: the recorder stub above captured every call, so an
## empty vbox_log is PROOF of absence (not the vacuous grep of logs a VBoxManage call never reaches).
assert "no VBoxManage call recorded by the recorder stub in the kvm path" test ! -s "${vbox_log}"

printf '%s\n' "" "${pass} pass, ${fail} fail, 0 skip"
[ "${fail}" -eq 0 ] || exit 1
