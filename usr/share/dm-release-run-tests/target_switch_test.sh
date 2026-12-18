#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Pins dm-release-run's --target virtualbox|kvm contract (the KVM-backend foundation, phase 3b):
##   - --target defaults to virtualbox (the full, unchanged VBox path).
##   - --target kvm|virtualbox parse; an unknown target is REJECTED (SETUP_RC).
##   - resolve_backend fills target_args (empty for virtualbox -> byte-identical delegate argv;
##     --target kvm threaded to the dm-whonix-pair delegate).
##   - virsh_session targets the per-user session (qemu:///session).
##   - the narrow OWN surface KVM arms, via sudo-passthrough + virsh stubs:
##       version marker set/read  -> virsh metadata --set / read + rt_parse_metadata.
##       domain teardown          -> virsh destroy then undefine --nvram.
##       firmware query           -> virsh dumpxml classified BIOS vs EFI.
##       coreboot selector        -> forwards --coreboot-rom (cb_arg), no DASHARO/VBoxManage.
##       IPC hygiene              -> no-op (a foreign vbox IPC dir is LEFT untouched).
##   - single-image kvm IMPORT is implemented (ingest base -> overlay -> virt-install --import; the
##     happy path is kvm_boot_lane_test.sh). The remaining WIP-gated SETUP_RC paths are the unified
##     whonix PAIR import, provisioning a kvm pair (BOTH origins), and the kicksecure ISO/calamares
##     lane under kvm (the disk-image boot lane is the implemented kvm path, via --disk).
##   - RESULTS-PLANE target axis (ai-review): rt_publish_result now PUBLISHES a kvm run as its OWN
##     cell -- run.target=kvm (the grouping axis) + a -kvm SUBTREE name (filesystem `latest` hygiene),
##     while --lane stays byte-identical to VBox (clean lane -> unchanged mask lookup). So a kvm
##     publish never clobbers the VBox cell or leaks OCR.
##   - fail-closed guards (ai-review): rt_vm_firmware emits NOTHING (not BIOS) on a failed/empty
##     dumpxml and errs toward EFI (a pflash loader is EFI); resolve_backend rejects a bogus
##     effective target (env-default typo); a marker-miss reprovision hint carries --target kvm.
##   - VBox byte-identical canary: with target=virtualbox the marker still goes via VBoxManage, and
##     the results cell/lane string is unchanged (no -kvm) -- publish_test.sh canaries that.
## Sources the REAL script define-only (EOF guard); no VM, no root.

## style-ok: R-003 -- 3-space indent to match the existing dm-release-run-tests siblings.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

here="$(cd -- "$(dirname -- "$(readlink --canonicalize -- "$0")")" && pwd)"
tool="${here}/../../bin/dm-release-run"
[ -x "${tool}" ] || { printf '%s\n' "FAIL: dm-release-run not found at ${tool}" >&2; exit 1; }

# shellcheck source=../../bin/dm-release-run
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

## Negative assertions as clean predicates (no `bash -c '! grep ...'` SC2016 dance).
file_lacks() { ! grep --quiet --fixed-strings -- "$1" "$2"; }
str_lacks()  { ! grep --quiet --ignore-case --fixed-strings -- "$1" <<< "$2"; }

## ---------------------------------------------------------------------------
## plumbing: default, parse, reject, resolve_backend, virsh_session
## ---------------------------------------------------------------------------

## default target is virtualbox -> the existing VBox path is unchanged.
assert "default target is virtualbox" test "${target}" = 'virtualbox'

## --target kvm | virtualbox parse.
target='virtualbox'
parse_args --target kvm whonix cli
assert "--target kvm sets target=kvm" test "${target}" = 'kvm'
parse_args --target virtualbox whonix cli
assert "--target virtualbox sets target=virtualbox" test "${target}" = 'virtualbox'

## an unknown target is REJECTED (SETUP_RC=2); die exits, so run in a subshell + capture rc.
tgt_rc=0
( parse_args --target bogus whonix cli ) >/dev/null 2>&1 || tgt_rc=$?
assert "--target bogus rejected (SETUP_RC)" test "${tgt_rc}" -eq 2

## resolve_backend: virtualbox leaves target_args empty (delegate argv byte-identical).
target='virtualbox'
resolve_backend
assert "virtualbox leaves target_args empty" test "${#target_args[@]}" -eq 0

## resolve_backend: kvm threads --target kvm.
target='kvm'
resolve_backend
assert "kvm sets target_args to (--target kvm)" \
   test "${target_args[*]}" = '--target kvm'

## delegate env: the libvirt seams ride rt_session_env across the sudo drop (sudo strips inherited
## env), so a kvm delegate drives the SAME virsh binary + URI the orchestrator read the pair marker
## and firmware with. Canary-RED on code where rt_session_env carried only the session identity.
assert "rt_session_env forwards VIRSH to the delegate" \
   grep --quiet --fixed-strings -- 'VIRSH=' <<< "${rt_session_env[*]}"
assert "rt_session_env forwards LIBVIRT_DEFAULT_URI to the delegate" \
   grep --quiet --fixed-strings -- 'LIBVIRT_DEFAULT_URI=' <<< "${rt_session_env[*]}"

## resolve_backend validates the EFFECTIVE target: an env-default typo (bypasses parse_args) is
## rejected fail-closed, not silently taken as virtualbox.
target='kvn'
rb_rc=0
( resolve_backend ) >/dev/null 2>&1 || rb_rc=$?
assert "resolve_backend rejects a bogus target (env typo) with SETUP_RC" test "${rb_rc}" -eq 2
target='virtualbox'

## virsh_session targets the per-user session; assert it carries --connect qemu:///session.
vs_out="$(VIRSH='echo' LIBVIRT_DEFAULT_URI='qemu:///session' virsh_session metadata dom0)"
assert "virsh_session uses --connect qemu:///session" \
   grep --quiet --fixed-strings -- '--connect qemu:///session metadata dom0' <<< "${vs_out}"

## ---------------------------------------------------------------------------
## rt_parse_metadata: pure tag-strip of one self-authored element
## ---------------------------------------------------------------------------

assert "parse_metadata strips <el>VALUE</el>" \
   test "$(rt_parse_metadata '<pairversion>17.4.1</pairversion>')" = '17.4.1'
assert "parse_metadata handles an xmlns attribute" \
   test "$(rt_parse_metadata '<pairversion xmlns="https://dist-ai.local/k">17.4.1</pairversion>')" = '17.4.1'
pm_rc=0
rt_parse_metadata '' >/dev/null 2>&1 || pm_rc=$?
assert "parse_metadata misses on empty (rc 1)" test "${pm_rc}" -eq 1
pm_rc=0
rt_parse_metadata 'No value' >/dev/null 2>&1 || pm_rc=$?
assert "parse_metadata misses on a non-element (rc 1)" test "${pm_rc}" -eq 1

## ---------------------------------------------------------------------------
## KVM arm argv capture via sudo-passthrough + virsh/VBoxManage stubs
## ---------------------------------------------------------------------------

stub_dir="$(mktemp -d -t dmrt-target.XXXXXX)"
# shellcheck disable=SC2317  ## runs via the EXIT trap
cleanup_stub() { safe-rm --recursive --force -- "${stub_dir}"; }
trap cleanup_stub EXIT

export VIRSH_LOG="${stub_dir}/virsh.log"
export VBOX_LOG="${stub_dir}/vbox.log"
export META_RESPONSE_FILE="${stub_dir}/meta.response"
export DUMPXML_FILE="${stub_dir}/dumpxml.response"
true >| "${VIRSH_LOG}"
true >| "${VBOX_LOG}"
true >| "${META_RESPONSE_FILE}"
true >| "${DUMPXML_FILE}"

## sudo: drop `-u <user>` and a leading `--`, run the rest as this user (no root needed).
cat > "${stub_dir}/sudo" <<'EOF'
#!/bin/bash
args=()
while [ "$#" -gt 0 ]; do
  if [ "$1" = "-u" ]; then shift 2; continue; fi
  if [ "$1" = "--" ]; then shift; break; fi
  args+=("$1"); shift
done
exec "${args[@]}" "$@"
EOF

## virsh: record argv; answer the reads the arms need. metadata read (no --set) emits the
## controlled marker; dumpxml emits the controlled domain XML; everything else just records.
cat > "${stub_dir}/virsh" <<'EOF'
#!/bin/bash
printf '%s\n' "$*" >> "${VIRSH_LOG}"
## $1=--connect $2=URI $3=subcommand
case "$3" in
  metadata)
    for a in "$@"; do [ "$a" = "--set" ] && exit 0; done
    cat -- "${META_RESPONSE_FILE}" 2>/dev/null || true
    ;;
  dumpxml) cat -- "${DUMPXML_FILE}" 2>/dev/null || true ;;
esac
exit 0
EOF

## VBoxManage: record argv (the byte-identical VBox-arm canary); getextradata echoes a marker.
cat > "${stub_dir}/VBoxManage" <<'EOF'
#!/bin/bash
printf '%s\n' "$*" >> "${VBOX_LOG}"
case "$1" in
  getextradata) printf '%s\n' 'Value: 17.4.1' ;;
esac
exit 0
EOF

chmod +x "${stub_dir}"/sudo "${stub_dir}"/virsh "${stub_dir}"/VBoxManage
VIRSH="${stub_dir}/virsh"
VBOXMANAGE="${stub_dir}/VBoxManage"
export PATH="${stub_dir}:${PATH}"

## -- version marker SET (kvm): virsh metadata --config --uri ... --key ... --set <el>VER</el>.
target='kvm'
true >| "${VIRSH_LOG}"
rt_set_pair_version acct somevm 17.4.1
assert "kvm set-marker uses virsh metadata --set" \
   grep --quiet --fixed-strings -- 'metadata somevm --config --uri' "${VIRSH_LOG}"
assert "kvm set-marker writes the <pairversion> element" \
   grep --quiet --fixed-strings -- '--set <pairversion>17.4.1</pairversion>' "${VIRSH_LOG}"

## -- version marker READ (kvm): parses the returned element to the value.
printf '%s\n' '<pairversion xmlns="https://dist-ai.local/leaktest/pair-version">17.4.1</pairversion>' >| "${META_RESPONSE_FILE}"
assert "kvm read-marker returns the element text" \
   test "$(rt_pair_version acct somevm)" = '17.4.1'
## an unset marker (empty virsh output) is a MISS (rc 1), never a spurious value.
true >| "${META_RESPONSE_FILE}"
rpv_rc=0
rt_pair_version acct somevm >/dev/null 2>&1 || rpv_rc=$?
assert "kvm read-marker misses on an unset element (rc 1)" test "${rpv_rc}" -eq 1

## -- teardown (kvm): destroy then undefine --nvram (keep disks).
true >| "${VIRSH_LOG}"
rt_kvm_domain_teardown acct somevm
assert "kvm teardown runs virsh destroy" \
   grep --quiet --fixed-strings -- 'destroy somevm' "${VIRSH_LOG}"
assert "kvm teardown runs undefine --nvram" \
   grep --quiet --fixed-strings -- 'undefine somevm --nvram' "${VIRSH_LOG}"

## -- firmware query (kvm): classify a SeaBIOS template as BIOS, UEFI domains as EFI.
printf '%s\n' '<domain><os><type machine="q35">hvm</type><boot dev="hd"/></os></domain>' >| "${DUMPXML_FILE}"
assert "kvm firmware query classifies a SeaBIOS domain as BIOS" \
   test "$(rt_vm_firmware acct somevm)" = 'BIOS'
printf '%s\n' "<domain><os firmware='efi'><loader readonly='yes'>/usr/share/OVMF/OVMF_CODE.fd</loader></os><nvram>/x.fd</nvram></domain>" >| "${DUMPXML_FILE}"
assert "kvm firmware query classifies an OVMF/nvram domain as EFI" \
   test "$(rt_vm_firmware acct somevm)" = 'EFI'
## a stateless pflash OVMF domain (lowercase, no nvram) must NOT be misread as BIOS (fail-open).
printf '%s\n' "<domain><os><loader readonly='yes' type='pflash' stateless='yes'>/opt/fw/uefi.fd</loader></os></domain>" >| "${DUMPXML_FILE}"
assert "kvm firmware query classifies a pflash UEFI loader as EFI (err toward EFI)" \
   test "$(rt_vm_firmware acct somevm)" = 'EFI'
## FAIL CLOSED: an empty / failed dumpxml emits NOTHING (not BIOS), so the bios-only gate dies.
true >| "${DUMPXML_FILE}"
assert "kvm firmware query emits empty on a failed/empty dumpxml (fail closed, != BIOS)" \
   test -z "$(rt_vm_firmware acct somevm)"

## -- coreboot selector (kvm): forwards --coreboot-rom, sets NO cb_env, and (unlike the VBox arm)
##    does NOT die for a missing patched VBoxManage -- the <loader> injection lands at import define.
target='kvm'
coreboot_rom='/path/coreboot.rom'
DASHARO_VBOX_BIN=''
cb_env=(); cb_arg=()
cb_rc=0
rt_resolve_coreboot || cb_rc=$?
assert "kvm coreboot resolves without a patched VBoxManage (no die)" test "${cb_rc}" -eq 0
assert "kvm coreboot leaves cb_env empty (no patched VBoxManage)" test "${#cb_env[@]}" -eq 0
assert "kvm coreboot still forwards --coreboot-rom (cb_arg)" test "${cb_arg[*]}" = '--coreboot-rom /path/coreboot.rom'
coreboot_rom=''

## ---------------------------------------------------------------------------
## honest WIP gates (SETUP_RC) + VBox byte-identical canary + IPC no-op
## ---------------------------------------------------------------------------

## -- single-image IMPORT (kvm): the under-construction gate is GONE. A non-*.qcow2.libvirt.xz
##    archive is rejected by the ingest (SETUP_RC); the full happy path (tar/qemu-img/virt-install
##    stubs, both firmware legs, overlay) is kvm_boot_lane_test.sh.
target='kvm'
imp_rc=0; imp_out=''
imp_out="$( rt_import_one_ova acct /path/disk.qcow2 somevm 2>&1 )" || imp_rc=$?
assert "kvm import rejects a non-.qcow2.libvirt.xz archive (SETUP_RC)" test "${imp_rc}" -eq 2
assert "kvm import no longer says 'under construction'" \
   str_lacks "under construction" "${imp_out}"

## -- the unified whonix PAIR import (4th arg = the workstation vm) stays WIP-gated under kvm.
pair_rc=0; pair_out=''
pair_out="$( rt_import_one_ova acct /path/x.qcow2.libvirt.xz somevm somews 2>&1 )" || pair_rc=$?
assert "kvm unified PAIR import is WIP-gated (SETUP_RC)" test "${pair_rc}" -eq 2
assert "kvm pair import gate says 'under construction'" \
   grep --quiet --fixed-strings -- 'under construction' <<< "${pair_out}"

## -- IMPORT path-injection guard: a comma/backslash/quote disk path is rejected BEFORE the ingest.
for bad in '/a,b.qcow2' '/a\b.qcow2' "/a'b.qcow2"; do
   g_rc=0; g_out=''
   g_out="$( rt_import_one_ova acct "${bad}" somevm 2>&1 )" || g_rc=$?
   assert "kvm import rejects injection path '${bad}' (SETUP_RC)" test "${g_rc}" -eq 2
   assert "kvm import injection message names --disk for '${bad}'" \
      grep --quiet --fixed-strings -- '--disk cannot carry' <<< "${g_out}"
done

## -- PROVISION gate (kvm): both origins fail fast BEFORE any destructive step. Covers the official
##    dist-installer-cli path (not just the built rt_import_one_ova), the gap a kvm --provision hit.
target='kvm'
desktop='cli'
p_rc=0; p_out=''
p_out="$( rt_provision_pair acct 1.0 2>&1 )" || p_rc=$?
assert "kvm provision is WIP-gated before any destructive op (SETUP_RC)" test "${p_rc}" -eq 2
assert "kvm provision gate says 'under construction'" \
   grep --quiet --fixed-strings -- 'under construction' <<< "${p_out}"

## -- KICKSECURE LANE gate (kvm): the only lane reaching rt_publish_result under kvm. Gated at its
##    entry (before the ISO stage) so a kvm run never publishes into -- and repoints `latest` of --
##    the VBox results cell (the plane has no hypervisor axis yet; ai-review).
target='kvm'
k_rc=0; k_out=''
k_out="$( rt_lane_kicksecure acct 1.0 2>&1 )" || k_rc=$?
assert "kvm kicksecure lane is WIP-gated before staging/publish (SETUP_RC)" test "${k_rc}" -eq 2
assert "kvm kicksecure gate says 'under construction'" \
   grep --quiet --fixed-strings -- 'under construction' <<< "${k_out}"

## -- PUBLISH target axis (kvm): rt_publish_result now WRITES the plane under kvm as its OWN cell.
##    Override the real publisher with an argv recorder and assert the reconciliation invariant: the
##    SUBTREE NAME ($2, the token after RESULTS_ROOT) carries -kvm (filesystem `latest` hygiene), the
##    --lane stays WITHOUT -kvm (clean -> grouping is run.target, mask lookup unchanged), and
##    --target kvm reaches the emitter.
publish_log="${stub_dir}/publish.log"
true >| "${publish_log}"
# shellcheck disable=SC2317  ## invoked indirectly by rt_publish_result
image_test_results_publish() { printf '%s\n' "$*" >> "${publish_log}"; printf '%s\n' '/x'; }
target='kvm'
interface='lxqt'
firmware='bios'
rt_lane_key='leak'
rt_effective_rc=0
rt_publish_result whonix 17.4.1 acct whonix-pair 0 '' >/dev/null 2>&1
assert "kvm rt_publish_result DOES write the results plane" test -s "${publish_log}"
assert "kvm publish subtree name carries -kvm (before the version)" \
   grep --quiet --fixed-strings -- 'whonix-lxqt-leak-bios-kvm-17-4-1' "${publish_log}"
assert "kvm publish --lane stays clean (no -kvm)" \
   grep --quiet --fixed-strings -- '--lane whonix-lxqt-leak-bios ' "${publish_log}"
assert "kvm publish does NOT put -kvm on --lane" \
   file_lacks "--lane whonix-lxqt-leak-bios-kvm" "${publish_log}"
assert "kvm publish forwards --target kvm to the emitter" \
   grep --quiet --fixed-strings -- '--target kvm' "${publish_log}"
assert "kvm rt_publish_result consumes the one-shot lane key" test -z "${rt_lane_key}"

## -- the shot gate still applies under kvm: a broken capture (passing rc 0) bumps rt_effective_rc
##    to FAIL (an honest non-zero), and the cell IS published (as a FAIL with the bad frame -- the
##    axis no longer skips the publish). The real shot gate runs on an existing non-symlink dir.
shot_dir="${stub_dir}/shots"
install -d -- "${shot_dir}"
true >| "${shot_dir}/20-gateway-booted.png"
true >| "${publish_log}"
target='kvm'
interface='lxqt'
firmware='bios'
rt_lane_key='leak'
rt_effective_rc=0
IMAGE_BLANK_CHECK='false' IMAGE_DUP_CHECK='true' \
   rt_publish_result whonix 17.4.1 acct whonix-pair 0 "${shot_dir}" >/dev/null 2>&1
assert "kvm shot gate still bumps rt_effective_rc to FAIL on a broken capture" \
   test "${rt_effective_rc}" -eq "${FAIL_RC}"
assert "kvm broken-capture cell is still published (FAIL, not skipped)" test -s "${publish_log}"

## target-conditional canary: under virtualbox the subtree name has NO -kvm and NO --target kvm --
## the VBox cell/lane is byte-identical to before the axis landed.
true >| "${publish_log}"
target='virtualbox'
interface='lxqt'
firmware='bios'
rt_lane_key='leak'
rt_publish_result whonix 17.4.1 acct whonix-pair 0 '' >/dev/null 2>&1
assert "virtualbox rt_publish_result DOES write the results plane" test -s "${publish_log}"
assert "virtualbox publish subtree name has NO -kvm" \
   file_lacks "-kvm-17-4-1" "${publish_log}"
assert "virtualbox publish forwards --target virtualbox" \
   grep --quiet --fixed-strings -- '--target virtualbox' "${publish_log}"
unset -f image_test_results_publish

## -- REPROVISION HINT (kvm): a marker-miss recovery hint carries --target kvm, so a pasted hint
##    hits the kvm provision gate, never the destructive VBox importer.
target='kvm'
rt_origin='official'
interface='cli'
lane='leak'
export DM_RELEASE_RUN_LOCK_DIR="${stub_dir}/lock"
install -d -- "${DM_RELEASE_RUN_LOCK_DIR}"
true >| "${META_RESPONSE_FILE}"   ## empty metadata -> marker miss -> die with the reprovision hint
h_rc=0; h_out=''
h_out="$( rt_whonix_pair_require acct 17.4.1 Whonix-Gateway-CLI Whonix-Workstation-CLI 2>&1 )" || h_rc=$?
assert "kvm marker-miss dies SETUP_RC" test "${h_rc}" -eq 2
assert "kvm reprovision hint carries --target kvm" \
   grep --quiet --fixed-strings -- '--target kvm' <<< "${h_out}"

## -- VBox byte-identical canary: target=virtualbox still pins the marker via VBoxManage, never virsh.
target='virtualbox'
true >| "${VIRSH_LOG}"; true >| "${VBOX_LOG}"
rt_set_pair_version acct somevm 17.4.1
assert "virtualbox set-marker uses VBoxManage setextradata" \
   grep --quiet --fixed-strings -- 'setextradata somevm leaktest/pair-version 17.4.1' "${VBOX_LOG}"
assert "virtualbox set-marker does NOT touch virsh" \
   test ! -s "${VIRSH_LOG}"

## -- IPC hygiene no-op: under kvm a foreign vbox IPC dir is LEFT untouched (the VBox arm would
##    safe-rm it, since owner != the named account). A real canary for the kvm early-return.
ipc_base="${stub_dir}/ipc"
install -d -- "${ipc_base}/.vbox-foreignacct-ipc"
target='kvm'
VBOX_IPC_BASE="${ipc_base}" rt_purge_foreign_vbox_ipc foreignacct
assert "kvm IPC hygiene leaves a foreign vbox IPC dir untouched" \
   test -d "${ipc_base}/.vbox-foreignacct-ipc"

printf '%s\n' "" "${pass} pass, ${fail} fail, 0 skip"
[ "${fail}" -eq 0 ] || exit 1
