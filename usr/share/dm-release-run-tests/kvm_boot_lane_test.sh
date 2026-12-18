#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Pins the native-KVM disk-image boot producer (dm-release-run + kvm-image-ingest.bsh):
##   - kvm_ingest_base: untars a *.qcow2.libvirt.xz, stages the inner disk as a read-only (0444) base, rejects a
##     wrong extension / unreadable archive, and asserts the base is self-contained.
##   - kvm_ingest_disks: enumerates EVERY inner disk -- one for Kicksecure, the Gateway + the
##     Workstation for a Whonix pair archive -- each staged 0444 + self-contained-probed.
##   - rt_kvm_disk_role + rt_kvm_boot_markers: Gateway->login (headless, even under lxqt),
##     Workstation->interface marker, role-prefixed LABELs so a pair's shots stay distinct.
##   - kvm_make_overlay: qemu-img create -f qcow2 -b BASE -F qcow2 AS THE ACCOUNT; the base is
##     opened ONLY as a backing file (never rw); the overlay is probed self-contained over the base.
##   - kvm_virt_install: --import + --disk path=OVERLAY,format=qcow2 AS THE ACCOUNT; --boot uefi ONLY
##     for the efi leg (bios = SeaBIOS default); an injection char in the overlay path is refused.
##   - rt_lane_kvm_boot: single-image + Whonix PAIR (GW+WS -> one whonix-<iface> cell per firmware,
##     passes iff BOTH boot); both firmware legs; clean --lane + -kvm subtree + --target kvm.
##   - rt_kvm_host_liveness: requires the HOST pid namespace (systemd PID1) and refuses a
##     process-wide domain-NAME clash (a stubbed ps reporting the name).
##   - base is UNTOUCHED by overlay create + removal (coexistence invariant).
## Sources the REAL script define-only (EOF guard); no VM, no root, no network -- tar/qemu-img/
## virt-install/qemu-image-self-contained/sudo/ps are RECORDING stubs on PATH.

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

## The account the stubbed sudo drops to == this (unprivileged) test user. $USER is a login-shell
## convenience and may be UNSET under nounset in CI/cron; id -un is the robust source.
me_acct="$(id -un)"

work="$(mktemp --directory --tmpdir dmrt-kvmboot.XXXXXX)"
# shellcheck disable=SC2317  ## runs via the EXIT trap
cleanup() { safe-rm --recursive --force -- "${work}"; }
trap cleanup EXIT

stub_dir="${work}/bin"
install -d -- "${stub_dir}"
export QEMU_IMG_LOG="${work}/qemu-img.log"
export VIRT_INSTALL_LOG="${work}/virt-install.log"
export TAR_LOG="${work}/tar.log"
export PROBE_LOG="${work}/probe.log"
export PS_RESPONSE="${work}/ps.response"
export OCR_LOG="${work}/ocr.log"
true >| "${QEMU_IMG_LOG}"; true >| "${VIRT_INSTALL_LOG}"; true >| "${TAR_LOG}"
true >| "${PROBE_LOG}"; true >| "${PS_RESPONSE}"; true >| "${OCR_LOG}"

## sudo: drop `-u <user>` and a leading `--`, run the rest as THIS user (no root needed). Records
## that the drop happened so "AS THE ACCOUNT" is observable.
cat > "${stub_dir}/sudo" <<'EOF'
#!/bin/bash
printf '%s\n' "SUDO $*" >> "${VIRT_INSTALL_LOG}.sudo"
args=()
while [ "$#" -gt 0 ]; do
  if [ "$1" = "-u" ]; then shift 2; continue; fi
  if [ "$1" = "--" ]; then shift; break; fi
  args+=("$1"); shift
done
exec "${args[@]}" "$@"
EOF

## tar: honor --extract --xz --file ARCHIVE --directory DIR by unpacking a FAKE inner tree into DIR
## -- a *.qcow2.libvirt.xz is a tar.xz holding the disk beside a libvirt XML + license files, so the
## stub mirrors that shape (license, xml, and the actual disk.qcow2 the lib selects). Records argv.
cat > "${stub_dir}/tar" <<'EOF'
#!/bin/bash
printf '%s\n' "$*" >> "${TAR_LOG}"
dir=""; arc=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --directory) dir="$2"; shift 2 ;;
    --file) arc="$2"; shift 2 ;;
    *) shift ;;
  esac
done
[ -n "${dir}" ] || exit 2
qfi() { { printf '%s' 'QFI'; printf '\xfb\x00\x00\x00'; } > "$1"; }
## A Whonix archive packs the Gateway + the Workstation disk (the pair ships in one tar.xz); any
## other archive is a single-disk image. Mirror both shapes so the ingest selects the right set.
case "$(basename -- "${arc}")" in
  *[Ww]honix*)
    printf '%s\n' 'license' > "${dir}/WHONIX_LICENSE"
    printf '%s\n' '<domain/>' > "${dir}/Whonix-Gateway.xml"
    printf '%s\n' '<domain/>' > "${dir}/Whonix-Workstation.xml"
    qfi "${dir}/Whonix-Gateway-CLI.qcow2"
    qfi "${dir}/Whonix-Workstation-CLI.qcow2"
    ;;
  *)
    printf '%s\n' 'license' > "${dir}/LICENSE_AGREEMENT"
    printf '%s\n' '<domain/>' > "${dir}/image.xml"
    qfi "${dir}/disk.qcow2"
    ;;
esac
exit 0
EOF

## qemu-img: record argv; CREATE the overlay file named after the trailing `--` arg so downstream
## ops (probe, remove) have a real file.
cat > "${stub_dir}/qemu-img" <<'EOF'
#!/bin/bash
printf '%s\n' "$*" >> "${QEMU_IMG_LOG}"
out=""
prev=""
for a in "$@"; do [ "${prev}" = "--" ] && out="${a}"; prev="${a}"; done
[ -n "${out}" ] && : > "${out}"
exit 0
EOF

## qemu-image-self-contained: record (IMG FORMAT [ALLOWED]); always pass.
cat > "${stub_dir}/qemu-image-self-contained" <<'EOF'
#!/bin/bash
printf '%s\n' "$*" >> "${PROBE_LOG}"
exit 0
EOF

## virt-install: record argv; succeed.
cat > "${stub_dir}/virt-install" <<'EOF'
#!/bin/bash
printf '%s\n' "$*" >> "${VIRT_INSTALL_LOG}"
exit 0
EOF

## ps: emit the controlled response (empty = no running domain; a line names a clashing guest).
cat > "${stub_dir}/ps" <<'EOF'
#!/bin/bash
cat -- "${PS_RESPONSE}" 2>/dev/null || true
EOF

chmod +x "${stub_dir}"/*
export PATH="${stub_dir}:${PATH}"
## Point the lib's overridable binaries + probe at the stubs.
export TAR="${stub_dir}/tar"
export QEMU_IMG="${stub_dir}/qemu-img"
export VIRT_INSTALL="${stub_dir}/virt-install"
export QEMU_IMAGE_SELF_CONTAINED="${stub_dir}/qemu-image-self-contained"

## A frozen archive with the required compound suffix.
archive="${work}/kicksecure-cli.qcow2.libvirt.xz"
printf '%s\n' 'compressed-bytes' > "${archive}"
base_dir="${work}/base"
overlay_dir="${work}/overlay"
install -d -- "${overlay_dir}"

## ---------------------------------------------------------------------------
## kvm_ingest_base
## ---------------------------------------------------------------------------

## wrong extension is rejected (rc 2), before any tar.
ib_rc=0
kvm_ingest_base "${work}/notadisk.img" "${base_dir}" >/dev/null 2>&1 || ib_rc=$?
assert "ingest rejects a non-.qcow2.libvirt.xz archive (rc 2)" test "${ib_rc}" -eq 2

## happy path: unpacks the tar.xz into a per-image subdir, selects the inner *.qcow2 disk as the
## base, probes it self-contained as its pinned (qcow2) format.
base="$(kvm_ingest_base "${archive}" "${base_dir}")"
assert "ingest returns the inner disk under a per-image subdir" \
   test "${base}" = "${base_dir}/kicksecure-cli/disk.qcow2"
assert "ingest created the base file" test -s "${base}"
assert "ingest invoked tar --extract --xz on the archive" \
   grep --quiet --fixed-strings -- "--extract --xz --file ${archive}" "${TAR_LOG}"
## base is READ-ONLY (0444) -- a writer can only open it as a backing file.
assert "ingest left the base mode 0444 (read-only)" test "$(stat -c '%a' -- "${base}")" = '444'
assert "ingest probed the inner disk self-contained (qcow2)" \
   grep --quiet --fixed-strings -- "${base} qcow2" "${PROBE_LOG}"

## idempotent: a second ingest reuses the extracted inner disk without re-running tar.
true >| "${TAR_LOG}"
base2="$(kvm_ingest_base "${archive}" "${base_dir}")"
assert "ingest is idempotent (same base path)" test "${base2}" = "${base}"
assert "ingest reuse does NOT re-run tar" test ! -s "${TAR_LOG}"

## ---------------------------------------------------------------------------
## kvm_make_overlay
## ---------------------------------------------------------------------------

true >| "${QEMU_IMG_LOG}"; true >| "${PROBE_LOG}"
overlay="$(kvm_make_overlay "${base}" "${me_acct}" "${overlay_dir}" somedom)"
assert "overlay path is <dir>/<name>.overlay.qcow2" test "${overlay}" = "${overlay_dir}/somedom.overlay.qcow2"
assert "overlay create pins -f qcow2 -b BASE -F qcow2" \
   grep --quiet --fixed-strings -- "create -f qcow2 -b ${base} -F qcow2 -- ${overlay}" "${QEMU_IMG_LOG}"
assert "overlay probed self-contained over the one allowed base" \
   grep --quiet --fixed-strings -- "${overlay} qcow2 ${base}" "${PROBE_LOG}"
## base stays read-only after the overlay is laid over it (backing-only).
assert "base still 0444 after overlay create" test "$(stat -c '%a' -- "${base}")" = '444'

## ---------------------------------------------------------------------------
## kvm_virt_install: firmware legs + injection guard
## ---------------------------------------------------------------------------

true >| "${VIRT_INSTALL_LOG}"
LIBVIRT_DEFAULT_URI='qemu:///session' kvm_virt_install "${me_acct}" dombios "${overlay}" bios 21000
assert "virt-install bios: --import present" \
   grep --quiet --fixed-strings -- '--import' "${VIRT_INSTALL_LOG}"
assert "virt-install bios: --disk path=OVERLAY,format=qcow2" \
   grep --quiet --fixed-strings -- "--disk path=${overlay},format=qcow2,bus=sata" "${VIRT_INSTALL_LOG}"
assert "virt-install bios: NO --boot uefi (SeaBIOS default)" \
   file_lacks "--boot uefi" "${VIRT_INSTALL_LOG}"
assert "virt-install bios: connects qemu:///session" \
   grep --quiet --fixed-strings -- '--connect qemu:///session' "${VIRT_INSTALL_LOG}"

true >| "${VIRT_INSTALL_LOG}"
LIBVIRT_DEFAULT_URI='qemu:///session' kvm_virt_install "${me_acct}" domefi "${overlay}" efi 21001
assert "virt-install efi: adds --boot uefi" \
   grep --quiet --fixed-strings -- '--boot uefi' "${VIRT_INSTALL_LOG}"

## an injection char in the overlay path is refused (rc 2), never passed to --disk.
vi_rc=0
kvm_virt_install "${me_acct}" domx "/a,b.overlay.qcow2" bios 21002 >/dev/null 2>&1 || vi_rc=$?
assert "virt-install refuses an injection overlay path (rc 2)" test "${vi_rc}" -eq 2

## ---------------------------------------------------------------------------
## kvm_ingest_disks: enumerate EVERY inner disk (single vs Whonix pair)
## ---------------------------------------------------------------------------

## A Whonix archive unpacks to TWO disks (Gateway + Workstation); kvm_ingest_disks returns both,
## sorted, each staged 0444 + self-contained-probed. A single-image archive returns exactly one.
whonix_archive="${work}/whonix-cli.qcow2.libvirt.xz"
printf '%s\n' 'compressed-bytes' > "${whonix_archive}"
pair_base_dir="${work}/pairbase"
mapfile -t pair_disks < <(kvm_ingest_disks "${whonix_archive}" "${pair_base_dir}")
assert "ingest_disks returns BOTH pair disks" test "${#pair_disks[@]}" -eq 2
assert "ingest_disks lists the Gateway first (sorted)" \
   test "${pair_disks[0]}" = "${pair_base_dir}/whonix-cli/Whonix-Gateway-CLI.qcow2"
assert "ingest_disks lists the Workstation second" \
   test "${pair_disks[1]}" = "${pair_base_dir}/whonix-cli/Whonix-Workstation-CLI.qcow2"
assert "ingest_disks staged the Gateway disk 0444" test "$(stat -c '%a' -- "${pair_disks[0]}")" = '444'
assert "ingest_disks on a single-image archive returns exactly one disk" \
   test "$(kvm_ingest_disks "${archive}" "${work}/onebase" | wc -l)" -eq 1

## ---------------------------------------------------------------------------
## rt_kvm_disk_role + role-aware rt_kvm_boot_markers
## ---------------------------------------------------------------------------

assert "disk_role: Gateway filename -> gateway" \
   test "$(rt_kvm_disk_role /x/Whonix-Gateway-CLI-1.Intel_AMD64.qcow2)" = gateway
assert "disk_role: Workstation filename -> workstation" \
   test "$(rt_kvm_disk_role /x/Whonix-Workstation-LXQt-1.Intel_AMD64.qcow2)" = workstation
assert "disk_role: a single-image (Kicksecure) disk -> empty" \
   test -z "$(rt_kvm_disk_role /x/Kicksecure-CLI-1.Intel_AMD64.qcow2)"

## A Gateway is headless -> login marker EVEN under an lxqt pair; a Workstation uses the interface
## marker; the LABEL is role-prefixed so a pair's two disks write DISTINCT flat shot filenames.
interface='lxqt'
rt_kvm_boot_markers gateway
assert "markers: gateway under lxqt still expects a login (headless)" \
   test "${rt_kvm_markers[*]}" = '--expect gateway-login=login:|log ?in:'
rt_kvm_boot_markers workstation
assert "markers: lxqt workstation expects the desktop greeter" \
   grep --quiet --fixed-strings -- 'workstation-desktop=' <<< "${rt_kvm_markers[*]}"
interface='cli'
rt_kvm_boot_markers ''
assert "markers: a single-image cli disk keeps the plain (unprefixed) login label" \
   test "${rt_kvm_markers[*]}" = '--expect login=login:|log ?in:'

## ---------------------------------------------------------------------------
## rt_kvm_host_liveness: host pid ns + process-wide name clash
## ---------------------------------------------------------------------------

## clean ps (empty response) + systemd PID1 -> passes.
true >| "${PS_RESPONSE}"
lv_rc=0
rt_kvm_host_liveness "${me_acct}" dist-ai-kvm-fresh || lv_rc=$?
assert "liveness passes with no clash on a systemd host" test "${lv_rc}" -eq 0

## a process-wide qemu naming the domain -> REFUSE (SETUP_RC).
printf '%s\n' "qemu-system-x86_64 -name guest=dist-ai-kvm-clash,debug-threads=on -machine q35" >| "${PS_RESPONSE}"
cl_rc=0; cl_out=''
cl_out="$( rt_kvm_host_liveness "${me_acct}" dist-ai-kvm-clash 2>&1 )" || cl_rc=$?
assert "liveness refuses a process-wide domain-name clash (SETUP_RC)" test "${cl_rc}" -eq 2
assert "liveness clash message says ALREADY running" \
   grep --quiet --fixed-strings -- 'ALREADY running' <<< "${cl_out}"

## ---------------------------------------------------------------------------
## coexistence: base untouched by overlay removal
## ---------------------------------------------------------------------------

assert "base present before removal" test -f "${base}"
kvm_remove_overlay "${me_acct}" "${overlay}"
assert "overlay removed" test ! -e "${overlay}"
assert "base UNTOUCHED by overlay removal" test -f "${base}"
assert "base still 0444 after removal" test "$(stat -c '%a' -- "${base}")" = '444'

## ---------------------------------------------------------------------------
## rt_lane_kvm_boot: both firmware legs -> two target-tagged publishes + firmware evidence
## ---------------------------------------------------------------------------

## getent: resolve the account home to a writable dir (the lane puts the overlay dir there).
acchome="${work}/acchome"
install -d -- "${acchome}"
cat > "${stub_dir}/getent" <<EOF
#!/bin/bash
[ "\$1" = passwd ] && printf '%s\n' "acct:x:1000:1000::${acchome}:/bin/bash"
exit 0
EOF
## virsh: dumpxml emits EFI markers for an -efi domain, plain SeaBIOS for others (firmware
## evidence); destroy/undefine just succeed (teardown).
cat > "${stub_dir}/virsh" <<'EOF'
#!/bin/bash
sub=""
for a in "$@"; do case "$a" in dumpxml|destroy|undefine) sub="$a"; dom_next=1; continue;; esac
  if [ "${dom_next:-}" = 1 ]; then dom="$a"; dom_next=0; fi; done
if [ "${sub}" = dumpxml ]; then
  case "${dom}" in
    *-efi) printf '%s\n' "<domain><os firmware='efi'><loader>/usr/share/OVMF/OVMF_CODE.fd</loader></os><nvram>/x.fd</nvram></domain>" ;;
    *) printf '%s\n' "<domain><os><type>hvm</type></os></domain>" ;;
  esac
fi
exit 0
EOF
## kvm-boot-ocr driver stub: record the --domain it booted (so a pair test can prove BOTH the GW
## and the WS domain booted), write a frame named by the --expect LABEL (role-prefixed -> distinct
## flat filenames for a pair), and succeed (a booted-to-login PASS).
cat > "${stub_dir}/kvm-boot-ocr-stub" <<'EOF'
#!/bin/bash
sd=""; dom=""; lbl="login"
while [ "$#" -gt 0 ]; do
  case "$1" in
    --shot-dir) sd="$2"; shift 2 ;;
    --domain) dom="$2"; shift 2 ;;
    --expect) lbl="${2%%=*}"; shift 2 ;;
    *) shift ;;
  esac
done
printf '%s\n' "${dom}" >> "${OCR_LOG}"
[ -n "${sd}" ] && printf '%s\n' PNGDATA > "${sd}/01-${lbl}.png"
exit 0
EOF
## A variant that FAILS only for a Workstation domain: proves a pair cell passes iff BOTH boot.
cat > "${stub_dir}/kvm-boot-ocr-wsfail" <<'EOF'
#!/bin/bash
sd=""; dom=""; lbl="login"
while [ "$#" -gt 0 ]; do
  case "$1" in
    --shot-dir) sd="$2"; shift 2 ;;
    --domain) dom="$2"; shift 2 ;;
    --expect) lbl="${2%%=*}"; shift 2 ;;
    *) shift ;;
  esac
done
printf '%s\n' "${dom}" >> "${OCR_LOG}"
[ -n "${sd}" ] && printf '%s\n' PNGDATA > "${sd}/01-${lbl}.png"
case "${dom}" in *-workstation) exit 1 ;; esac
exit 0
EOF
chmod +x "${stub_dir}/getent" "${stub_dir}/virsh" "${stub_dir}/kvm-boot-ocr-stub" "${stub_dir}/kvm-boot-ocr-wsfail"

## Record every publish argv (function override beats the sourced real publisher).
lane_pub_log="${work}/lane-publish.log"
true >| "${lane_pub_log}"
# shellcheck disable=SC2317  ## invoked indirectly by rt_publish_result
image_test_results_publish() { printf '%s\n' "$*" >> "${lane_pub_log}"; printf '%s\n' '/pub'; }

## Drive the lane. target/guest/interface/kvm_disk/base+overlay dirs are the lane's globals; the
## shot-gate image tools are stubbed true (their own suites cover them -- here we pin lane WIRING).
target='kvm'
guest='kicksecure'
interface='cli'
kvm_disk="${archive}"
rt_kvm_base_dir="${base_dir}"
VIRSH="${stub_dir}/virsh"
DM_KVM_BOOT_OCR="${stub_dir}/kvm-boot-ocr-stub"
LIBVIRT_DEFAULT_URI='qemu:///session'
true >| "${PS_RESPONSE}"
lane_rc=0
IMAGE_BLANK_CHECK='true' IMAGE_DUP_CHECK='true' \
   rt_lane_kvm_boot "${me_acct}" 2490-g7911fc2 >/dev/null 2>&1 || lane_rc=$?
assert "lane returns 0 when both legs boot to login" test "${lane_rc}" -eq 0
assert "lane published exactly TWO cells (bios + efi)" test "$(wc -l < "${lane_pub_log}")" -eq 2
assert "lane published the BIOS cell (-bios-kvm subtree)" \
   grep --quiet --fixed-strings -- 'kicksecure-cli-bios-kvm-2490-g7911fc2' "${lane_pub_log}"
assert "lane published the EFI cell (-efi-kvm subtree)" \
   grep --quiet --fixed-strings -- 'kicksecure-cli-efi-kvm-2490-g7911fc2' "${lane_pub_log}"
assert "lane kept --lane clean for BIOS (no -kvm)" \
   grep --quiet --fixed-strings -- '--lane kicksecure-cli-bios ' "${lane_pub_log}"
assert "lane forwarded --target kvm on both cells" \
   test "$(grep -c -- '--target kvm' "${lane_pub_log}")" -eq 2
## firmware evidence: declared matches detected (bios->BIOS, efi->EFI via dumpxml) -> match true.
assert "lane records firmware declared bios on the BIOS cell" \
   grep --quiet --fixed-strings -- '--env-firmware-declared bios' "${lane_pub_log}"
assert "lane records firmware declared efi on the EFI cell" \
   grep --quiet --fixed-strings -- '--env-firmware-declared efi' "${lane_pub_log}"
assert "lane records firmware match true (declared == detected) on both cells" \
   test "$(grep -c -- '--env-firmware-match true' "${lane_pub_log}")" -eq 2
unset -f image_test_results_publish

## ---------------------------------------------------------------------------
## rt_lane_kvm_boot PAIR: a Whonix archive boots GW+WS into ONE whonix cell per firmware
## ---------------------------------------------------------------------------

image_test_results_publish() { printf '%s\n' "$*" >> "${lane_pub_log}"; printf '%s\n' '/pub'; }
true >| "${lane_pub_log}"; true >| "${OCR_LOG}"
guest='whonix'
interface='cli'
kvm_disk="${whonix_archive}"
rt_kvm_base_dir="${pair_base_dir}"
plane_rc=0
IMAGE_BLANK_CHECK='true' IMAGE_DUP_CHECK='true' \
   rt_lane_kvm_boot "${me_acct}" 2490-g7911fc2 >/dev/null 2>&1 || plane_rc=$?
assert "pair lane returns 0 when GW+WS both boot" test "${plane_rc}" -eq 0
## ONE whonix-<iface> cell per firmware (the VBox convention), NOT a cell per disk.
assert "pair lane publishes exactly TWO cells (one whonix cell per firmware)" \
   test "$(wc -l < "${lane_pub_log}")" -eq 2
assert "pair lane publishes a single whonix-cli BIOS cell" \
   grep --quiet --fixed-strings -- 'whonix-cli-bios-kvm-2490-g7911fc2' "${lane_pub_log}"
assert "pair lane keeps --lane clean (whonix-cli-bios, no -kvm)" \
   grep --quiet --fixed-strings -- '--lane whonix-cli-bios ' "${lane_pub_log}"
## BOTH disks booted: the GW and the WS domain each reached kvm-boot-ocr, under each firmware.
assert "pair lane booted the Gateway domain" \
   grep --quiet --fixed-strings -- 'dist-ai-kvm-whonix-cli-2490-g7911fc2-bios-gateway' "${OCR_LOG}"
assert "pair lane booted the Workstation domain" \
   grep --quiet --fixed-strings -- 'dist-ai-kvm-whonix-cli-2490-g7911fc2-efi-workstation' "${OCR_LOG}"
assert "pair lane booted FOUR domains total (GW+WS x 2 firmwares)" \
   test "$(wc -l < "${OCR_LOG}")" -eq 4

## A cell passes iff ALL its disks boot: fail only the Workstation -> the whonix cell is FAIL.
true >| "${lane_pub_log}"; true >| "${OCR_LOG}"
DM_KVM_BOOT_OCR="${stub_dir}/kvm-boot-ocr-wsfail"
wsf_rc=0
IMAGE_BLANK_CHECK='true' IMAGE_DUP_CHECK='true' \
   rt_lane_kvm_boot "${me_acct}" 2490-g7911fc2 >/dev/null 2>&1 || wsf_rc=$?
assert "pair lane returns NONZERO when the Workstation fails to boot" test "${wsf_rc}" -ne 0
assert "pair lane still booted the Gateway (GW ok, WS failed)" \
   grep --quiet --fixed-strings -- '-bios-gateway' "${OCR_LOG}"
assert "pair FAIL cell is still PUBLISHED, not skipped (two cells)" \
   test "$(wc -l < "${lane_pub_log}")" -eq 2
DM_KVM_BOOT_OCR="${stub_dir}/kvm-boot-ocr-stub"
unset -f image_test_results_publish

printf '%s\n' "" "${pass} pass, ${fail} fail, 0 skip"
[ "${fail}" -eq 0 ] || exit 1
