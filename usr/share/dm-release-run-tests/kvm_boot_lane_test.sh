#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Pins the native-KVM disk-image boot producer (dm-release-run + kvm-image-ingest.bsh):
##   - kvm_ingest_base: untars a *.qcow2.libvirt.xz, stages the inner disk as a read-only (0444) base, rejects a
##     wrong extension / unreadable archive, and asserts the base is self-contained.
##   - kvm_ingest_disks: enumerates EVERY inner disk -- one for Kicksecure, the Gateway + the
##     Workstation for a Whonix pair archive -- each staged 0444 + self-contained-probed.
##   - rt_kvm_disk_role + rt_kvm_boot_markers: INTERFACE decides the marker (a cli pair -> login on
##     both roles; an lxqt pair -> desktop on both, the Gateway too), role-prefixed LABELs so a
##     pair's shots stay distinct.
##   - kvm_make_overlay: qemu-img create -f qcow2 -b BASE -F qcow2 AS THE ACCOUNT; the base is
##     opened ONLY as a backing file (never rw); the overlay is probed self-contained over the base.
##   - kvm_ingest_xml_for + kvm_define_domain: FAITHFULLY `virsh define` the SHIPPED domain XML AS
##     THE ACCOUNT, domrename to a unique name, virt-xml re-point the disk at the overlay; --boot
##     uefi ONLY for the efi leg (bios = shipped SeaBIOS default); an injection overlay path refused.
##   - rt_lane_kvm_boot: single-image + Whonix PAIR (GW+WS -> one whonix-<iface> cell per firmware,
##     passes iff BOTH boot); both firmware legs; clean --lane + -kvm subtree + --target kvm.
##   - rt_kvm_host_liveness: requires the HOST pid namespace (systemd PID1) and refuses a
##     process-wide domain-NAME clash (a stubbed ps reporting the name).
##   - base is UNTOUCHED by overlay create + removal (coexistence invariant).
## Sources the REAL script define-only (EOF guard); no VM, no root, no network -- tar/qemu-img/
## virsh/virt-xml/qemu-image-self-contained/sudo/ps are RECORDING stubs on PATH.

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
## $1 lowercase ERE, $2 OCR text: match the way gui_wait_for does ([[ "${text,,}" =~ regex ]]).
re_match() { [[ "${2,,}" =~ $1 ]]; }
re_nomatch() { ! [[ "${2,,}" =~ $1 ]]; }

## The per-archive extract subdir is keyed by the archive's CONTENT (sha256 of the bytes), so the
## expected dir is <stem>.<12-hex hash>. Mirror the lib EXACTLY: sha256 the RESOLVED target (not $1,
## so a symlink keys by its target's content), first 12 hex. Content-addressing re-keys on ANY byte
## change and reuses identical content regardless of path/mtime/inode -- a metadata key could not.
srcid() {
   local r h
   r="$(realpath -- "$1")"
   h="$(sha256sum -- "${r}")"
   printf '%s' "${h:0:12}"
}

## The account the stubbed sudo drops to == this (unprivileged) test user. $USER is a login-shell
## convenience and may be UNSET under nounset in CI/cron; id -un is the robust source.
me_acct="$(id -un)"

work="$(mktemp --directory --tmpdir dmrt-kvmboot.XXXXXX)"
export DM_STAGE_DIR="${work}"
# shellcheck disable=SC2317  ## runs via the EXIT trap
cleanup() {
   ## Reap any still-blocked fake-qemu stand-ins FIRST, so an early exit (a failed assert under
   ## errexit, a mid-lane error) cannot leak them -- they block on a FIFO read and would otherwise
   ## outlive the test. Populated at spawn in the reclaim canary; unset elsewhere. `|| true`: by the
   ## time the EXIT trap runs they are usually ALREADY reaped, so kill returns 1 -- which under the
   ## script's errexit would otherwise become the shell's exit status.
   if [ -n "${RECLAIM_REAP_PIDS:-}" ]; then
      # shellcheck disable=SC2086  ## intentional word-split: a space-separated pid list -> separate args
      builtin kill -KILL ${RECLAIM_REAP_PIDS} 2>/dev/null || true
   fi
   safe-rm --recursive --force -- "${work}"
}
trap cleanup EXIT

stub_dir="${work}/bin"
install -d -- "${stub_dir}"
export QEMU_IMG_LOG="${work}/qemu-img.log"
export VIRSH_LOG="${work}/virsh.log"
export VIRT_XML_LOG="${work}/virt-xml.log"
export TAR_LOG="${work}/tar.log"
export PROBE_LOG="${work}/probe.log"
export PS_RESPONSE="${work}/ps.response"
export OCR_LOG="${work}/ocr.log"
export SUDO_LOG="${work}/sudo.log"
true >| "${QEMU_IMG_LOG}"; true >| "${VIRSH_LOG}"; true >| "${VIRT_XML_LOG}"; true >| "${TAR_LOG}"
true >| "${PROBE_LOG}"; true >| "${PS_RESPONSE}"; true >| "${OCR_LOG}"; true >| "${SUDO_LOG}"

## sudo: drop `-u <user>` and a leading `--`, run the rest as THIS user (no root needed). Records
## that the drop happened so "AS THE ACCOUNT" is observable.
cat > "${stub_dir}/sudo" <<'EOF'
#!/bin/bash
printf '%s\n' "SUDO $*" >> "${SUDO_LOG}"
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
    printf '%s\n' '<domain><name>Whonix-Gateway</name></domain>' > "${dir}/Whonix-Gateway.xml"
    printf '%s\n' '<domain><name>Whonix-Workstation</name></domain>' > "${dir}/Whonix-Workstation.xml"
    qfi "${dir}/Whonix-Gateway-CLI.qcow2"
    qfi "${dir}/Whonix-Workstation-CLI.qcow2"
    ;;
  *)
    printf '%s\n' 'license' > "${dir}/LICENSE_AGREEMENT"
    printf '%s\n' '<domain><name>Kicksecure</name></domain>' > "${dir}/image.xml"
    qfi "${dir}/disk.qcow2"
    ;;
esac
## Simulate a RESTRICTIVE root umask: the real tar runs --no-same-permissions, so the XML lands with
## the umask's bits. Make them owner-only (0600) so the extract's a+r fix is what makes them
## account-readable; the test user still owns+reads them, so xml_for's root-side -r check passes.
chmod 0600 -- "${dir}"/*.xml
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

## virsh: record argv. dumpxml emits EFI markers for an -efi domain, plain SeaBIOS otherwise
## (firmware evidence); define/domrename/start/destroy/undefine just succeed (recorded for the
## faithful-define assertions + teardown).
cat > "${stub_dir}/virsh" <<'EOF'
#!/bin/bash
printf '%s\n' "$*" >> "${VIRSH_LOG}"
sub=""; dom=""; dom_next=0
for a in "$@"; do
  case "$a" in
    define|domrename|start|dumpxml|destroy|undefine|list) [ -z "${sub}" ] && sub="$a"; dom_next=1; continue ;;
  esac
  if [ "${dom_next}" = 1 ]; then dom="$a"; dom_next=0; fi
done
if [ "${sub}" = list ]; then
  ## Drives the teardown stop-gate canary. FAKE_LIST_FAIL=1 simulates a libvirt/connection failure
  ## (non-zero exit -> the gate must FAIL CLOSED). FAKE_ACTIVE_FILE (re-read EACH call) lets a test
  ## FLIP a domain active->stopped mid-run (the kill-reclaim canary truncates it on SIGKILL);
  ## otherwise print FAKE_ACTIVE (the static active-domain list).
  [ -n "${FAKE_LIST_FAIL:-}" ] && exit 1
  if [ -n "${FAKE_ACTIVE_FILE:-}" ] && [ -e "${FAKE_ACTIVE_FILE}" ]; then
    cat -- "${FAKE_ACTIVE_FILE}"
  else
    printf '%s\n' "${FAKE_ACTIVE:-}"
  fi
fi
if [ "${sub}" = dumpxml ]; then
  case "${dom}" in
    *-efi | *-efi-*) printf '%s\n' "<domain><os firmware='efi'><loader>/usr/share/OVMF/OVMF_CODE.fd</loader></os><nvram>/x.fd</nvram></domain>" ;;
    *) printf '%s\n' "<domain><os><type>hvm</type></os></domain>" ;;
  esac
fi
exit 0
EOF

## virt-xml: record argv; succeed (the disk re-point + EFI loader edits).
cat > "${stub_dir}/virt-xml" <<'EOF'
#!/bin/bash
printf '%s\n' "$*" >> "${VIRT_XML_LOG}"
exit 0
EOF

## ps: emit the controlled response. Two readers with DIFFERENT -eo layouts: rt_kvm_host_liveness
## uses `comm=,args=` (PS_RESPONSE; empty = no running domain, a line names a clashing guest);
## rt_kvm_domain_kill uses `pid=,comm=` (PS_KILL_RESPONSE; a `<pid> qemu-system...` line is a
## candidate qemu, then CONFIRMED by matching its real /proc/<pid>/cmdline). Serve by the requested
## layout so one scan clash-detects while the other extracts candidate pids.
cat > "${stub_dir}/ps" <<'EOF'
#!/bin/bash
case "$*" in
  *pid=*) cat -- "${PS_KILL_RESPONSE:-/dev/null}" 2>/dev/null || true ;;
  *)      cat -- "${PS_RESPONSE}" 2>/dev/null || true ;;
esac
EOF

chmod +x "${stub_dir}"/*
export PATH="${stub_dir}:${PATH}"
## Point the lib's overridable binaries + probe at the stubs.
export TAR="${stub_dir}/tar"
export QEMU_IMG="${stub_dir}/qemu-img"
export VIRSH="${stub_dir}/virsh"
export VIRT_XML="${stub_dir}/virt-xml"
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
kvm_ingest_base "${work}/notadisk.img" "${base_dir}" "${me_acct}" >/dev/null 2>&1 || ib_rc=$?
assert "ingest rejects a non-.qcow2.libvirt.xz archive (rc 2)" test "${ib_rc}" -eq 2

## happy path: unpacks the tar.xz into a per-image subdir, selects the inner *.qcow2 disk as the
## base, probes it self-contained as its pinned (qcow2) format.
base="$(kvm_ingest_base "${archive}" "${base_dir}" "${me_acct}")"
assert "ingest returns the inner disk under a per-image subdir" \
   test "${base}" = "${base_dir}/kicksecure-cli.$(srcid "${archive}")/disk.qcow2"
assert "ingest created the base file" test -s "${base}"
## tar as root must NOT restore archived ownership/permissions (no setuid/device plant).
## tar reads the REALPATH'd target (kvm-image-ingest extracts ${resolved}, not the ${archive} arg),
## so assert on that -- a symlinked work dir would make a literal ${archive} grep spuriously fail.
assert "ingest invoked tar --extract --xz with --no-same-owner --no-same-permissions" \
   grep --quiet --fixed-strings -- "--extract --xz --no-same-owner --no-same-permissions --file $(realpath -- "${archive}")" "${TAR_LOG}"
## base is READ-ONLY (0444) -- a writer can only open it as a backing file.
assert "ingest left the base mode 0444 (read-only)" test "$(stat -c '%a' -- "${base}")" = '444'
assert "ingest probed the inner disk self-contained (qcow2)" \
   grep --quiet --fixed-strings -- "${base} qcow2" "${PROBE_LOG}"
## the self-contained probe runs AS THE ACCOUNT (sudo -u), never root -- a root probe reads a
## session image as a different user than the one that will own the domain.
assert "ingest probed the inner disk AS THE ACCOUNT (sudo -u ... -- probe)" \
   grep --quiet --fixed-strings -- "SUDO -u ${me_acct} -- ${QEMU_IMAGE_SELF_CONTAINED}" "${SUDO_LOG}"

## idempotent: a second ingest reuses the extracted (atomically published) tree without re-running tar.
true >| "${TAR_LOG}"
base2="$(kvm_ingest_base "${archive}" "${base_dir}" "${me_acct}")"
assert "ingest is idempotent (same base path)" test "${base2}" = "${base}"
assert "ingest reuse does NOT re-run tar" test ! -s "${TAR_LOG}"

## Canary (finding 2): a derivative-maker REBUILD lands a new archive at the SAME path. Its content
## and/or mtime differ, so the srcid (path + size + mtime) must change and the lib must RE-EXTRACT,
## never serve the PREVIOUS build's stale disk under the new run (a stale-disk false verdict). The
## pre-fix path-only key skips extraction here and returns the OLD base. Use a DEDICATED archive +
## base dir (never the shared ${archive}, which the cache-reuse test below re-ingests unchanged).
rb_archive="${work}/rebuild-kicksecure-cli.qcow2.libvirt.xz"
rb_base_dir="${work}/rebuild-base"
printf '%s\n' 'first-build-compressed-bytes' > "${rb_archive}"
rb_base1="$(kvm_ingest_base "${rb_archive}" "${rb_base_dir}" "${me_acct}")"
## (a) CHANGED content (and length): re-key + re-extract.
true >| "${TAR_LOG}"
printf '%s\n' 'rebuilt-compressed-bytes-of-a-different-length-than-the-first-write' > "${rb_archive}"
rb_base2="$(kvm_ingest_base "${rb_archive}" "${rb_base_dir}" "${me_acct}")"
assert "rebuild (changed content) re-keys the base (fresh srcid)" test "${rb_base2}" != "${rb_base1}"
assert "rebuild (changed content) matches the content srcid" \
   test "${rb_base2}" = "${rb_base_dir}/rebuild-kicksecure-cli.$(srcid "${rb_archive}")/disk.qcow2"
assert "rebuild (changed content) RE-RAN tar (not a stale skip)" test -s "${TAR_LOG}"
## (b) DIFFERENT content at the SAME byte length (an in-place rewrite): still re-keys (bytes changed).
true >| "${TAR_LOG}"
rb_sz="$(stat --format='%s' -- "${rb_archive}")"
head -c "${rb_sz}" /dev/zero | tr '\0' 'Z' >| "${rb_archive}"
rb_base3="$(kvm_ingest_base "${rb_archive}" "${rb_base_dir}" "${me_acct}")"
assert "in-place same-length DIFFERENT-content rewrite re-keys" test "${rb_base3}" != "${rb_base2}"
assert "in-place different-content rewrite RE-RAN tar (no stale-disk reuse)" test -s "${TAR_LOG}"
## (c) DISCRIMINATOR (content-addressed, not metadata): IDENTICAL content re-emitted with ONLY a new
## mtime must REUSE the cache -- same content srcid, NO re-extract. A metadata key (size+mtime+ctime+
## inode) would wrongly re-extract on the mtime bump. This proves the key is the BYTES: different
## bytes always yield a different key, so an in-place same-size rewrite can never serve a stale disk
## (the failure a metadata key has, because GNU cp reuses the inode and -p keeps mtime within a second).
true >| "${TAR_LOG}"
touch --date='2037-06-01T00:00:00Z' -- "${rb_archive}"
rb_base4="$(kvm_ingest_base "${rb_archive}" "${rb_base_dir}" "${me_acct}")"
assert "identical-content re-emit (new mtime) REUSES the base (content-addressed, not metadata)" \
   test "${rb_base4}" = "${rb_base3}"
assert "identical-content re-emit did NOT re-run tar (cache reuse)" test ! -s "${TAR_LOG}"

## Canary (finding 3): the srcid guard must fail closed on a realpath failure EVEN WITHOUT the
## caller's pipefail. kvm-image-ingest.bsh deliberately sets no strict-mode (it must not leak into a
## sourcing shell), so it must not DEPEND on the caller's pipefail either. The pre-fix
## `realpath | sha256sum | cut || return 2` only catches realpath's failure when pipefail is ON (both
## current callers set it -- a latent coupling, not a live bug). With pipefail OFF the pipe's exit is
## sha256sum succeeding on empty stdin (digest e3b0c442...), so the guard is bypassed and a bogus
## extract dir is published. Reproduce that condition (pipefail OFF); the fix (separate command
## substitutions with explicit rc checks) returns 2 regardless of pipefail.
f3_rc=0
# shellcheck disable=SC2317  ## invoked indirectly inside the sourced kvm_ingest_extract
realpath() { return 1; }
set +o pipefail
kvm_ingest_extract "${rb_archive}" "${rb_base_dir}" >/dev/null 2>&1 || f3_rc=$?
set -o pipefail
unset -f realpath
assert "srcid fails closed when realpath fails, even without caller pipefail (rc 2)" test "${f3_rc}" -eq 2
assert "no extract dir keyed by the empty-stdin digest e3b0c44298fc" \
   test ! -d "${rb_base_dir}/rebuild-kicksecure-cli.e3b0c44298fc"

## Canary (hash the RESOLVED target, not the link path): ingest via a STABLE symlink, then REBUILD the
## target behind it (symlink untouched) with DIFFERENT content. The srcid must re-key -- the key is the
## target's bytes (realpath, then sha256 of the resolved path), so a `latest -> build-N` symlink keys by
## whatever it currently points at, and a rebuilt target is served fresh, never the previous build's disk.
sl_target="${work}/sl-target-kicksecure-cli.qcow2.libvirt.xz"
sl_link="${work}/sl-latest-kicksecure-cli.qcow2.libvirt.xz"
sl_base_dir="${work}/sl-base"
printf '%s\n' 'symlink-first-build-bytes' > "${sl_target}"
ln --symbolic -- "${sl_target}" "${sl_link}"
sl_base1="$(kvm_ingest_base "${sl_link}" "${sl_base_dir}" "${me_acct}")"
true >| "${TAR_LOG}"
printf '%s\n' 'symlink-rebuilt-bytes-of-a-different-length-than-the-first-write' > "${sl_target}"
touch --date='2037-02-02T00:00:00Z' -- "${sl_target}"
sl_base2="$(kvm_ingest_base "${sl_link}" "${sl_base_dir}" "${me_acct}")"
assert "symlinked rebuild re-keys the base (hash follows the target, not the link)" test "${sl_base2}" != "${sl_base1}"
assert "symlinked rebuild RE-RAN tar (no stale-disk reuse)" test -s "${TAR_LOG}"
## TOCTOU / symlink-swap: tar must EXTRACT the resolved target srcid was keyed on, NOT re-open the
## ${archive} symlink -- a retarget between the stat and the tar would unpack a DIFFERENT build's disk
## under this target's cache key. The ingest went through ${sl_link}; assert tar got the resolved path.
sl_resolved="$(realpath -- "${sl_target}")"
assert "symlinked ingest extracts the RESOLVED target, not the symlink (no TOCTOU re-deref)" \
   grep --quiet --fixed-strings -- "--file ${sl_resolved} " "${TAR_LOG}"
assert "symlinked ingest did NOT hand tar the symlink path" \
   test "$(grep -c --fixed-strings -- "--file ${sl_link} " "${TAR_LOG}")" -eq 0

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

## A self-contained-probe FAILURE must REMOVE the just-created overlay: the caller never receives
## the path on failure, so nothing else would ever reap it (it would linger until image-test-gc).
fail_probe="${stub_dir}/probe-fail-all"
printf '%s\n' '#!/bin/bash' 'exit 1' > "${fail_probe}"
chmod +x "${fail_probe}"
mo_rc=0
QEMU_IMAGE_SELF_CONTAINED="${fail_probe}" \
   kvm_make_overlay "${base}" "${me_acct}" "${overlay_dir}" moleak >/dev/null 2>&1 || mo_rc=$?
assert "kvm_make_overlay fails when the overlay probe fails" test "${mo_rc}" -ne 0
assert "kvm_make_overlay removes the overlay on probe failure (no leak)" \
   test ! -e "${overlay_dir}/moleak.overlay.qcow2"

## ---------------------------------------------------------------------------
## kvm_ingest_xml_for + kvm_define_domain: faithful define of the shipped XML + per-cell adaptation
## ---------------------------------------------------------------------------

## The shipped single-image domain XML is the one *.xml beside the disk.
ks_xml="$(kvm_ingest_xml_for "${base_dir}/kicksecure-cli.$(srcid "${archive}")" '')"
assert "ingest_xml_for returns the shipped single-image XML" \
   test "${ks_xml}" = "${base_dir}/kicksecure-cli.$(srcid "${archive}")/image.xml"
## The define runs as the unprivileged account; the extracted XML must be account (other) readable
## even though tar laid it down owner-only under a restrictive umask (stub chmod 0600 above).
assert "extract makes the shipped XML account-readable (a+r), not root-only" \
   test -n "$(find "${ks_xml}" -perm -o=r)"
## CACHE REUSE: a dir cached under a restrictive umask (0600 XML) must be re-fixed on reuse, not only
## on fresh extraction -- the chmod runs on the PUBLISHED dir every call. Simulate the stale cache by
## clamping the already-published XML to 0600, then re-ingest (cache hit, no tar) and re-check.
chmod 0600 -- "${ks_xml}"
reuse_base="$(kvm_ingest_base "${archive}" "${base_dir}" "${me_acct}")"
assert "extract re-applies XML a+r on CACHE REUSE (not only fresh extract)" \
   test -n "$(find "${ks_xml}" -perm -o=r)"
assert "cache-reuse returned the same base (no re-extract)" test "${reuse_base}" = "${base}"
assert "domain_name_in_xml reads the shipped <name>" \
   test "$(kvm_domain_name_in_xml "${ks_xml}")" = Kicksecure

## BIOS leg: virsh define the SHIPPED xml, domrename to our unique name, virt-xml repoints the disk
## at the OVERLAY (type=file) -- the shipped hardware (virtio-gpu, spice, q35) is NOT hand-rolled.
true >| "${VIRSH_LOG}"; true >| "${VIRT_XML_LOG}"
LIBVIRT_DEFAULT_URI='qemu:///session' kvm_define_domain "${me_acct}" "${ks_xml}" dombios "${overlay}" bios
assert "define bios: virsh define of the shipped XML" \
   grep --quiet --fixed-strings -- "define ${ks_xml}" "${VIRSH_LOG}"
assert "define bios: domrename shipped(Kicksecure) -> unique(dombios)" \
   grep --quiet --fixed-strings -- "domrename Kicksecure dombios" "${VIRSH_LOG}"
assert "define bios: virt-xml re-points the disk at the overlay (type=file)" \
   grep --quiet --fixed-strings -- "--edit target=vda --disk path=${overlay},type=file,format=qcow2,bus=virtio" "${VIRT_XML_LOG}"
assert "define bios: NO --boot uefi (shipped SeaBIOS default)" file_lacks "--boot uefi" "${VIRT_XML_LOG}"
assert "define bios: virsh start of the unique domain" \
   grep --quiet --fixed-strings -- 'start dombios' "${VIRSH_LOG}"
assert "define bios: connects qemu:///session" \
   grep --quiet --fixed-strings -- '-c qemu:///session' "${VIRSH_LOG}"

## EFI leg: UEFI loader with Secure Boot forced OFF, added via virt-xml (not a second XML). A bare
## `--boot uefi` lets libvirt auto-select an SB OVMF on an secboot-defaulting host; with no MOK
## enrolled that rejects the unsigned out-of-tree tirdad module -> systemd-modules-load fails -> a
## healthy image reads `degraded` and false-fails checks 8/10 (observed live on OVH).
true >| "${VIRSH_LOG}"; true >| "${VIRT_XML_LOG}"
LIBVIRT_DEFAULT_URI='qemu:///session' kvm_define_domain "${me_acct}" "${ks_xml}" domefi "${overlay}" efi
assert "define efi: adds the UEFI loader via virt-xml --boot firmware=efi" \
   grep --quiet --fixed-strings -- '--edit --boot firmware=efi' "${VIRT_XML_LOG}"
assert "define efi: forces Secure Boot OFF (no MOK -> unsigned tirdad must load, not degrade)" \
   grep --quiet --fixed-strings -- 'firmware.feature0.enabled=no,firmware.feature0.name=secure-boot' "${VIRT_XML_LOG}"
assert "define efi: NOT a bare --boot uefi (would auto-select an SB OVMF)" file_lacks "--boot uefi" "${VIRT_XML_LOG}"

## efi-secureboot is unsupported on the native-KVM boot lane (no MOK enrollment path) -> fail loud
## (rc 2) at ENTRY, BEFORE any libvirt mutation, so no orphaned domain is left defined.
true >| "${VIRSH_LOG}"; true >| "${VIRT_XML_LOG}"
sb_rc=0
kvm_define_domain "${me_acct}" "${ks_xml}" domsb "${overlay}" efi-secureboot >/dev/null 2>&1 || sb_rc=$?
assert "define efi-secureboot: rejected (rc 2)" test "${sb_rc}" -eq 2
assert "define efi-secureboot: rejected BEFORE virsh define (no libvirt mutation)" file_lacks "define" "${VIRSH_LOG}"
assert "define efi-secureboot: no domrename -> no orphaned domain" file_lacks "domrename" "${VIRSH_LOG}"
assert "define efi-secureboot: did NOT virsh start a domain" file_lacks "start domsb" "${VIRSH_LOG}"

## an injection char in the overlay path is refused (rc 2), never passed to virt-xml --disk.
vi_rc=0
kvm_define_domain "${me_acct}" "${ks_xml}" domx "/a,b.overlay.qcow2" bios >/dev/null 2>&1 || vi_rc=$?
assert "define refuses an injection overlay path (rc 2)" test "${vi_rc}" -eq 2

## ---------------------------------------------------------------------------
## kvm_ingest_disks: enumerate EVERY inner disk (single vs Whonix pair)
## ---------------------------------------------------------------------------

## A Whonix archive unpacks to TWO disks (Gateway + Workstation); kvm_ingest_disks returns both,
## sorted, each staged 0444 + self-contained-probed. A single-image archive returns exactly one.
whonix_archive="${work}/whonix-cli.qcow2.libvirt.xz"
printf '%s\n' 'compressed-bytes' > "${whonix_archive}"
pair_base_dir="${work}/pairbase"
mapfile -t pair_disks < <(kvm_ingest_disks "${whonix_archive}" "${pair_base_dir}" "${me_acct}")
assert "ingest_disks returns BOTH pair disks" test "${#pair_disks[@]}" -eq 2
assert "ingest_disks lists the Gateway first (sorted)" \
   test "${pair_disks[0]}" = "${pair_base_dir}/whonix-cli.$(srcid "${whonix_archive}")/Whonix-Gateway-CLI.qcow2"
assert "ingest_disks lists the Workstation second" \
   test "${pair_disks[1]}" = "${pair_base_dir}/whonix-cli.$(srcid "${whonix_archive}")/Whonix-Workstation-CLI.qcow2"
assert "ingest_disks staged the Gateway disk 0444" test "$(stat -c '%a' -- "${pair_disks[0]}")" = '444'
assert "ingest_disks on a single-image archive returns exactly one disk" \
   test "$(kvm_ingest_disks "${archive}" "${work}/onebase" "${me_acct}" | wc -l)" -eq 1

## A partial-then-failed pair ingest (Gateway staged OK, Workstation REJECTED by the self-contained
## probe) must FAIL kvm_ingest_base, never return the partial Gateway base as success. Canary for
## the `mapfile < <(...)` exit-masking trap: a command substitution propagates the inner exit, a
## mapfile over a process substitution swallows it.
probe_fail_ws="${stub_dir}/probe-fail-ws"
cat > "${probe_fail_ws}" <<'EOF'
#!/bin/bash
printf '%s\n' "$*" >> "${PROBE_LOG}"
case "$1" in *[Ww]orkstation*) exit 1 ;; esac
exit 0
EOF
chmod +x "${probe_fail_ws}"
fg_rc=0
QEMU_IMAGE_SELF_CONTAINED="${probe_fail_ws}" \
   kvm_ingest_base "${whonix_archive}" "${work}/fgbase" "${me_acct}" >/dev/null 2>&1 || fg_rc=$?
assert "ingest_base propagates a partial-then-failed pair ingest (no mapfile false-green)" \
   test "${fg_rc}" -ne 0

## Two archives that share a basename (staged in different dirs) key by CONTENT, not basename:
## DIFFERENT content -> DISTINCT extract dirs (never collide on one cached base and silently publish
## the first's disk under the second's label); IDENTICAL content -> the SAME dir (a correct dedup of
## the same image, whatever path it arrived by). Content-addressed, so neither outcome depends on path.
install -d -- "${work}/dirA" "${work}/dirB"
printf '%s\n' 'collide-basename-but-DIFFERENT-content-in-dir-A' > "${work}/dirA/collide.qcow2.libvirt.xz"
printf '%s\n' 'collide-basename-but-different-content-bytes-dir-B' > "${work}/dirB/collide.qcow2.libvirt.xz"
coll_base="${work}/collbase"
collA="$(kvm_ingest_base "${work}/dirA/collide.qcow2.libvirt.xz" "${coll_base}" "${me_acct}")"
collB="$(kvm_ingest_base "${work}/dirB/collide.qcow2.libvirt.xz" "${coll_base}" "${me_acct}")"
assert "same-basename DIFFERENT-content archives key to DISTINCT extract dirs (no label collision)" \
   test "$(dirname -- "${collA}")" != "$(dirname -- "${collB}")"
cp -- "${work}/dirA/collide.qcow2.libvirt.xz" "${work}/dirB/collide.qcow2.libvirt.xz"
collB2="$(kvm_ingest_base "${work}/dirB/collide.qcow2.libvirt.xz" "${coll_base}" "${me_acct}")"
assert "same-basename IDENTICAL-content archives share ONE extract dir (content-addressed dedup)" \
   test "$(dirname -- "${collA}")" = "$(dirname -- "${collB2}")"

## kvm_ingest_xml_for picks the role's shipped XML out of a pair's extract dir.
assert "ingest_xml_for gateway -> the Gateway XML" \
   test "$(kvm_ingest_xml_for "${pair_base_dir}/whonix-cli.$(srcid "${whonix_archive}")" gateway)" = "${pair_base_dir}/whonix-cli.$(srcid "${whonix_archive}")/Whonix-Gateway.xml"
assert "ingest_xml_for workstation -> the Workstation XML" \
   test "$(kvm_ingest_xml_for "${pair_base_dir}/whonix-cli.$(srcid "${whonix_archive}")" workstation)" = "${pair_base_dir}/whonix-cli.$(srcid "${whonix_archive}")/Whonix-Workstation.xml"

## ---------------------------------------------------------------------------
## rt_kvm_disk_role + role-aware rt_kvm_boot_markers
## ---------------------------------------------------------------------------

assert "disk_role: Gateway filename -> gateway" \
   test "$(rt_kvm_disk_role /x/Whonix-Gateway-CLI-1.Intel_AMD64.qcow2)" = gateway
assert "disk_role: Workstation filename -> workstation" \
   test "$(rt_kvm_disk_role /x/Whonix-Workstation-LXQt-1.Intel_AMD64.qcow2)" = workstation
assert "disk_role: a single-image (Kicksecure) disk -> empty" \
   test -z "$(rt_kvm_disk_role /x/Kicksecure-CLI-1.Intel_AMD64.qcow2)"

## INTERFACE decides headless-vs-GUI, not role: an lxqt pair autologins to a Wayland desktop on BOTH
## roles (the Gateway too -- empirically wlgreet/labwc, not a getty, confirmed on the live OVH run).
## The LABEL is role-prefixed so a pair's two disks write DISTINCT flat shot filenames.
interface='lxqt'
rt_kvm_boot_markers gateway
assert "markers: lxqt Gateway expects the desktop (GUI Wayland autologin, NOT a getty)" \
   test "${rt_kvm_markers[*]}" = '--expect gateway-desktop=setup.?wizard'
gw_regex="${rt_kvm_markers[1]#*=}"
## REGRESSION (live whonix-lxqt): the Gateway's early-boot console showed "autologin: 'yes'", which
## the old headless `login:|log ?in:` marker false-matched -> console_login on a GUI gateway -> FAIL.
assert "markers: lxqt Gateway marker does NOT false-match the autologin console line" \
   re_nomatch "${gw_regex}" "sysmaint-boot[323]: INFO: account 'sysmaint' autologin: 'yes'"
assert "markers: lxqt Gateway marker MATCHES the rendered setup-wizard desktop" \
   re_match "${gw_regex}" "Whonix Setup Wizard"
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

## RT_KVM_PID1_COMM pins the PID1 check so the suite is deterministic under ANY host (the review
## sandbox runs a non-systemd bwrap PID1, which would otherwise abort the pass-path assertion).
export RT_KVM_PID1_COMM=systemd

## non-empty ps with NO qemu line + systemd PID1 -> passes (no clash).
printf '%s\n' "systemd /sbin/init" "bash -bash" >| "${PS_RESPONSE}"
lv_rc=0
rt_kvm_host_liveness "${me_acct}" dist-ai-kvm-fresh || lv_rc=$?
assert "liveness passes with no clash on a systemd host" test "${lv_rc}" -eq 0

## a process-wide qemu naming the domain -> REFUSE (SETUP_RC).
printf '%s\n' "systemd /sbin/init" "qemu-system-x86_64 -name guest=dist-ai-kvm-clash,debug-threads=on -machine q35" >| "${PS_RESPONSE}"
cl_rc=0; cl_out=''
cl_out="$( rt_kvm_host_liveness "${me_acct}" dist-ai-kvm-clash 2>&1 )" || cl_rc=$?
assert "liveness refuses a process-wide domain-name clash (SETUP_RC)" test "${cl_rc}" -eq 2
assert "liveness clash message says ALREADY running" \
   grep --quiet --fixed-strings -- 'ALREADY running' <<< "${cl_out}"

## a NON-systemd PID1 (private pid ns) -> REFUSE (cannot see host-wide domains). A subshell contains
## die's exit (like the clash case above).
printf '%s\n' "systemd /sbin/init" >| "${PS_RESPONSE}"
ns_rc=0
( RT_KVM_PID1_COMM=bash rt_kvm_host_liveness "${me_acct}" dist-ai-kvm-fresh ) >/dev/null 2>&1 || ns_rc=$?
assert "liveness refuses a non-systemd PID1 (SETUP_RC)" test "${ns_rc}" -eq 2

## ps returning NOTHING -> FAIL CLOSED (never read empty as 'no clash').
true >| "${PS_RESPONSE}"
pe_rc=0
( rt_kvm_host_liveness "${me_acct}" dist-ai-kvm-fresh ) >/dev/null 2>&1 || pe_rc=$?
assert "liveness fails closed when ps returns nothing (SETUP_RC)" test "${pe_rc}" -eq 2

## ---------------------------------------------------------------------------
## rt_kvm_domain_stopped: libvirt-authoritative stop gate (MOt). The boot lane only unlinks a
## domain's writable overlay once this confirms the domain stopped -- so a failed teardown
## (destroy suppressed) never pulls the disk out from under a live guest.
## ---------------------------------------------------------------------------
ds_run=0
FAKE_ACTIVE='anydom' VIRSH="${stub_dir}/virsh" LIBVIRT_DEFAULT_URI='qemu:///session' \
   rt_kvm_domain_stopped "${me_acct}" anydom || ds_run=$?
assert "domain_stopped reports an ACTIVE (listed) domain as NOT stopped" test "${ds_run}" -ne 0
ds_other=0
FAKE_ACTIVE='othervm
anydom
thirdvm' VIRSH="${stub_dir}/virsh" LIBVIRT_DEFAULT_URI='qemu:///session' \
   rt_kvm_domain_stopped "${me_acct}" anydom || ds_other=$?
assert "domain_stopped matches the domain line-exactly among several active (not a substring)" test "${ds_other}" -ne 0
ds_sub=0
FAKE_ACTIVE='anydom-efi-2490' VIRSH="${stub_dir}/virsh" LIBVIRT_DEFAULT_URI='qemu:///session' \
   rt_kvm_domain_stopped "${me_acct}" anydom || ds_sub=$?
assert "domain_stopped does NOT false-match a different domain that merely contains the name" test "${ds_sub}" -eq 0
ds_gone=0
FAKE_ACTIVE='' VIRSH="${stub_dir}/virsh" LIBVIRT_DEFAULT_URI='qemu:///session' \
   rt_kvm_domain_stopped "${me_acct}" anydom || ds_gone=$?
assert "domain_stopped treats an absent (not-listed) domain as stopped" test "${ds_gone}" -eq 0
## FAIL CLOSED: a failed authoritative query (libvirt down) must NOT read as stopped -- else the
## overlay is unlinked out from under a possibly-live guest.
ds_fail=0
FAKE_LIST_FAIL=1 VIRSH="${stub_dir}/virsh" LIBVIRT_DEFAULT_URI='qemu:///session' \
   rt_kvm_domain_stopped "${me_acct}" anydom || ds_fail=$?
assert "domain_stopped FAILS CLOSED when the state query itself fails (keep the overlay)" test "${ds_fail}" -ne 0

## ---------------------------------------------------------------------------
## rt_rc_worst: worst-wins verdict merge (FAIL > INCONCLUSIVE > PASS). "Is FAIL" = any non-0
## non-SETUP_RC rc, matching image_test_verdict_from_rc -- NOT `== FAIL_RC(5)`. A leg that dies rc=1
## is a real FAIL and must NOT be silently downgraded to INCONCLUSIVE by a later SETUP_RC leg.
## ---------------------------------------------------------------------------
assert "rc_worst: PASS then FAIL(5) -> FAIL(5)" test "$(rt_rc_worst 0 5)" = 5
assert "rc_worst: PASS then INCONCLUSIVE(2) -> INCONCLUSIVE(2)" test "$(rt_rc_worst 0 2)" = 2
assert "rc_worst: INCONCLUSIVE(2) then FAIL(5) -> FAIL(5)" test "$(rt_rc_worst 2 5)" = 5
assert "rc_worst: INCONCLUSIVE(2) then FAIL(1) -> FAIL(1), a non-5 fail is NOT downgraded" test "$(rt_rc_worst 2 1)" = 1
assert "rc_worst: FAIL(5) then INCONCLUSIVE(2) -> FAIL(5) sticky" test "$(rt_rc_worst 5 2)" = 5
assert "rc_worst: FAIL(5) then PASS(0) -> FAIL(5) sticky" test "$(rt_rc_worst 5 0)" = 5
assert "rc_worst: PASS then PASS -> PASS" test "$(rt_rc_worst 0 0)" = 0

## ---------------------------------------------------------------------------
## rt_kvm_boot_markers: the GUI desktop milestone matches the first-boot setup-wizard-dist DESKTOP
## dialog, NOT the console 'autologin:' line. The CLI login milestone still matches a real getty
## prompt. (Old desktop regex `log ?in|...` matched "autologin" in the console boot log.)
## ---------------------------------------------------------------------------
interface=lxqt
rt_kvm_boot_markers workstation
desktop_expect="${rt_kvm_markers[1]}"
desktop_regex="${desktop_expect#*=}"
assert "desktop milestone is labelled workstation-desktop" test "${desktop_expect%%=*}" = workstation-desktop
assert "desktop marker MATCHES the rendered setup-wizard desktop dialog" \
   re_match "${desktop_regex}" "Whonix Setup Wizard -- The setup-wizard-dist has been successfully completed"
assert "desktop marker does NOT match the console autologin boot log" \
   re_nomatch "${desktop_regex}" "sysmaint-boot[954]: INFO: account 'sysmaint' autologin: 'yes'"
## FAIL-CLOSED: the desktop marker must NOT match the kernel's root-fsck console line -- a guest
## stuck on a FAILED root fsck prints "File System Check on Root Device", which a loose
## `system.?check` alternative matched, publishing the stuck guest as a desktop PASS.
assert "desktop marker does NOT match a failed root-fsck console line" \
   re_nomatch "${desktop_regex}" "[FAILED] Failed to start systemd-fsck-root.service - File System Check on Root Device."
interface=cli
rt_kvm_boot_markers workstation
cli_regex="${rt_kvm_markers[1]#*=}"
assert "cli login marker matches a real getty login prompt" re_match "${cli_regex}" "localhost login:"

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
## kvm-boot-ocr driver stub: record the --domain it booted (so a pair test can prove BOTH the GW
## and the WS domain booted), write a frame named by the --expect LABEL (role-prefixed -> distinct
## flat filenames for a pair), and succeed (a booted-to-login PASS).
cat > "${stub_dir}/kvm-boot-ocr-stub" <<'EOF'
#!/bin/bash
## Record the FULL argv (so a battery-wiring canary can assert the --battery flags the lane forwards),
## keyed by domain so a pair's GW/WS invocations stay distinguishable. BATTERY_LOG unset = /dev/null.
printf '%s\t%s\n' "$*" '' >> "${BATTERY_LOG:-/dev/null}"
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
chmod +x "${stub_dir}/getent" "${stub_dir}/kvm-boot-ocr-stub" "${stub_dir}/kvm-boot-ocr-wsfail"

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
## non-empty ps with NO matching qemu line -> the liveness guard sees no clash (empty would now
## fail CLOSED); RT_KVM_PID1_COMM=systemd (exported above) pins the PID1 check for the lane too.
printf '%s\n' "systemd /sbin/init" >| "${PS_RESPONSE}"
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

## ---------------------------------------------------------------------------
## rt_lane_kvm_boot: a teardown that cannot confirm the guest stopped AND cannot be hard-killed
## (ps shows no qemu to SIGKILL here) must PUBLISH the cell's recorded result BEFORE stopping, never
## die before publication (a boot verdict must never be silently lost). Canary: pre-fix the die's
## `exit` kills THIS test process here (asserts below never run); post-fix the lane escalates (finds
## no qemu), records SETUP worst-wins into the cell, breaks to publication, then stops further cells.
## RT_KVM_KILL_SETTLE=1 bounds the (futile) reap poll so the suite stays fast.
## ---------------------------------------------------------------------------

image_test_results_publish() { printf '%s\n' "$*" >> "${lane_pub_log}"; printf '%s\n' '/pub'; }
true >| "${lane_pub_log}"; true >| "${OCR_LOG}"
guest='kicksecure'
interface='cli'
kvm_disk="${archive}"
rt_kvm_base_dir="${base_dir}"
## virsh reports the bios domain STILL ACTIVE after teardown -> rt_kvm_domain_stopped is false for it;
## PS_KILL_RESPONSE is unset so the escalation finds no qemu to kill and the domain stays unkillable.
tb_rc=0
FAKE_ACTIVE='dist-ai-kvm-kicksecure-cli-2490-g7911fc2-bios' RT_KVM_KILL_SETTLE=1 \
IMAGE_BLANK_CHECK='true' IMAGE_DUP_CHECK='true' \
   rt_lane_kvm_boot "${me_acct}" 2490-g7911fc2 >/dev/null 2>&1 || tb_rc=$?
## The function RETURNED rather than exiting the test (pre-fix the die would have killed this process).
assert "teardown-blocked lane returns nonzero (SETUP worst-wins), not a bare exit" test "${tb_rc}" -ne 0
## The current (bios) cell was PUBLISHED before the stop -- a die would have pre-empted publication.
assert "teardown-blocked lane PUBLISHED the cell before stopping (verdict not lost)" \
   test "$(wc -l < "${lane_pub_log}")" -eq 1
## A blocked teardown stops further firmware cells, so only the bios domain booted (no efi leg).
assert "teardown-blocked lane stops after the first cell (one boot, no efi)" \
   test "$(wc -l < "${OCR_LOG}")" -eq 1
## COMPLETE evidence despite the block: a SINGLE-disk cell observed its only member, so its firmware
## verdict still publishes true (a block on the only/last member must NOT be nulled as incomplete).
assert "teardown-blocked SINGLE-disk cell still publishes firmware.match true (evidence complete)" \
   grep --quiet --fixed-strings -- '--env-firmware-match true' "${lane_pub_log}"
unset -f image_test_results_publish

## ---------------------------------------------------------------------------
## rt_lane_kvm_boot PARTIAL PAIR: a teardown blocked on the GATEWAY leaves the WORKSTATION unbooted,
## so the firmware evidence is INCOMPLETE -- the cell must publish NO firmware.match (null), never a
## `match true` inferred from only the member that happened to run. Canary: pre-fix fw_all_readable
## stays true across the break and the partial pair is published --env-firmware-match true.
## ---------------------------------------------------------------------------
image_test_results_publish() { printf '%s\n' "$*" >> "${lane_pub_log}"; printf '%s\n' '/pub'; }
true >| "${lane_pub_log}"; true >| "${OCR_LOG}"
guest='whonix'
interface='cli'
kvm_disk="${whonix_archive}"
rt_kvm_base_dir="${pair_base_dir}"
pp_rc=0
FAKE_ACTIVE='dist-ai-kvm-whonix-cli-2490-g7911fc2-bios-gateway' RT_KVM_KILL_SETTLE=1 \
IMAGE_BLANK_CHECK='true' IMAGE_DUP_CHECK='true' \
   rt_lane_kvm_boot "${me_acct}" 2490-g7911fc2 >/dev/null 2>&1 || pp_rc=$?
assert "partial-pair teardown-blocked lane returns nonzero" test "${pp_rc}" -ne 0
assert "partial-pair booted ONLY the gateway (workstation skipped by the break)" \
   test "$(wc -l < "${OCR_LOG}")" -eq 1
assert "partial-pair published the cell" test "$(wc -l < "${lane_pub_log}")" -eq 1
assert "partial-pair publishes NO firmware.match true (incomplete evidence -> null)" \
   test "$(grep -c -- '--env-firmware-match true' "${lane_pub_log}")" -eq 0
unset -f image_test_results_publish

## ---------------------------------------------------------------------------
## rt_lane_kvm_boot RECLAIM-ON-KILL (finding 7): a teardown that cannot CONFIRM the stop escalates to
## a token-scoped SIGKILL of the domain's own qemu; once that reaps it, the overlay IS reclaimed and
## the lane continues -- nothing else reclaims a kvm overlay here, and a lingering qemu would hold the
## shipped XML's fixed UDP ports and collide with the next same-version run. Canary: pre-fix (no
## escalation) the overlay is RETAINED and the lane stops after one cell (SETUP). Post-fix both legs
## complete, a token-scoped SIGKILL is issued, and the overlay is gone.
## ---------------------------------------------------------------------------
image_test_results_publish() { printf '%s\n' "$*" >> "${lane_pub_log}"; printf '%s\n' '/pub'; }
true >| "${lane_pub_log}"; true >| "${OCR_LOG}"
guest='kicksecure'
interface='cli'
kvm_disk="${archive}"
rt_kvm_base_dir="${base_dir}"
stuck_vm='dist-ai-kvm-kicksecure-cli-2490-g7911fc2-bios'
## The bios domain is ACTIVE until SIGKILL: FAKE_ACTIVE_FILE lists it; the ps pid= scan yields its
## qemu pid. rt_kvm_domain_kill signals via `sudo -u <account> -- kill` (account-scoped), so the sudo
## stub execs a PATH `kill` stub -- NOT a kill() FUNCTION shadow, which a sudo'd EXTERNAL kill would
## bypass. The stub RECORDS the SIGKILL and TRUNCATES the active-domains file (simulating libvirt's
## reap) so the post-kill stop-check confirms it; -0 (a liveness probe) passes through to the real kill.
reclaim_active="${work}/reclaim-active.domains"
printf '%s\n' "${stuck_vm}" >| "${reclaim_active}"
## rt_kvm_domain_kill matches the domain on NUL-delimited /proc/<pid>/cmdline, so the canary spawns
## REAL processes carrying the exact qemu argv -- synthetic pids have no /proc entry. fake-qemu blocks
## on a FIFO open (a bash builtin `read`, NO child to orphan), so it stays alive with a stable cmdline
## and dies cleanly on the explicit SIGKILL in cleanup below.
reclaim_fifo="${work}/fake-qemu.fifo"
mkfifo -- "${reclaim_fifo}"
cat > "${stub_dir}/fake-qemu" <<EOF
#!/bin/bash
read -r _ < "${reclaim_fifo}" || true
EOF
chmod +x "${stub_dir}/fake-qemu"
## Target: libvirt's own '-name' option names THIS domain (argv '-name' then 'guest=<vm>,...'). Killed.
## Redirect each stand-in's stdout/stderr to /dev/null: it blocks on a FIFO open, so inheriting the
## runner's output pipe would hold it open and HANG a pipe-capturing runner waiting for EOF.
"${stub_dir}/fake-qemu" -name "guest=${stuck_vm},debug-threads=on" -machine q35 >/dev/null 2>&1 &
target_pid=$!
## Decoy: an UNRELATED qemu whose real -name is a DIFFERENT domain. Its -drive PATH is crafted to
## place the literal 'guest=<stuck_vm>,' right after a literal '-name ' INSIDE one argv element, so a
## NAIVE flattened-argv substring scan (index($0,"-name guest=<vm>,")) would wrongly match and SIGKILL
## this unrelated live VM. The structured /proc/cmdline matcher must SKIP it: that text is a -drive
## VALUE, never a real '-name' option immediately followed by 'guest=<vm>,'.
"${stub_dir}/fake-qemu" -name "guest=unrelated-prod,debug-threads=on" \
   -drive "file=/srv/-name guest=${stuck_vm},disk.qcow2" >/dev/null 2>&1 &
decoy_pid=$!
RECLAIM_REAP_PIDS="${target_pid} ${decoy_pid}"
## ps is stubbed to report both real pids with a qemu comm, so the account+comm prefilter lists them;
## the argv confirm then reads each one's real /proc/<pid>/cmdline.
reclaim_ps="${work}/reclaim-ps-kill.response"
printf '%s\n' "${target_pid} qemu-system-x86_64" >| "${reclaim_ps}"
printf '%s\n' "${decoy_pid} qemu-system-x86_64" >> "${reclaim_ps}"
reclaim_killlog="${work}/reclaim-kill.log"; true >| "${reclaim_killlog}"
export RECLAIM_KILLLOG="${reclaim_killlog}" RECLAIM_ACTIVE="${reclaim_active}"
cat > "${stub_dir}/kill" <<'EOF'
#!/bin/bash
if [ "$1" = '-0' ]; then builtin kill "$@"; exit "$?"; fi
printf '%s\n' "$*" >> "${RECLAIM_KILLLOG}"
[ "$1" = '-KILL' ] && true >| "${RECLAIM_ACTIVE}"
exit 0
EOF
chmod +x "${stub_dir}/kill"
reclaim_rc=0
FAKE_ACTIVE_FILE="${reclaim_active}" PS_KILL_RESPONSE="${reclaim_ps}" RT_KVM_KILL_SETTLE=3 \
IMAGE_BLANK_CHECK='true' IMAGE_DUP_CHECK='true' \
   rt_lane_kvm_boot "${me_acct}" 2490-g7911fc2 >/dev/null 2>&1 || reclaim_rc=$?
safe-rm --force -- "${stub_dir}/kill"
## Release the real decoy/target processes (the kill stub only LOGGED, never signalled them), then
## reap them synchronously so bash prints no deferred "Killed" job-control notice and the EXIT-trap
## kill is a pure backstop.
builtin kill -KILL "${target_pid}" "${decoy_pid}" 2>/dev/null || true
wait "${target_pid}" "${decoy_pid}" 2>/dev/null || true
assert "reclaim-on-kill: lane completes both legs (rc 0), not a SETUP stop" test "${reclaim_rc}" -eq 0
assert "reclaim-on-kill: both cells published (not stopped after one)" \
   test "$(wc -l < "${lane_pub_log}")" -eq 2
assert "reclaim-on-kill: issued a token-scoped SIGKILL of the stuck domain's qemu" \
   grep --quiet --fixed-strings -- "-KILL ${target_pid}" "${reclaim_killlog}"
assert "reclaim-on-kill: did NOT SIGKILL an unrelated qemu (token only in a -drive path, not -name)" \
   test "$(grep -c --fixed-strings -- "-KILL ${decoy_pid}" "${reclaim_killlog}")" -eq 0
assert "reclaim-on-kill: the otherwise-retained overlay was reclaimed (removed)" \
   test ! -e "${acchome}/dm-release-run-kvm/${stuck_vm}.overlay.qcow2"
unset -f image_test_results_publish

## ---------------------------------------------------------------------------
## rt_lane_kvm_boot BATTERY WIRING: the lane forwards the shared release-check battery to kvm-boot-ocr
## (--battery + --battery-shell + the routed --battery-skip set), so the KVM lane runs the SAME
## numbered checks as the VBox lane (PARITY). Canary: the pre-fix lane passes only milestone --expect
## args -> NO --battery token in the invocation -> these asserts fail. Routing per rt_kvm_battery_args:
## sysmaint 2,3 always routed; 6 routed on a cli/gateway shell; 4,8 routed for a STANDALONE Whonix boot.
## ---------------------------------------------------------------------------
image_test_results_publish() { printf '%s\n' "$*" >> "${lane_pub_log}"; printf '%s\n' '/pub'; }
export BATTERY_LOG="${work}/battery.log"

## (a) Kicksecure CLI: GUI? no -- cli shell. Runs 1,5,8,10; routes 2,3 (sysmaint) + 6 (no GUI); keeps
## 4 + 8 (Kicksecure boots networked standalone).
true >| "${lane_pub_log}"; true >| "${OCR_LOG}"; true >| "${BATTERY_LOG}"
guest='kicksecure'; interface='cli'; kvm_disk="${archive}"; rt_kvm_base_dir="${base_dir}"
DM_KVM_BOOT_OCR="${stub_dir}/kvm-boot-ocr-stub"
printf '%s\n' "systemd /sbin/init" >| "${PS_RESPONSE}"
bw_rc=0
IMAGE_BLANK_CHECK='true' IMAGE_DUP_CHECK='true' \
   rt_lane_kvm_boot "${me_acct}" 2490-g7911fc2 >/dev/null 2>&1 || bw_rc=$?
assert "battery-wiring: kicksecure-cli lane still returns 0" test "${bw_rc}" -eq 0
assert "battery-wiring: lane forwards --battery to kvm-boot-ocr" \
   grep --quiet --fixed-strings -- '--battery ' "${BATTERY_LOG}"
assert "battery-wiring: kicksecure-cli uses --battery-shell cli" \
   grep --quiet --fixed-strings -- '--battery-shell cli' "${BATTERY_LOG}"
assert "battery-wiring: routes the sysmaint checks (2,3) on the KVM lane" \
   test "$(grep -c --fixed-strings -- '--battery-skip 2:' "${BATTERY_LOG}")" -ge 1
assert "battery-wiring: routes check 6 on a CLI shell (no GUI)" \
   grep --quiet --fixed-strings -- '--battery-skip 6:' "${BATTERY_LOG}"
assert "battery-wiring: Kicksecure does NOT route check 8 (boots networked standalone)" \
   test "$(grep -c --fixed-strings -- '--battery-skip 8:' "${BATTERY_LOG}")" -eq 0
assert "battery-wiring: Kicksecure does NOT route check 4 (networking)" \
   test "$(grep -c --fixed-strings -- '--battery-skip 4:' "${BATTERY_LOG}")" -eq 0
assert "battery-wiring: a single image passes NO --battery-frame-prefix (role empty)" \
   test "$(grep -c --fixed-strings -- '--battery-frame-prefix' "${BATTERY_LOG}")" -eq 0

## (b) Kicksecure LXQt: a GUI desktop -> --battery-shell gui; check 6 (labwc) is NOT routed.
true >| "${lane_pub_log}"; true >| "${OCR_LOG}"; true >| "${BATTERY_LOG}"
guest='kicksecure'; interface='lxqt'; kvm_disk="${archive}"; rt_kvm_base_dir="${base_dir}"
bg_rc=0
IMAGE_BLANK_CHECK='true' IMAGE_DUP_CHECK='true' \
   rt_lane_kvm_boot "${me_acct}" 2490-g7911fc2 >/dev/null 2>&1 || bg_rc=$?
assert "battery-wiring: kicksecure-lxqt lane returns 0 (invocation reached)" test "${bg_rc}" -eq 0
assert "battery-wiring: kicksecure-lxqt uses --battery-shell gui" \
   grep --quiet --fixed-strings -- '--battery-shell gui' "${BATTERY_LOG}"
assert "battery-wiring: a GUI desktop does NOT route check 6" \
   test "$(grep -c --fixed-strings -- '--battery-skip 6:' "${BATTERY_LOG}")" -eq 0

## (c) Whonix CLI: a STANDALONE boot (no connected Gateway) -> routes the network-dependent 4 + 8.
true >| "${lane_pub_log}"; true >| "${OCR_LOG}"; true >| "${BATTERY_LOG}"
guest='whonix'; interface='cli'; kvm_disk="${whonix_archive}"; rt_kvm_base_dir="${pair_base_dir}"
bwx_rc=0
IMAGE_BLANK_CHECK='true' IMAGE_DUP_CHECK='true' \
   rt_lane_kvm_boot "${me_acct}" 2490-g7911fc2 >/dev/null 2>&1 || bwx_rc=$?
assert "battery-wiring: whonix-cli lane returns 0 (invocation reached)" test "${bwx_rc}" -eq 0
assert "battery-wiring: Whonix standalone routes check 4 (needs the connected Gateway)" \
   grep --quiet --fixed-strings -- '--battery-skip 4:' "${BATTERY_LOG}"
assert "battery-wiring: Whonix standalone routes check 8 (Tor checks need the Gateway)" \
   grep --quiet --fixed-strings -- '--battery-skip 8:' "${BATTERY_LOG}"
## A Whonix PAIR shares one cell shot dir, so each domain's battery frames MUST be role-prefixed or
## the Workstation overwrites the Gateway's evidence. The lane forwards the SAME role it prefixes the
## milestone label with.
assert "battery-wiring: Whonix pair role-prefixes the Gateway's battery frames" \
   grep --quiet --fixed-strings -- '--battery-frame-prefix gateway' "${BATTERY_LOG}"
assert "battery-wiring: Whonix pair role-prefixes the Workstation's battery frames" \
   grep --quiet --fixed-strings -- '--battery-frame-prefix workstation' "${BATTERY_LOG}"

## (d) Whonix LXQt PAIR: the Gateway is a GUI Wayland autologin too (NOT headless), so BOTH roles use
## --battery-shell gui and neither routes check 6. Canary: the old role==gateway rule emitted
## --battery-shell cli + routed check 6 for the Gateway (console_login on a GUI gateway -> live FAIL).
true >| "${lane_pub_log}"; true >| "${OCR_LOG}"; true >| "${BATTERY_LOG}"
guest='whonix'; interface='lxqt'; kvm_disk="${whonix_archive}"; rt_kvm_base_dir="${pair_base_dir}"
bwl_rc=0
IMAGE_BLANK_CHECK='true' IMAGE_DUP_CHECK='true' \
   rt_lane_kvm_boot "${me_acct}" 2490-g7911fc2 >/dev/null 2>&1 || bwl_rc=$?
assert "battery-wiring: whonix-lxqt lane returns 0 (invocation reached)" test "${bwl_rc}" -eq 0
assert "battery-wiring: whonix-lxqt uses --battery-shell gui (both roles GUI)" \
   grep --quiet --fixed-strings -- '--battery-shell gui' "${BATTERY_LOG}"
assert "battery-wiring: whonix-lxqt NEVER uses --battery-shell cli (Gateway is GUI, not headless)" \
   test "$(grep -c --fixed-strings -- '--battery-shell cli' "${BATTERY_LOG}")" -eq 0
assert "battery-wiring: whonix-lxqt does NOT route check 6 (both roles have a Wayland GUI)" \
   test "$(grep -c --fixed-strings -- '--battery-skip 6:' "${BATTERY_LOG}")" -eq 0
unset BATTERY_LOG
unset -f image_test_results_publish

## ---------------------------------------------------------------------------
## rt_lane_kvm_boot CONTENT-GATE FOLD: on an otherwise-passing cell, a content_gate_run mismatch count
## > 0 folds into cell_rc -> the cell FAILS (PARITY with the VBox dm-calamares lane). Canary: the
## pre-fix lane never calls content_gate_run, so cell_rc stays 0 and the lane returns 0 regardless.
## content_gate_run is overridden here (a function shadow beats the sourced content-gate.bsh) to force
## a deterministic count without crafting golden/OCR fixtures -- the fixture path is content_gate_test.sh.
## ---------------------------------------------------------------------------
image_test_results_publish() { printf '%s\n' "$*" >> "${lane_pub_log}"; printf '%s\n' '/pub'; }
guest='kicksecure'; interface='cli'; kvm_disk="${archive}"; rt_kvm_base_dir="${base_dir}"
DM_KVM_BOOT_OCR="${stub_dir}/kvm-boot-ocr-stub"
printf '%s\n' "systemd /sbin/init" >| "${PS_RESPONSE}"

## mismatch -> the cell FAILs.
# shellcheck disable=SC2317  ## invoked indirectly inside rt_lane_kvm_boot
content_gate_run() { printf '%s\n' 2; }
true >| "${lane_pub_log}"; true >| "${OCR_LOG}"
cg_rc=0
IMAGE_BLANK_CHECK='true' IMAGE_DUP_CHECK='true' \
   rt_lane_kvm_boot "${me_acct}" 2490-g7911fc2 >/dev/null 2>&1 || cg_rc=$?
assert "content-gate: a golden mismatch folds into cell_rc -> lane FAILs an otherwise-booting cell" \
   test "${cg_rc}" -ne 0
assert "content-gate: the mismatching cell is still PUBLISHED (evidence not dropped)" \
   test "$(wc -l < "${lane_pub_log}")" -eq 2

## no mismatch -> the cell still PASSes (the fold assertion is not vacuous).
# shellcheck disable=SC2317  ## invoked indirectly inside rt_lane_kvm_boot
content_gate_run() { printf '%s\n' 0; }
true >| "${lane_pub_log}"; true >| "${OCR_LOG}"
cg0_rc=0
IMAGE_BLANK_CHECK='true' IMAGE_DUP_CHECK='true' \
   rt_lane_kvm_boot "${me_acct}" 2490-g7911fc2 >/dev/null 2>&1 || cg0_rc=$?
assert "content-gate: zero mismatches leaves a booting cell PASSing (fold is not vacuous)" \
   test "${cg0_rc}" -eq 0
unset -f content_gate_run
unset -f image_test_results_publish

printf '%s\n' "" "${pass} pass, ${fail} fail, 0 skip"
[ "${fail}" -eq 0 ] || exit 1
