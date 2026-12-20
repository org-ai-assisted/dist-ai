#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003  ## 3-space indent to match the dm-calamares-install-tests siblings

## Pins kvm-sb-os-rewrite -- the single-source <os> transform that makes the KVM efi-secureboot
## installed boot work on libvirt 11.3.0. The install VM's firmware autoselection records
## enrolled-keys + secure-boot <firmware> features that `virt-xml --edit` cannot clear; the helper
## instead emits a COMPLETE explicit <os> (firmware autoselection stripped; explicit SB loader
## secure="yes" + MOK nvram; mandatory smm) for `virsh define`, which libvirt accepts.
##
## Canary: without this helper kvm_enroll_sb_varstore repoints via `virt-xml --edit`, which cannot
## clear the <firmware> secure-boot feature, so defineXML rejects the repoint (RED). The transform
## asserted here is what makes the define path succeed.
##
## Drives the REAL helper (no VM, no libvirt): feed an autoselection install-XML fixture, assert the
## transform. Includes the pre-transform sanity (so the assertions are not vacuous) and the error arms.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

test_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
helper=""
for candidate in "${DM_KVM_SB_OS_REWRITE:-}" \
   "${test_dir}/../../libexec/image-test/kvm-sb-os-rewrite" \
   "/usr/libexec/image-test/kvm-sb-os-rewrite"; do
   [ -n "${candidate}" ] || continue
   if [ -x "${candidate}" ]; then
      helper="$(readlink --canonicalize -- "${candidate}")"
      break
   fi
done
[ -n "${helper}" ] || { printf '%s\n' "FATAL: kvm-sb-os-rewrite not found (set DM_KVM_SB_OS_REWRITE)." >&2; exit 1; }

work="$(mktemp --directory)"
# shellcheck disable=SC2317  ## runs via the EXIT trap
cleanup() { safe-rm --recursive --force -- "${work}"; }
trap cleanup EXIT

SB_CODE='/usr/share/OVMF/OVMF_CODE_4M.ms.fd'
SB_VARS='/usr/share/OVMF/OVMF_VARS_4M.ms.fd'
SB_NVRAM="${work}/testvm-sb-vars.fd"

pass=0; fail=0
check() {
   if [ "$2" -eq 0 ]; then
      pass=$(( pass + 1 )); printf '%s\n' "PASS: $1"
   else
      fail=$(( fail + 1 )); printf '%s\n' "FAIL: $1"
   fi
}
# assert_cmd LABEL CMD... -- PASS iff CMD succeeds.
assert_cmd() { local label="$1" g=0; shift; "$@" || g=1; check "${label}" "${g}"; }
# want_absent PATTERN FILE LABEL -- PASS iff PATTERN is NOT present.
want_absent() { if grep --quiet --fixed-strings -- "$1" "$2"; then check "$3" 1; else check "$3" 0; fi; }
# want_present PATTERN FILE LABEL -- PASS iff PATTERN IS present.
want_present() { if grep --quiet --fixed-strings -- "$1" "$2"; then check "$3" 0; else check "$3" 1; fi; }

## Autoselection install-XML fixture: exactly what libvirt records for the SB-off install define
## (os firmware='efi' + a <firmware> feature block + the non-SB loader/nvram).
fixture="${work}/install.xml"
cat > "${fixture}" <<'XML'
<domain type='kvm'>
  <name>testvm</name>
  <os firmware='efi'>
    <type arch='x86_64' machine='pc-q35-10.0'>hvm</type>
    <firmware>
      <feature enabled='no' name='enrolled-keys'/>
      <feature enabled='no' name='secure-boot'/>
    </firmware>
    <loader readonly='yes' type='pflash'>/usr/share/OVMF/OVMF_CODE_4M.fd</loader>
    <nvram template='/usr/share/OVMF/OVMF_VARS_4M.fd'>/n/testvm_VARS.fd</nvram>
    <boot dev='hd'/>
  </os>
  <features><acpi/><apic/></features>
  <devices><disk type='file' device='disk'/></devices>
</domain>
XML

## Pre-transform sanity so the AFTER assertions cannot pass vacuously.
want_present "firmware='efi'"           "${fixture}" "fixture has firmware autoselection (os firmware='efi')"
want_present "<firmware>"               "${fixture}" "fixture has a <firmware> feature block"
want_absent  "<smm"                     "${fixture}" "fixture has no <smm>"

out="${work}/sb.xml"
"${helper}" "${SB_CODE}" "${SB_VARS}" "${SB_NVRAM}" < "${fixture}" > "${out}"

want_absent  'firmware="efi"'           "${out}" "transform strips the os firmware='efi' attribute"
want_absent  '<firmware>'               "${out}" "transform removes the <firmware> feature block"
want_present 'secure="yes"'             "${out}" "transform sets loader secure=yes (enforced SB)"
want_present ">${SB_CODE}</loader>"     "${out}" "transform points the loader at the SB OVMF code"
want_present ">${SB_NVRAM}</nvram>"     "${out}" "transform points nvram at the MOK-enrolled varstore"
want_present "template=\"${SB_VARS}\""  "${out}" "transform keeps the SB vars template"
want_present '<smm state="on"'          "${out}" "transform ensures smm on (required for secure loader)"
smm_count="$(grep --count -- '<smm' "${out}" || true)"
assert_cmd "exactly one <smm> element after transform" test "${smm_count}" -eq 1

## Idempotent: re-running on the helper's own output keeps one <smm>, secure=yes, no feature block.
out2="${work}/sb2.xml"
"${helper}" "${SB_CODE}" "${SB_VARS}" "${SB_NVRAM}" < "${out}" > "${out2}"
want_absent  '<firmware>'               "${out2}" "idempotent: still no <firmware> block on re-run"
want_present 'secure="yes"'             "${out2}" "idempotent: still secure=yes on re-run"
smm2="$(grep --count -- '<smm' "${out2}" || true)"
assert_cmd "idempotent: still exactly one <smm> on re-run" test "${smm2}" -eq 1

## Structured <nvram> (libvirt >= 8.5 form, with a <source> child): the transform must REPLACE it
## with the text-path form and leave NO <source> child -- else mixed content (invalid XML, and an
## unvalidated defineXML mangles the path by concatenating the child's tail). RED before the fix:
## the helper set nvram text/attrib but left the <source> child in place.
struct="${work}/struct.xml"
cat > "${struct}" <<'XML'
<domain type='kvm'>
  <name>testvm</name>
  <os firmware='efi'>
    <type arch='x86_64' machine='pc-q35-10.0'>hvm</type>
    <loader readonly='yes' type='pflash'>/usr/share/OVMF/OVMF_CODE_4M.fd</loader>
    <nvram type='file' template='/usr/share/OVMF/OVMF_VARS_4M.fd' templateFormat='raw' format='raw'>
      <source file='/n/testvm_VARS.fd'/>
    </nvram>
    <boot dev='hd'/>
  </os>
  <features><acpi/></features>
</domain>
XML
sout="${work}/struct-out.xml"
"${helper}" "${SB_CODE}" "${SB_VARS}" "${SB_NVRAM}" < "${struct}" > "${sout}"
want_absent  '<source'                  "${sout}" "structured <nvram>: the <source> child is removed (no mixed content)"
want_present ">${SB_NVRAM}</nvram>"     "${sout}" "structured <nvram>: rewritten to the text-path form"
want_present 'secure="yes"'             "${sout}" "structured input: loader still enforced SB"

## Error arms: wrong arg count -> exit 2; missing <os> -> exit 1.
rc=0; "${helper}" only two < "${fixture}" >/dev/null 2>&1 || rc=$?
assert_cmd "wrong argument count exits 2" test "${rc}" -eq 2
rc=0; printf '%s\n' '<domain type="kvm"><name>x</name></domain>' | "${helper}" "${SB_CODE}" "${SB_VARS}" "${SB_NVRAM}" >/dev/null 2>&1 || rc=$?
assert_cmd "a domain XML with no <os> exits 1" test "${rc}" -eq 1

printf '%s\n' "${pass} pass, ${fail} fail, 0 skip"
[ "${fail}" -eq 0 ]
