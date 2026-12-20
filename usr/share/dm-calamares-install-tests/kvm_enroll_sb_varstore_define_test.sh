#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003  ## 3-space indent to match the dm-calamares-install-tests siblings

## The top-level fixtures below are read only by the sourced kvm_enroll_sb_varstore, which
## shellcheck cannot follow through `source`.
# shellcheck disable=SC2034

## Pins kvm_enroll_sb_varstore's enforced-Secure-Boot repoint PATH: it must apply SB to the installed
## boot via dumpxml -> kvm-sb-os-rewrite -> `virsh define` (a COMPLETE explicit <os> defineXML
## accepts), NOT `virt-xml --edit` (which cannot clear libvirt's secure-boot <firmware> feature on
## 11.3.0 and was expected to fail).
## RED before the fix: the function ran two `virt-xml --edit` calls and never `virsh define`d, so the
## recorded define below (with a secure="yes" <os>) would not exist.
##
## Drives the REAL kvm_enroll_sb_varstore (sourced define-only) with a recording VIRSH stub
## (dumpxml -> fixture install XML; define -> record the submitted XML) and the REAL helper resolved
## via the subject's lib_dir. mok_enroll=false (the MS-keys-only arm) so no privleap MOK extraction.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

test_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
subject=""
for candidate in "${DM_CALAMARES_INSTALL:-}" \
   "${test_dir}/../../bin/dm-calamares-install" \
   "/usr/bin/dm-calamares-install"; do
   [ -n "${candidate}" ] || continue
   if [ -x "${candidate}" ]; then
      subject="$(readlink --canonicalize -- "${candidate}")"
      break
   fi
done
[ -n "${subject}" ] || { printf '%s\n' "FATAL: dm-calamares-install not found" >&2; exit 1; }

work="$(mktemp --directory)"
# shellcheck disable=SC2317  ## runs via the EXIT trap
cleanup() { safe-rm --recursive --force -- "${work}"; }
trap cleanup EXIT

## Recording VIRSH stub: dumpxml -> the autoselection install XML; define -> record the XML path.
record="${work}/defined.xml"
install_xml="${work}/install.xml"
cat > "${install_xml}" <<'XML'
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
virsh_stub="${work}/virsh"
cat > "${virsh_stub}" <<STUB
#!/bin/bash
## args: --connect <uri> <subcommand> ...
sub=""
for a in "\$@"; do
   case "\${a}" in --connect|qemu:///*|-*) continue ;; esac
   sub="\${a}"; break
done
case "\${sub}" in
   dumpxml) cat -- "${install_xml}" ;;
   define)  cp -- "\${!#}" "${record}"; printf 'Domain defined from %s\n' "\${!#}" ;;
   *)       printf 'virsh stub: unexpected subcommand %s\n' "\${sub}" >&2; exit 64 ;;
esac
STUB
chmod 0755 "${virsh_stub}"

## A non-SB OVMF vars file to cp (mok_enroll=false arm), plus SB loader/vars paths.
ovmf_vars_sb="${work}/OVMF_VARS_4M.ms.fd"; printf '%s\n' 'MSVARS' > "${ovmf_vars_sb}"

export HOME="${work}"

# shellcheck disable=SC1090
source "${subject}"

## Fixtures consumed by the sourced function (shellcheck cannot see through `source`). Set AFTER
## source: dm-calamares-install's top-level assignments (vm="", me, mok_enroll="false",
## kvm_sb_vars_created, OVMF_*, VIRSH, LIBVIRT_DEFAULT_URI) would otherwise clobber them to defaults.
vm='testvm'
me='kvm_enroll_sb_varstore_define_test'
mok_enroll='false'
kvm_sb_vars_created='false'
VIRSH="${virsh_stub}"
LIBVIRT_DEFAULT_URI='qemu:///session'
OVMF_CODE_SB='/usr/share/OVMF/OVMF_CODE_4M.ms.fd'
OVMF_VARS_SB="${ovmf_vars_sb}"

pass=0; fail=0
check() { if [ "$2" -eq 0 ]; then pass=$(( pass + 1 )); printf '%s\n' "PASS: $1"; else fail=$(( fail + 1 )); printf '%s\n' "FAIL: $1"; fi; }
assert_cmd() { local label="$1" g=0; shift; "$@" || g=1; check "${label}" "${g}"; }
want_present() { if grep --quiet --fixed-strings -- "$1" "$2"; then check "$3" 0; else check "$3" 1; fi; }
want_absent() { if grep --quiet --fixed-strings -- "$1" "$2"; then check "$3" 1; else check "$3" 0; fi; }

kvm_enroll_sb_varstore

sb_vars="${HOME}/.cache/dm-calamares-install/${vm}-sb-vars.fd"
assert_cmd "a per-domain SB varstore was created" test -s "${sb_vars}"
assert_cmd "kvm_sb_vars_created flag set true (exit trap owns the varstore)" test "${kvm_sb_vars_created}" = 'true'
assert_cmd "the domain was (re)defined via virsh define (not virt-xml --edit)" test -s "${record}"

if [ -s "${record}" ]; then
   want_absent  '<firmware>'            "${record}" "defined <os> has no firmware feature block"
   want_absent  'firmware="efi"'        "${record}" "defined <os> has no firmware autoselection attr"
   want_present 'secure="yes"'          "${record}" "defined loader is enforced SB (secure=yes)"
   want_present ">${OVMF_CODE_SB}</loader>" "${record}" "defined loader points at the SB OVMF code"
   want_present ">${sb_vars}</nvram>"    "${record}" "defined nvram points at the per-domain MOK varstore"
   want_present '<smm state="on"'       "${record}" "defined domain has smm on (required for secure loader)"
fi

printf '%s\n' "${pass} pass, ${fail} fail, 0 skip"
[ "${fail}" -eq 0 ]
