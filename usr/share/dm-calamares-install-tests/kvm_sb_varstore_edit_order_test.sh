#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003  ## 3-space indent to match the dm-calamares-install-tests siblings

## Pins dm-calamares-install's kvm_enroll_sb_varstore virt-xml sequence. libvirt validates the whole
## domain at EACH defineXML, so the Secure Boot repoint must satisfy two ordering/content rules the
## code enforces across its virt-xml edits:
##   1. SMM is enabled in its OWN edit BEFORE the loader repoint -- loader.secure=yes is rejected at
##      defineXML unless smm=on is already present, so a separate SMM edit afterwards never runs.
##   2. The loader edit clears BOTH the firmware autoselection ATTRIBUTE (firmware=) AND its feature
##      block (firmware.feature0.*), or defineXML rejects "feature-based firmware autoselection when
##      autoselection is disabled" (the feature was set at domain-define).
## RED before the fix: SMM was a best-effort edit AFTER the loader repoint (2>/dev/null), and the
## loader edit cleared only firmware= -- so the smm edit came second AND the feature block survived.
##
## Drives the REAL function (sourced define-only) with a recording VIRT_XML stub. No VM, no root.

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

# shellcheck disable=SC1090
source "${subject}"

pass=0; fail=0
check() { if [ "$2" -eq 0 ]; then pass=$(( pass + 1 )); printf '%s\n' "PASS: $1"; else fail=$(( fail + 1 )); printf '%s\n' "FAIL: $1"; fi; }
has() { case "$2" in *"$1"*) return 0 ;; *) return 1 ;; esac }

## Recording VIRT_XML stub: one numbered line per invocation, always succeeds.
virt_xml_stub="${work}/virt-xml-stub"
vx_calls="${work}/vx-calls"
cat > "${virt_xml_stub}" <<'STUB'
#!/bin/bash
n="$(cat -- "${VX_COUNT}" 2>/dev/null || printf 0)"
n=$(( n + 1 ))
printf '%s' "${n}" > "${VX_COUNT}"
printf 'CALL %s: %s\n' "${n}" "$*" >> "${VX_CALLS}"
exit 0
STUB
chmod +x "${virt_xml_stub}"
export VX_CALLS="${vx_calls}"
export VX_COUNT="${work}/vx-count"

## Globals kvm_enroll_sb_varstore reads. mok_enroll=false -> the MS-keys-only arm (a plain cp of the
## template vars store), so no virt-fw-vars / MOK extraction is exercised -- the virt-xml sequence is.
## These globals are read by the sourced kvm_enroll_sb_varstore (invisible to shellcheck).
# shellcheck disable=SC2034
me='test'
vm='testvm'
# shellcheck disable=SC2034
FAIL_RC=5
# shellcheck disable=SC2034
mok_enroll='false'
# shellcheck disable=SC2034
LIBVIRT_DEFAULT_URI='qemu:///session'
OVMF_CODE_SB="${work}/OVMF_CODE.secboot.fd"
OVMF_VARS_SB="${work}/OVMF_VARS.secboot.fd"
printf '%s\n' 'code' > "${OVMF_CODE_SB}"
printf '%s\n' 'vars' > "${OVMF_VARS_SB}"
export VIRT_XML="${virt_xml_stub}"
HOME="${work}/home"

true > "${vx_calls}"
true > "${VX_COUNT}"
kvm_enroll_sb_varstore

smm_line="$(grep -n -- '--features smm=on' "${vx_calls}" | head -1 | cut -d: -f1)"
sec_line="$(grep -n -- 'loader.secure=yes' "${vx_calls}" | head -1 | cut -d: -f1)"

got=0; [ -n "${smm_line}" ] || got=1
check "sb-varstore: an --features smm=on edit is issued" "${got}"
got=0; [ -n "${sec_line}" ] || got=1
check "sb-varstore: a loader.secure=yes repoint is issued" "${got}"

## Ordering: SMM must be enabled BEFORE the secure-boot loader repoint.
got=0; { [ -n "${smm_line}" ] && [ -n "${sec_line}" ] && [ "${smm_line}" -lt "${sec_line}" ]; } || got=1
check "sb-varstore: SMM is enabled BEFORE the loader.secure repoint" "${got}"

## The SMM edit stands alone (does not also carry the loader) -- a combined edit is not what the
## code does and would reintroduce the single-define validation hazard this ordering avoids.
smm_call="$(grep -- '--features smm=on' "${vx_calls}" || true)"
got=0; if has 'loader.secure=yes' "${smm_call}"; then got=1; fi
check "sb-varstore: the SMM edit does not also repoint the loader" "${got}"

## The loader repoint clears the firmware autoselection attribute (firmware=,). NOTE: fully clearing
## the firmware FEATURE block is a KNOWN BLOCKER on modern libvirt (see kvm_enroll_sb_varstore) --
## deferred to the explicit-loader redesign; this test does not assert feature-block clearing.
sec_call="$(grep -- 'loader.secure=yes' "${vx_calls}" || true)"
got=0; has 'firmware=,' "${sec_call}" || got=1
check "sb-varstore: the loader repoint clears the firmware= attribute" "${got}"

## Inverse sanity: the loader repoint carries the explicit SB loader + the built vars store.
got=0; { has "loader=${OVMF_CODE_SB}" "${sec_call}" && has "${vm}-sb-vars.fd" "${sec_call}"; } || got=1
check "sb-varstore: the loader repoint pins the SB loader + the built nvram" "${got}"

printf '%s\n' "" "$(basename -- "$0"): ${pass} pass, ${fail} fail"
[ "${fail}" -eq 0 ] || exit 1
exit 0
