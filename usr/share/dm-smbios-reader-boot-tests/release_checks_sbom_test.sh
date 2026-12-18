#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Pins release-checks.bsh check 9 (the SBOM check): it must assert the bomFormat VALUE is CycloneDX,
## NOT merely that the substring 'bomFormat' appears anywhere. Canary: a {"bomFormat":"SPDX"} or an
## empty {} emitter must FAIL the check; only a real CycloneDX SBOM passes. Pre-fix (`grep -q bomFormat`)
## the SPDX body PASSES -- a false green on a regressed / wrong-format emitter.
## Drives the REAL RELEASE_CHECK_CMD[9] string (via the real release_check_cmd getter, sourced from the
## real release-checks.bsh), with stubbed debsbom/derivative-sbom on PATH -- no guest, no root, no network.

## style-ok: R-003 -- 3-space indent to match the dm-smbios-reader-boot-tests siblings.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

here="$(cd -- "$(dirname -- "$(readlink --canonicalize -- "$0")")" && pwd)"
lib="${here}/release-checks.bsh"
[ -r "${lib}" ] || { printf '%s\n' "FATAL: release-checks.bsh not found at ${lib}" >&2; exit 1; }
# shellcheck disable=SC1090
source "${lib}"

cmd9="$(release_check_cmd 9)"
[ -n "${cmd9}" ] || { printf '%s\n' "FATAL: RELEASE_CHECK_CMD[9] is empty" >&2; exit 1; }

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

work="$(mktemp --directory --tmpdir dmrt-relchk.XXXXXX)"
# shellcheck disable=SC2317  ## runs via the EXIT trap
cleanup() { safe-rm --recursive --force -- "${work}"; }
trap cleanup EXIT

stub_dir="${work}/bin"
install -d -- "${stub_dir}"
## debsbom: present only so `command -v debsbom` succeeds (check 9's install-invariant gate).
printf '%s\n' '#!/bin/bash' 'exit 0' > "${stub_dir}/debsbom"
## derivative-sbom: write the controlled SBOM_BODY to its --out path (mirrors the real redirect).
cat > "${stub_dir}/derivative-sbom" <<'EOF'
#!/bin/bash
out=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --out) out="$2"; shift 2 ;;
    *) shift ;;
  esac
done
[ -n "${out}" ] || exit 2
printf '%s\n' "${SBOM_BODY}" > "${out}"
exit 0
EOF
chmod +x "${stub_dir}/debsbom" "${stub_dir}/derivative-sbom"
export PATH="${stub_dir}:${PATH}"

## Run the REAL check 9 string under a subshell; SBOM_BODY (exported) drives the derivative-sbom stub.
run_check9() { ( eval "${cmd9}" ); }

export SBOM_BODY='{"bomFormat": "CycloneDX", "specVersion": "1.5", "components": []}'
c9_rc=0; run_check9 >/dev/null 2>&1 || c9_rc=$?
assert "check 9 PASSES a real CycloneDX SBOM" test "${c9_rc}" -eq 0

export SBOM_BODY='{"bomFormat": "SPDX", "spdxVersion": "SPDX-2.3"}'
sp_rc=0; run_check9 >/dev/null 2>&1 || sp_rc=$?
assert "check 9 FAILS a non-CycloneDX (SPDX) bomFormat (pre-fix substring grep wrongly passed this)" \
   test "${sp_rc}" -ne 0

export SBOM_BODY='{}'
em_rc=0; run_check9 >/dev/null 2>&1 || em_rc=$?
assert "check 9 FAILS an empty {} SBOM" test "${em_rc}" -ne 0

## A compact (no-space) CycloneDX still PASSES -- the ERE tolerates the `":"` separator.
export SBOM_BODY='{"bomFormat":"CycloneDX","specVersion":"1.5"}'
cp_rc=0; run_check9 >/dev/null 2>&1 || cp_rc=$?
assert "check 9 PASSES a compact (no-space) CycloneDX SBOM" test "${cp_rc}" -eq 0

## A line that merely MENTIONS the word CycloneDX with a non-CycloneDX value must still FAIL -- the
## value, not an incidental mention, is what passes.
export SBOM_BODY='{"bomFormat": "SPDX", "note": "this is NOT CycloneDX output"}'
mn_rc=0; run_check9 >/dev/null 2>&1 || mn_rc=$?
assert "check 9 FAILS when bomFormat!=CycloneDX even if CycloneDX appears elsewhere" test "${mn_rc}" -ne 0

## A near-miss VALUE (CycloneDX as a prefix) must FAIL -- the closing quote anchors the EXACT value.
export SBOM_BODY='{"bomFormat": "CycloneDX-invalid"}'
ni_rc=0; run_check9 >/dev/null 2>&1 || ni_rc=$?
assert "check 9 FAILS a near-miss value 'CycloneDX-invalid' (unanchored value would pass it)" test "${ni_rc}" -ne 0

## A DIFFERENT key ending in bomFormat must FAIL -- the opening quote anchors the EXACT key.
export SBOM_BODY='{"notbomFormat": "CycloneDX"}'
nk_rc=0; run_check9 >/dev/null 2>&1 || nk_rc=$?
assert "check 9 FAILS a different key 'notbomFormat' (unanchored key would pass it)" test "${nk_rc}" -ne 0

## An operator line relating bomFormat and CycloneDX must FAIL -- it is not a quoted key:value pair.
export SBOM_BODY='{"error": "bomFormat != CycloneDX"}'
er_rc=0; run_check9 >/dev/null 2>&1 || er_rc=$?
assert "check 9 FAILS an 'error: bomFormat != CycloneDX' line (not a quoted key:value)" test "${er_rc}" -ne 0

printf '%s\n' "" "${pass} pass, ${fail} fail, 0 skip"
[ "${fail}" -eq 0 ] || exit 1
