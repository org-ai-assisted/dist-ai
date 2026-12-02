#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## helper-scripts 'sbom-build-deps-fragment': from the built packages' '.buildinfo'
## in DISTDIR, emit ONE deduped CycloneDX fragment of their Installed-Build-Depends
## as scope=excluded components, scoped to the packages installed in the image
## (the chroot dpkg status DB). Drives the REAL script with fixture inputs.
##
## A missing subject is a HARD FAIL (exit 1). No root, no net.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

[ -v HELPER_SCRIPTS_REPO ] || HELPER_SCRIPTS_REPO=""
if [ -n "${HELPER_SCRIPTS_REPO}" ]; then
   subject="${HELPER_SCRIPTS_REPO}/usr/libexec/helper-scripts/sbom-build-deps-fragment"
else
   subject='/usr/libexec/helper-scripts/sbom-build-deps-fragment'
fi

if [ ! -r "${subject}" ]; then
   printf '%s\n' "FATAL: subject not readable at '${subject}'" >&2
   printf '%s\n' "set HELPER_SCRIPTS_REPO to a helper-scripts checkout, or install helper-scripts" >&2
   exit 1
fi

test_dir="$(mktemp --directory)"
cleanup_handler() {
   safe-rm --recursive --force -- "${test_dir}" || true
}
if ! type -P safe-rm >/dev/null 2>&1; then
   printf '%s\n' "FATAL: safe-rm not on PATH" >&2
   exit 1
fi
trap cleanup_handler EXIT

pass=0
fail=0
check() {
   local label got want
   label="$1"; got="$2"; want="$3"
   if [ "${got}" = "${want}" ]; then
      printf '%s\n' "PASS: ${label}"; pass=$((pass + 1))
   else
      printf '%s\n' "FAIL: ${label} (got '${got}', want '${want}')" >&2; fail=$((fail + 1))
   fi
}

## ===== fixtures =====
## Two installed packages sharing a build dep (debhelper) -> dedup. A third
## package (cout) is NOT installed -> its unique build dep must be excluded.
distdir="${test_dir}/distdir"
mkdir --parents -- "${distdir}"

cat > "${distdir}/aout_1-1_amd64.buildinfo" <<'EOF'
Format: 1.0
Source: aout
Binary: aout-bin
Architecture: amd64
Version: 1-1
Installed-Build-Depends:
 debhelper (= 13.1),
 zlib1g-dev (= 1:1.3-1)
EOF

cat > "${distdir}/bout_1-1_amd64.buildinfo" <<'EOF'
Format: 1.0
Source: bout
Binary: bout-bin
Architecture: amd64
Version: 1-1
Installed-Build-Depends:
 debhelper (= 13.1),
 libfoo-dev (= 2.0)
EOF

cat > "${distdir}/cout_1-1_amd64.buildinfo" <<'EOF'
Format: 1.0
Source: cout
Binary: cout-bin
Architecture: amd64
Version: 1-1
Installed-Build-Depends:
 unique-dep (= 9.9)
EOF

## dpkg status: aout-bin + bout-bin installed; cout-bin only config-files (removed
## but not purged -> NOT installed) so the scoping drops cout's unique-dep.
status="${test_dir}/status"
printf '%s\n' \
   'Package: aout-bin' 'Status: install ok installed' 'Version: 1-1' '' \
   'Package: bout-bin' 'Status: install ok installed' 'Version: 1-1' '' \
   'Package: cout-bin' 'Status: deinstall ok config-files' 'Version: 1-1' '' \
   > "${status}"

## ===== run the generator =====
out="${test_dir}/build-deps.cdx.json"
"${subject}" --distdir "${distdir}" --dpkg-status "${status}" --out "${out}" \
   --require-nonempty 2>/dev/null

## union of installed aout+bout build deps, deduped: debhelper, zlib1g-dev, libfoo-dev
check "fragment: deduped union component count" \
   "$(jq -r '.components | length' "${out}")" "3"
check "fragment: every component scope=excluded" \
   "$(jq -r '[.components[].scope] | all(. == "excluded")' "${out}")" "true"
check "fragment: every bom-ref carries the #build-depends suffix" \
   "$(jq -r '[.components[]."bom-ref"] | all(endswith("#build-depends"))' "${out}")" "true"
check "fragment: every component type=library" \
   "$(jq -r '[.components[].type] | all(. == "library")' "${out}")" "true"
check "dedup: shared debhelper appears exactly once" \
   "$(jq -r '[.components[] | select(.name == "debhelper")] | length' "${out}")" "1"
check "scoping: cout is not installed, so unique-dep is absent" \
   "$(jq -r 'any(.components[]; .purl | contains("unique-dep"))' "${out}")" "false"
## purls are UNQUALIFIED (no ?arch=&distro=): that is what keeps them distinct from
## debsbom's qualified runtime purls so sbom-fragment-merge never sees a duplicate.
check "purl: bare pkg:deb/debian/<name>@<version>, no qualifiers" \
   "$(jq -r '.components[] | select(.name == "debhelper") | .purl' "${out}")" \
   "pkg:deb/debian/debhelper@13.1"
check "purl: an epoch ':' is preserved literally in the version" \
   "$(jq -r '.components[] | select(.name == "zlib1g-dev") | .purl' "${out}")" \
   "pkg:deb/debian/zlib1g-dev@1:1.3-1"
check "component carries the exact version field" \
   "$(jq -r '.components[] | select(.name == "libfoo-dev") | .version' "${out}")" "2.0"
check "fragment: components sorted by bom-ref (reproducible order)" \
   "$(jq -r '[.components[]."bom-ref"] == ([.components[]."bom-ref"] | sort)' "${out}")" "true"
check "fragment: valid CycloneDX envelope" \
   "$(jq -r '.bomFormat + " " + .specVersion' "${out}")" "CycloneDX 1.6"

## the fragments.d output directory may not pre-exist -- the generator creates it.
nested_out="${test_dir}/fresh/sub/dir/build-deps.cdx.json"
"${subject}" --distdir "${distdir}" --dpkg-status "${status}" --out "${nested_out}" 2>/dev/null
check "generator creates a missing output directory" \
   "$([ -f "${nested_out}" ] && printf '%s' yes || printf '%s' no)" "yes"

## determinism: a second run is byte-identical.
rerun="${test_dir}/rerun.cdx.json"
"${subject}" --distdir "${distdir}" --dpkg-status "${status}" --out "${rerun}" 2>/dev/null
check "deterministic: two runs produce byte-identical output" \
   "$(cmp -s "${out}" "${rerun}" && printf '%s' same || printf '%s' diff)" "same"

## --require-nonempty: hard error when no installed package has a .buildinfo.
empty_status="${test_dir}/empty-status"
printf '%s\n' 'Package: unrelated' 'Status: install ok installed' 'Version: 1' '' \
   > "${empty_status}"
rc=0
"${subject}" --distdir "${distdir}" --dpkg-status "${empty_status}" \
   --out "${test_dir}/should-not-exist.json" --require-nonempty 2>/dev/null || rc=$?
check "--require-nonempty: non-zero exit when no build-dep component is produced" \
   "$([ "${rc}" -ne 0 ] && printf '%s' nonzero || printf '%s' zero)" "nonzero"

## without --require-nonempty: empty fragment, clean exit.
empty_out="${test_dir}/empty.cdx.json"
"${subject}" --distdir "${distdir}" --dpkg-status "${empty_status}" --out "${empty_out}" 2>/dev/null
check "no --require-nonempty: empty components, exit 0" \
   "$(jq -r '.components | length' "${empty_out}")" "0"

printf '%s\n' "" "${pass} pass, ${fail} fail, 0 skip"
if [ "${fail}" -ne 0 ]; then
   printf '%s\n' "FAILURES" >&2
   exit 1
fi
printf '%s\n' "OK"
