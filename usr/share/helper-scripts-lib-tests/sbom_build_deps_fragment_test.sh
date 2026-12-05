#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## helper-scripts 'sbom-build-deps-fragment': from the built packages' '.buildinfo'
## in DISTDIR, emit ONE deduped CycloneDX fragment of their Installed-Build-Depends
## as scope=excluded components, scoped to the packages installed in the image (the
## chroot dpkg status DB) by the artifacts the build actually produced -- the
## name+version+arch parsed from the Checksums '.deb' filenames. Drives the REAL
## script with fixture inputs.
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

if ! type -P safe-rm >/dev/null 2>&1; then
   printf '%s\n' "FATAL: safe-rm not on PATH" >&2
   exit 1
fi

## The subject imports python3-debian (deb822) at module load, so a missing dep
## makes every invocation die at import. Probe it up front (--help loads the
## module but does no work) so a dependency gap FATALs with a clear message
## instead of silently aborting a later bare invocation under errexit.
if ! "${subject}" --help >/dev/null 2>&1; then
   printf '%s\n' "FATAL: subject '${subject}' failed to load; a dependency is missing (e.g. python3-debian)." >&2
   exit 1
fi

test_dir="$(mktemp --directory)"
cleanup_handler() {
   safe-rm --recursive --force -- "${test_dir}" || true
}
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

## A dummy 64-hex Checksums-Sha256 digest; only the trailing filename is parsed.
h='0000000000000000000000000000000000000000000000000000000000000000'

## ===== fixtures =====
distdir="${test_dir}/distdir"
mkdir --parents -- "${distdir}"

## aout: installed (1-1/amd64). Shares debhelper with bout (dedup); carries an epoch
## version (zlib1g-dev) and a multiarch pair (libc6 + libc6:i386 -> ONE bare purl).
cat > "${distdir}/aout_1-1_amd64.buildinfo" <<EOF
Format: 1.0
Source: aout
Binary: aout-bin
Architecture: amd64
Version: 1-1
Checksums-Sha256:
 ${h} 100 aout-bin_1-1_amd64.deb
Installed-Build-Depends:
 debhelper (= 13.1),
 zlib1g-dev (= 1:1.3-1),
 libc6 (= 2.40-5),
 libc6:i386 (= 2.40-5)
EOF

## bout: installed (1-1/amd64). Trailing comma in the field must not crash.
cat > "${distdir}/bout_1-1_amd64.buildinfo" <<EOF
Format: 1.0
Source: bout
Binary: bout-bin
Architecture: amd64
Version: 1-1
Checksums-Sha256:
 ${h} 100 bout-bin_1-1_amd64.deb
Installed-Build-Depends:
 debhelper (= 13.1),
 libfoo-dev (= 2.0),
EOF

## cout: NOT installed -> scoping must drop its unique dep.
cat > "${distdir}/cout_1-1_amd64.buildinfo" <<EOF
Format: 1.0
Source: cout
Binary: cout-bin
Architecture: amd64
Version: 1-1
Checksums-Sha256:
 ${h} 100 cout-bin_1-1_amd64.deb
Installed-Build-Depends:
 unique-dep (= 9.9)
EOF

## aout at a STALE version: a cached DISTDIR leftover. aout-bin is installed at 1-1,
## not 0.9, so this build's deps must be excluded.
cat > "${distdir}/aout_0.9_amd64.buildinfo" <<EOF
Format: 1.0
Source: aout
Binary: aout-bin
Architecture: amd64
Version: 0.9
Checksums-Sha256:
 ${h} 100 aout-bin_0.9_amd64.deb
Installed-Build-Depends:
 stale-dep (= 0.1)
EOF

## bout for a FOREIGN architecture (same version). The image installs amd64, so the
## arm64 build's deps must be excluded.
cat > "${distdir}/bout_1-1_arm64.buildinfo" <<EOF
Format: 1.0
Source: bout
Binary: bout-bin
Architecture: arm64
Version: 1-1
Checksums-Sha256:
 ${h} 100 bout-bin_1-1_arm64.deb
Installed-Build-Depends:
 arm-only-dep (= 5.5)
EOF

## dout: installed, EMPTY Installed-Build-Depends -- must not crash.
cat > "${distdir}/dout_1-1_amd64.buildinfo" <<EOF
Format: 1.0
Source: dout
Binary: dout-bin
Architecture: amd64
Version: 1-1
Checksums-Sha256:
 ${h} 100 dout-bin_1-1_amd64.deb
Installed-Build-Depends:
EOF

## gout: a build that produced only 'gout' (gout-extra is a control stanza excluded
## by a build profile -- listed in Binary + its arch in the build-wide Architecture,
## but NOT in Checksums). Only gout-extra is installed. Matching on produced
## artifacts must NOT admit this build via the unrelated installed gout-extra.
cat > "${distdir}/gout_1-1_amd64.buildinfo" <<EOF
Format: 1.0
Source: gout
Binary: gout gout-extra
Architecture: amd64
Version: 1-1
Checksums-Sha256:
 ${h} 100 gout_1-1_amd64.deb
Installed-Build-Depends:
 injected-dep (= 9.9.9)
EOF

## hout-legacy: a per-binary version override (dpkg-gencontrol -v) PLUS an epoch in
## dpkg status. The '.buildinfo' Version header is the source changelog version
## (1.0-1), but the produced '.deb' and dpkg status carry 2.0-1. Matching on the
## filename (epoch-stripped) must still recognise it. This also guards the epoch-less
## contract: installed epoch 5 vs an epoch-stripped filename FAILS an epoch-exact matcher.
cat > "${distdir}/hout_1.0-1_amd64.buildinfo" <<EOF
Format: 1.0
Source: hout
Binary: hout-legacy
Architecture: amd64
Version: 1.0-1
Checksums-Sha256:
 ${h} 100 hout-legacy_2.0-1_amd64.deb
Installed-Build-Depends:
 base-files (= 13)
EOF

## jout: epoch present and EQUAL on both header and dpkg status -- must match.
cat > "${distdir}/jout_5-1_amd64.buildinfo" <<EOF
Format: 1.0
Source: jout
Binary: jout-bin
Architecture: amd64
Version: 2:5-1
Checksums-Sha256:
 ${h} 100 jout-bin_5-1_amd64.deb
Installed-Build-Depends:
 jout-dep (= 4)
EOF

## iout: a build producing a regular .deb AND a dbgsym .ddeb. Only the dbgsym is
## installed -- the .ddeb artifact must be recognised, not skipped.
cat > "${distdir}/iout_1-1_amd64.buildinfo" <<EOF
Format: 1.0
Source: iout
Binary: iout-bin iout-bin-dbgsym
Architecture: amd64
Version: 1-1
Checksums-Sha256:
 ${h} 100 iout-bin_1-1_amd64.deb
 ${h} 100 iout-bin-dbgsym_1-1_amd64.ddeb
Installed-Build-Depends:
 ddeb-dep (= 2)
EOF

## dpkg status: aout-bin, bout-bin, dout-bin installed 1-1/amd64; gout-extra and
## hout-legacy installed; jout-bin (epoch 2) and iout-bin-dbgsym installed; cout-bin
## only config-files (removed, not purged).
status="${test_dir}/status"
printf '%s\n' \
   'Package: aout-bin' 'Status: install ok installed' 'Version: 1-1' 'Architecture: amd64' '' \
   'Package: bout-bin' 'Status: install ok installed' 'Version: 1-1' 'Architecture: amd64' '' \
   'Package: dout-bin' 'Status: install ok installed' 'Version: 1-1' 'Architecture: amd64' '' \
   'Package: gout-extra' 'Status: install ok installed' 'Version: 1-1' 'Architecture: amd64' '' \
   'Package: hout-legacy' 'Status: install ok installed' 'Version: 5:2.0-1' 'Architecture: amd64' '' \
   'Package: jout-bin' 'Status: install ok installed' 'Version: 2:5-1' 'Architecture: amd64' '' \
   'Package: iout-bin-dbgsym' 'Status: install ok installed' 'Version: 1-1' 'Architecture: amd64' '' \
   'Package: cout-bin' 'Status: deinstall ok config-files' 'Version: 1-1' 'Architecture: amd64' '' \
   > "${status}"

## ===== run the generator =====
out="${test_dir}/build-deps.cdx.json"
## No 2>/dev/null: a dependency or runtime error here must surface a diagnostic,
## not vanish into a silent errexit abort (the dep precheck above catches the
## common import gap, but keep the happy path honest).
"${subject}" --distdir "${distdir}" --dpkg-status "${status}" --out "${out}" \
   --out-base "${test_dir}" --require-nonempty

## matched aout, bout, dout, hout-legacy, jout, iout -> debhelper, zlib1g-dev, libc6,
## libfoo-dev, base-files, jout-dep, ddeb-dep = 7. (dout none; cout/stale/arm64/gout
## excluded.)
check "fragment: deduped, scoped component count" \
   "$(jq -r '.components | length' "${out}")" "7"
check "fragment: every component scope=excluded" \
   "$(jq -r '[.components[].scope] | all(. == "excluded")' "${out}")" "true"
check "fragment: every bom-ref carries the #build-depends suffix" \
   "$(jq -r '[.components[]."bom-ref"] | all(endswith("#build-depends"))' "${out}")" "true"
check "dedup: shared debhelper appears exactly once" \
   "$(jq -r '[.components[] | select(.name == "debhelper")] | length' "${out}")" "1"
check "scoping: cout not installed -> unique-dep absent" \
   "$(jq -r 'any(.components[]; .purl | contains("unique-dep"))' "${out}")" "false"
check "version match: stale aout 0.9 excluded -> stale-dep absent" \
   "$(jq -r 'any(.components[]; .purl | contains("stale-dep"))' "${out}")" "false"
check "arch match: arm64 build excluded on amd64 image -> arm-only-dep absent" \
   "$(jq -r 'any(.components[]; .purl | contains("arm-only-dep"))' "${out}")" "false"
## produced-artifact scoping: an installed control-stanza sibling (gout-extra) that
## this build did NOT actually produce must not admit the build.
check "produced-artifact: unbuilt Binary sibling -> injected-dep absent" \
   "$(jq -r 'any(.components[]; .purl | contains("injected-dep"))' "${out}")" "false"
## per-binary version override + epoch: matched via the Checksums filename.
check "version override+epoch: hout-legacy matched -> base-files present" \
   "$(jq -r 'any(.components[]; .name == "base-files")' "${out}")" "true"
## epoch match: header+status both epoch 2 -> jout matched.
check "epoch match: jout (epoch 2 both sides) matched -> jout-dep present" \
   "$(jq -r 'any(.components[]; .name == "jout-dep")' "${out}")" "true"
## .ddeb artifact recognised: only the dbgsym is installed, yet its build is matched.
check "ddeb: dbgsym .ddeb artifact matched -> ddeb-dep present" \
   "$(jq -r 'any(.components[]; .name == "ddeb-dep")' "${out}")" "true"
## multiarch collapses to ONE BARE purl (no ?arch=) -- adding ?arch= would collide
## with debsbom's runtime purl and abort the merge.
check "multiarch: libc6 is one bare purl, no qualifier" \
   "$(jq -r '[.components[] | select(.name == "libc6")] | length' "${out}")" "1"
check "multiarch: libc6 purl is exactly the bare form" \
   "$(jq -r '.components[] | select(.name == "libc6") | .purl' "${out}")" \
   "pkg:deb/debian/libc6@2.40-5"
check "no purl carries any ?qualifier (distinct from debsbom's ?arch= purls)" \
   "$(jq -r 'any(.components[]; .purl | contains("?"))' "${out}")" "false"
check "purl: epoch ':' preserved literally" \
   "$(jq -r '.components[] | select(.name == "zlib1g-dev") | .purl' "${out}")" \
   "pkg:deb/debian/zlib1g-dev@1:1.3-1"
check "fragment: components sorted by bom-ref" \
   "$(jq -r '[.components[]."bom-ref"] == ([.components[]."bom-ref"] | sort)' "${out}")" "true"
check "fragment: valid CycloneDX envelope" \
   "$(jq -r '.bomFormat + " " + .specVersion' "${out}")" "CycloneDX 1.6"
check "output is world-readable mode 0644" \
   "$(stat -c '%a' "${out}")" "644"

## the fragments.d output directory may not pre-exist -- the generator creates it.
nested_out="${test_dir}/fresh/sub/dir/build-deps.cdx.json"
"${subject}" --distdir "${distdir}" --dpkg-status "${status}" --out "${nested_out}" --out-base "${test_dir}" 2>/dev/null
check "generator creates a missing output directory" \
   "$([ -f "${nested_out}" ] && printf '%s' yes || printf '%s' no)" "yes"

## determinism: a second run is byte-identical.
rerun="${test_dir}/rerun.cdx.json"
"${subject}" --distdir "${distdir}" --dpkg-status "${status}" --out "${rerun}" --out-base "${test_dir}" 2>/dev/null
check "deterministic: two runs produce byte-identical output" \
   "$(cmp -s "${out}" "${rerun}" && printf '%s' same || printf '%s' diff)" "same"

## symlink safety: a pre-planted '<out>.tmp' symlink must NOT be written through
## (the generator uses a random mkstemp name, not a predictable '<out>.tmp').
victim="${test_dir}/victim.txt"
printf '%s\n' "ORIGINAL" > "${victim}"
sym_out="${test_dir}/symdir/build-deps.cdx.json"
mkdir --parents -- "${test_dir}/symdir"
ln --symbolic -- "${victim}" "${sym_out}.tmp"
"${subject}" --distdir "${distdir}" --dpkg-status "${status}" --out "${sym_out}" --out-base "${test_dir}" 2>/dev/null
check "symlink safety: pre-planted <out>.tmp symlink target untouched" \
   "$(cat "${victim}")" "ORIGINAL"
check "symlink safety: output is a real fragment, not the symlink target" \
   "$(jq -r '.components | length' "${sym_out}")" "7"

## #17 symlink ESCAPE: a package-planted directory symlink in the output PATH (here
## 'usr/share/sbom -> <escape>', as a chroot postinst could plant) must NOT let the
## host-side write escape the trusted --out-base. The generator resolves the real output
## dir and REFUSES when it falls outside the base. CANARY: the pre-fix generator (no
## --out-base containment) followed the symlink and wrote into the escape target.
escape_dir="${test_dir}/escape-target"
base_dir="${test_dir}/chrootbase"
mkdir --parents -- "${escape_dir}" "${base_dir}/usr/share"
ln --symbolic -- "${escape_dir}" "${base_dir}/usr/share/sbom"
esc_rc=0
"${subject}" --distdir "${distdir}" --dpkg-status "${status}" \
   --out "${base_dir}/usr/share/sbom/fragments.d/build-deps.cdx.json" \
   --out-base "${base_dir}" 2>/dev/null || esc_rc=$?
check "escape: a symlinked output parent escaping --out-base is REFUSED (nonzero exit)" \
   "$([ "${esc_rc}" -ne 0 ] && printf '%s' nonzero || printf '%s' zero)" "nonzero"
check "escape: nothing was written into the symlink's escape target" \
   "$([ -e "${escape_dir}/fragments.d/build-deps.cdx.json" ] && printf '%s' leaked || printf '%s' clean)" "clean"
## Stronger than the leaf-file check: the containment refusal must happen BEFORE any os.makedirs, so
## not even the fragments.d DIRECTORY may appear in the escape target. A generator that created the
## escaped dir and only then bailed would leave that dir behind (and the pre-#17 generator, which
## followed the symlink, created it outright) -- caught here.
check "escape: not even the fragments.d directory was created in the escape target" \
   "$([ -e "${escape_dir}/fragments.d" ] && printf '%s' leaked || printf '%s' clean)" "clean"

## --require-nonempty: hard error when no installed package has a .buildinfo.
empty_status="${test_dir}/empty-status"
printf '%s\n' 'Package: unrelated' 'Status: install ok installed' 'Version: 1' 'Architecture: amd64' '' \
   > "${empty_status}"
rc=0
"${subject}" --distdir "${distdir}" --dpkg-status "${empty_status}" \
   --out "${test_dir}/should-not-exist.json" --out-base "${test_dir}" --require-nonempty 2>/dev/null || rc=$?
check "--require-nonempty: non-zero exit when no build-dep component is produced" \
   "$([ "${rc}" -ne 0 ] && printf '%s' nonzero || printf '%s' zero)" "nonzero"

## without --require-nonempty: empty fragment, clean exit.
empty_out="${test_dir}/empty.cdx.json"
"${subject}" --distdir "${distdir}" --dpkg-status "${empty_status}" --out "${empty_out}" --out-base "${test_dir}" 2>/dev/null
check "no --require-nonempty: empty components, exit 0" \
   "$(jq -r '.components | length' "${empty_out}")" "0"

printf '%s\n' "" "${pass} pass, ${fail} fail, 0 skip"
if [ "${fail}" -ne 0 ]; then
   printf '%s\n' "FAILURES" >&2
   exit 1
fi
printf '%s\n' "OK"
