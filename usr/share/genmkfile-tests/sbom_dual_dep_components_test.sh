#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003  ## 3-space indent to match the sibling genmkfile-tests suites.

## Regression: a package that is BOTH a runtime Depends AND a Build-Depends must yield TWO
## distinct components in 'genmkfile sbom' output -- one runtime (no scope) and one
## scope=excluded whose bom-ref carries a '?build-dep=true' purl qualifier -- NOT a single deduped component.
##
## Why guard it: the two components share the same package-url (name-only, no version), so
## their DISTINCTNESS rests on (a) the emitter qualifying the excluded one's bom-ref
## ('?build-dep=true', sbom-cyclonedx.py deb_component) and (b) cyclonedx-python-lib's
## Component __eq__/__hash__ keeping two same-purl/different-bom-ref/different-scope components
## apart in the BOM's component SET. The build pulls whatever cyclonedx version sits in the
## cowbuilder chroot; a future upgrade that hashed by purl alone -- or an emitter edit dropping
## the bom-ref suffix -- would silently collapse the pair to one, dropping the runtime OR the
## build-supply-chain record with no error. This pins the surviving pair.
##
## FORWARD-GUARD, no red-on-current-code canary: cyclonedx-python-lib 9.1.0 keeps the pair
## distinct robustly -- even with the emitter's '?build-dep=true' qualifier removed the two survive
## (the lib reassigns the then-colliding bom-ref, non-reproducibly; the reproducible suite guards
## THAT). So no current edit collapses the pair to canary against. It trips only if a FUTURE
## cyclonedx dedups same-purl components by hashing on purl alone -- the exact silent gate-escape
## this pins. The version-sensitive assertion is deliberate: a green here re-confirms the chroot's
## cyclonedx still keeps the pair apart.
##
## Hermetic: a throwaway source package (debian/control + debian/changelog, NO REUSE metadata so
## the opt-in 'reuse' license path stays off). Only python3-cyclonedx-lib + python3-packageurl are
## needed -- genmkfile's own Depends, so a missing one is an ENVIRONMENT bug that fails loud, never
## a skip. Exit: 0 pass | 1 fail | 77 skip (no genmkfile checkout wired).

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

## Shared genmkfile binary discovery + checkout capability gate (sibling suites resolve the
## same binary, so they cannot drift to different subjects/skips).
test_dir="$(dirname -- "$(readlink --canonicalize -- "${BASH_SOURCE[0]}")")"
_common_dir="${test_dir}/../dist-ai-tests-common"
[ -r "${_common_dir}/genmkfile-locate.bash" ] || _common_dir="/usr/share/dist-ai-tests-common"
# shellcheck source=../dist-ai-tests-common/genmkfile-locate.bash
source "${_common_dir}/genmkfile-locate.bash"
genmkfile_require_bin
# shellcheck disable=SC2154  ## set by genmkfile_require_bin in the sourced helper
genmkfile_bin="${genmkfile_bin_path}"
printf '%s\n' "INFO: genmkfile under test: ${genmkfile_bin}"

workdir="$(mktemp --directory)"
cleanup() { safe-rm --recursive --force -- "${workdir}"; }
trap cleanup EXIT
mkdir --parents -- "${workdir}/tree/debian"

## The sentinel 'sbom-dual-dep' is declared in BOTH Depends and Build-Depends. make_sbom reads
## Depends -> DEPS and Build-Depends* -> BUILD_DEPS independently (no cross-list dedup), so the
## name reaches the emitter in both lists. No REUSE.toml -> the license path stays off.
## ':any' and ':native' qualify the dependency. They are not part of the package name.
cat > "${workdir}/tree/debian/control" <<'EOF'
Source: sbomdualdemo
Section: net
Priority: optional
Maintainer: Test <test@example.com>
Build-Depends: debhelper-compat (= 13), sbom-dual-dep:native
Standards-Version: 4.7.2

Package: sbomdualdemo
Architecture: all
Depends: bash, sbom-dual-dep:any, ${interp}:any, ${misc:Depends}
Description: genmkfile SBOM dual runtime+build dependency fixture
 Throwaway package exercising 'genmkfile sbom' with one dep in both lists.
EOF

cat > "${workdir}/tree/debian/changelog" <<'EOF'
sbomdualdemo (1.0-1) unstable; urgency=medium

  * Fixture.

 -- Test <test@example.com>  Tue, 14 Nov 2023 00:00:00 +0000
EOF

export dist_sbom_packages_dir="${workdir}/dist-sbom"
sbom_file="${dist_sbom_packages_dir}/sbomdualdemo_1.0-1_source.cdx.json"

## Keep stderr: a failure must surface its REAL cause (likeliest a missing python3-cyclonedx-lib /
## python3-packageurl, but a dispatcher-preamble abort prints here too and must be visible).
if ! ( cd -- "${workdir}/tree" && "${genmkfile_bin}" sbom ) >/dev/null 2>"${workdir}/sbom.err"; then
   printf '%s\n' "FATAL: 'genmkfile sbom' failed (python3-cyclonedx-lib / python3-packageurl absent?). genmkfile stderr:" >&2
   cat -- "${workdir}/sbom.err" >&2
   exit 1
fi

fail=0
check() {
   ## check <description> <jq-filter-returning-true/false>
   local desc="$1" filter="$2" got
   got="$(jq -r "${filter}" "${sbom_file}")"
   if [ "${got}" = "true" ]; then
      printf '%s\n' "PASS: ${desc}"
   else
      printf '%s\n' "FAIL: ${desc} (jq returned '${got}')" >&2
      fail=1
   fi
}

## Exactly two components named sbom-dual-dep survived the component set (not deduped to one).
check "dual dep yields exactly two components (not deduped)" \
   '([.components[]? | select(.name == "sbom-dual-dep")] | length) == 2'
## Exactly one is the runtime component: NOT scope=excluded, bom-ref NOT the build-dep-qualified variant.
check "one runtime component (no excluded scope, plain bom-ref)" \
   '([.components[]? | select(.name == "sbom-dual-dep" and (.scope != "excluded") and ((."bom-ref" // "") | contains("build-dep=true") | not))] | length) == 1'
## Exactly one is the build component: scope=excluded AND bom-ref carrying the '?build-dep=true' purl qualifier.
check "one build component (scope=excluded, bom-ref '?build-dep=true')" \
   '([.components[]? | select(.name == "sbom-dual-dep" and .scope == "excluded" and ((."bom-ref" // "") | contains("build-dep=true")))] | length) == 1'
## '${interp}:any' has no package name without its substitution.
check "only the real dependencies are components" \
   '([.components[]?.name] | unique) == ["bash", "debhelper-compat", "sbom-dual-dep"]'

if [ "${fail}" -ne 0 ]; then
   printf '%s\n' "sbom_dual_dep_components_test.sh: FAIL -- dual runtime+build dep did not yield two distinct components" >&2
   printf '%s\n' "components named sbom-dual-dep:" >&2
   jq -r '[.components[]? | select(.name == "sbom-dual-dep") | {name, scope, bomref: ."bom-ref"}]' "${sbom_file}" >&2 || true
   exit 1
fi
printf '%s\n' "sbom_dual_dep_components_test.sh: 4 pass, 0 fail"
