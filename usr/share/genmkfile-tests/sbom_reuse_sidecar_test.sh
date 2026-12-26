#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003  ## 3-space indent, matching the genmkfile-tests siblings (sbom_reproducible_test.sh et al.)

## Regression: 'genmkfile sbom' must make its generated SBOM SELF-COVERING for REUSE by
## emitting a '.license' sidecar next to usr/share/sbom/<pkg>.cdx.json, so a package that
## adopts SBOM output needs NO hand-added 'usr/share/sbom/**' glob in its REUSE.toml. Without
## the sidecar a forgotten glob fails 'reuse lint' only at build time, far from the cause.
##
## Drives the REAL 'genmkfile sbom' against throwaway REUSE-enabled source trees (no synthetic
## copy of the emitter), then lints with the REAL 'reuse'. Assertions:
##   - single-package: a '.license' sidecar is emitted, carrying AGPL-3.0-or-later; and
##     'reuse lint' PASSES on a tree whose REUSE.toml does NOT cover usr/share/sbom.
##   - license-source: on an MIT-only tree the sidecar declares the TREE's license (MIT), NOT a
##     hardcoded AGPL, and 'reuse lint' PASSES. Pre-fix genmkfile wrote AGPL unconditionally,
##     which both mis-declares the license and fails lint on a tree with no AGPL text.
##   - CANARY: delete that sidecar and 'reuse lint' FAILS (the SBOM is uncovered) -- so the
##     sidecar is what provides coverage. Pre-fix genmkfile emitted NO sidecar, so on it the
##     generated tree is exactly this uncovered state and the pass assertion fails -> true
##     regression, not a tautology.
##   - coexistence: adding the usr/share/sbom glob back (as sdwdate ships it, AGPL +
##     precedence closest) and regenerating keeps 'reuse lint' PASSING -- sidecar and glob do
##     not conflict (same id; closest wins).
##   - multi-package: a multi-binary tree (a '#<pkg>'-tagged pkgfile) emits NO sidecar -- its
##     name would carry genmkfile's trailing '#<pkg>' install-hash, which both misparses into a
##     bogus package AND cannot match REUSE's '<file>.license' rule. Guards against a future
##     edit dropping the single-package gate and shipping a build-breaking sidecar.
##   - divergent glob: MIT code + a usr/share/sbom/** CC0 glob (closest) -- the sidecar id must
##     be computed from the PRISTINE tree (-> MIT) and match the SBOM document, NOT absorb the
##     glob's CC0 by scanning the freshly-written .cdx.json. Asserts no divergence, lint PASSES,
##     and idempotency across a second run.
##   - empty-license: a REUSE.toml declaring no licenses -> genmkfile fails closed BEFORE writing
##     any SBOM, leaving no orphaned, uncovered .cdx.json behind.
##
## Hermetic: throwaway source trees + a placeholder LICENSES text (reuse checks the file is
## present, not its contents). 'reuse' is REQUIRED here (the whole suite exercises the REUSE
## path) -- its absence is an ENVIRONMENT bug, so it fails loud, never a skip. Exit: 0 pass |
## 1 fail | 77 skip (no genmkfile checkout wired).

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

## 'reuse' is a hard requirement here (genmkfile's own conditional Depends, used by the
## emitter and by this suite's lint). Assume it present and call it directly: a missing one
## makes the first 'genmkfile sbom' abort at its make_require reuse, surfaced loud by run_sbom.

workdir="$(mktemp --directory)"
# shellcheck disable=SC2317  ## runs via the EXIT trap
cleanup() { safe-rm --recursive --force -- "${workdir}"; }
trap cleanup EXIT

copyright_line='SPDX-FileCopyrightText: ENCRYPTED SUPPORT LLC <adrelanos@kicksecure.com>'
license_line='SPDX-License-Identifier: AGPL-3.0-or-later'

## Lay a minimal REUSE-compliant source tree into $1. $2 = extra REUSE.toml path globs (one
## per line, already quoted+comma-terminated) merged into the single annotation, or empty.
make_reuse_tree() {
   local dir="$1" extra_paths="${2:-}" license_id="${3:-AGPL-3.0-or-later}"
   mkdir --parents -- "${dir}/debian" "${dir}/usr/share/sbom" "${dir}/LICENSES"
   cat > "${dir}/debian/control" <<'EOF'
Source: sbomreusedemo
Section: net
Priority: optional
Maintainer: Test <test@example.com>
Build-Depends: debhelper-compat (= 13)
Standards-Version: 4.7.2

Package: sbomreusedemo
Architecture: all
Depends: bash, ${misc:Depends}
Description: genmkfile SBOM REUSE sidecar fixture
 Throwaway package exercising the SBOM '.license' sidecar.
EOF
   cat > "${dir}/debian/changelog" <<'EOF'
sbomreusedemo (1.0-1) unstable; urgency=medium

  * Fixture.

 -- Test <test@example.com>  Tue, 14 Nov 2023 00:00:00 +0000
EOF
   ## reuse only checks the license text file is PRESENT, not its contents.
   printf '%s\n' "placeholder ${license_id} text for the fixture" \
      > "${dir}/LICENSES/${license_id}.txt"
   {
      printf '%s\n' 'version = 1' '' '[[annotations]]' 'path = ['
      printf '%s\n' '  "debian/**",'
      [ -z "${extra_paths}" ] || printf '%s\n' "${extra_paths}"
      printf '%s\n' ']' 'precedence = "closest"' \
         "SPDX-FileCopyrightText = \"ENCRYPTED SUPPORT LLC <adrelanos@kicksecure.com>\"" \
         "SPDX-License-Identifier = \"${license_id}\""
   } > "${dir}/REUSE.toml"
}

run_sbom() {
   local dir="$1"
   ( unset SOURCE_DATE_EPOCH; cd -- "${dir}" && "${genmkfile_bin}" sbom ) >/dev/null 2>"${dir}/sbom.err" || {
      printf '%s\n' "FATAL: 'genmkfile sbom' failed in ${dir}. genmkfile stderr:" >&2
      cat -- "${dir}/sbom.err" >&2
      exit 1
   }
}

lint_ok() { ( cd -- "$1" && reuse --root . lint ) >/dev/null 2>&1; }

fail=0
pass() { printf '%s\n' "PASS: $1"; }
die()  { printf '%s\n' "FAIL: $1" >&2; fail=1; }

## ---- single-package: sidecar emitted, AGPL, and makes the tree REUSE-compliant -------------
single="${workdir}/single"
make_reuse_tree "${single}" ""   ## REUSE.toml covers debian/** only, NOT usr/share/sbom
run_sbom "${single}"

sbom_json="${single}/usr/share/sbom/sbomreusedemo.cdx.json"
sidecar="${sbom_json}.license"
[ -f "${sbom_json}" ] || die "SBOM not generated at ${sbom_json}"

if [ -f "${sidecar}" ]; then
   pass "single-package: '.license' sidecar emitted"
else
   die "single-package: no '.license' sidecar next to the generated SBOM"
fi

if [ -f "${sidecar}" ] && grep --quiet --fixed-strings -- "${license_line}" "${sidecar}" \
   && grep --quiet --fixed-strings -- "${copyright_line}" "${sidecar}"; then
   pass "sidecar carries AGPL-3.0-or-later + the project copyright"
else
   die "sidecar missing the expected AGPL-3.0-or-later / copyright lines"
fi

if lint_ok "${single}"; then
   pass "reuse lint passes with the sidecar, NO usr/share/sbom glob in REUSE.toml"
else
   die "reuse lint failed although the sidecar should self-cover the SBOM"
fi

## ---- CANARY: remove the sidecar -> the SBOM is uncovered -> lint FAILS ----------------------
## This is the generated-tree state of the PRE-FIX genmkfile (no sidecar), so the pass
## assertion above fails on it: a real regression, not a tautology.
safe-rm --force -- "${sidecar}"
if lint_ok "${single}"; then
   die "CANARY: reuse lint PASSED without the sidecar -- coverage is not coming from the sidecar"
else
   pass "CANARY: without the sidecar the SBOM is uncovered and reuse lint fails"
fi

## ---- license-source: sidecar declares the TREE's license (MIT), not a hardcoded AGPL ---------
## Pre-fix genmkfile wrote AGPL-3.0-or-later unconditionally. On an MIT-only tree (no AGPL text)
## that BOTH mis-declares the license AND makes 'reuse lint' fail (the declared AGPL has no
## LICENSES text), so both assertions below FAIL on pre-fix code -- a true regression.
mit="${workdir}/mit"
make_reuse_tree "${mit}" "" "MIT"
run_sbom "${mit}"

mit_sidecar="${mit}/usr/share/sbom/sbomreusedemo.cdx.json.license"
if [ -f "${mit_sidecar}" ] \
   && grep --quiet --line-regexp --fixed-strings -- "SPDX-License-Identifier: MIT" "${mit_sidecar}" \
   && ! grep --quiet --fixed-strings -- "AGPL" "${mit_sidecar}"; then
   pass "MIT tree: sidecar declares the tree's license (MIT), not a hardcoded AGPL"
else
   die "MIT tree: sidecar did not declare MIT (expected the tree's real license, not AGPL)"
fi

if lint_ok "${mit}"; then
   pass "MIT tree: reuse lint passes with the MIT-declaring sidecar"
else
   die "MIT tree: reuse lint failed -- sidecar declares a license absent from LICENSES/"
fi

## ---- coexistence: sidecar PLUS the usr/share/sbom glob (as sdwdate ships) -> still passes ---
coexist="${workdir}/coexist"
make_reuse_tree "${coexist}" '  "usr/share/sbom/**",'
run_sbom "${coexist}"
if lint_ok "${coexist}"; then
   pass "coexistence: sidecar + usr/share/sbom glob (same AGPL id, closest) -> lint passes"
else
   die "coexistence: sidecar alongside the usr/share/sbom glob broke reuse lint"
fi

## ---- multi-package: NO sidecar emitted (the '#<pkg>' install-hash forbids it) --------------
multi="${workdir}/multi"
make_reuse_tree "${multi}" ""
## Add a second binary + a '#<pkg>'-tagged pkgfile so make_pkgfiles_multi_package fires.
cat >> "${multi}/debian/control" <<'EOF'

Package: sbomreusedemo-extra
Architecture: all
Depends: ${misc:Depends}
Description: second binary to force multi-package mode
 Throwaway second binary.
EOF
mkdir --parents -- "${multi}/usr/share/sbomreusedemo-extra"
printf '%s\n' extra > "${multi}/usr/share/sbomreusedemo-extra/data#sbomreusedemo-extra"
run_sbom "${multi}"

## Catch BOTH sidecar shapes: the untagged '*.cdx.json.license' AND the actually-emitted
## '#<pkg>'-tagged '*.cdx.json#<pkg>.license' (the SBOM file itself carries the install-hash tag,
## line below). A glob of only '*.cdx.json.license' is VACUOUS here -- it can never match the
## tagged name, so it would pass even if the single-package guard were removed and a tagged
## sidecar emitted. '*.cdx.json*.license' matches both.
## Globs from inside the directory: a '$TMPDIR' with glob metacharacters would otherwise
## become part of the pattern and hide an emitted sidecar.
any_sidecar() { ( cd -- "$1" && compgen -G '*.cdx.json*.license' ) >/dev/null; }

## CANARY: a tagged sidecar is found even below a directory named like a glob.
glob_named_dir="${workdir}/[ab]"
mkdir -- "${glob_named_dir}"
true > "${glob_named_dir}/demo.cdx.json#demo.license"
if any_sidecar "${glob_named_dir}"; then
   pass "CANARY: a tagged sidecar is found below a directory named like a glob"
else
   die "CANARY: a tagged sidecar is missed below a directory named like a glob"
fi

if any_sidecar "${multi}/usr/share/sbom"; then
   die "multi-package: a '.license' sidecar was emitted -- its '#<pkg>'-tagged name is a build-breaker"
else
   pass "multi-package: no sidecar emitted (keeps the REUSE.toml glob path)"
fi
## The multi-package SBOMs themselves must still be generated, with the '#<pkg>' install tag.
if [ -f "${multi}/usr/share/sbom/sbomreusedemo.cdx.json#sbomreusedemo" ]; then
   pass "multi-package: SBOM emitted with the '#<pkg>' install-hash tag"
else
   die "multi-package: tagged SBOM not generated"
fi

## ---- divergent-license glob: sidecar must match the SBOM doc, NOT absorb the glob license ----
## Code is MIT but usr/share/sbom/** is annotated CC0-1.0 (closest). The sidecar id must come
## from the PRISTINE tree (-> MIT), identical to the SBOM document; it must NOT be recomputed
## AFTER the .cdx.json is written, where the CC0 glob would match the new file and leak CC0 into
## both sidecar and document (diverging them, breaking idempotency and reuse lint). No CC0 text
## is shipped: post-fix CC0 stays unused (overridden by the closest sidecar) so lint passes;
## pre-fix the leaked CC0 is USED with no text, so lint fails -- a true regression on every assert.
diverge="${workdir}/diverge"
make_reuse_tree "${diverge}" "" "MIT"
{
   printf '%s\n' '' '[[annotations]]' 'path = ['
   printf '%s\n' '  "usr/share/sbom/**",'
   printf '%s\n' ']' 'precedence = "closest"' \
      "SPDX-FileCopyrightText = \"ENCRYPTED SUPPORT LLC <adrelanos@kicksecure.com>\"" \
      'SPDX-License-Identifier = "CC0-1.0"'
} >> "${diverge}/REUSE.toml"
run_sbom "${diverge}"

diverge_json="${diverge}/usr/share/sbom/sbomreusedemo.cdx.json"
diverge_sidecar="${diverge_json}.license"
if grep --quiet --line-regexp --fixed-strings -- "SPDX-License-Identifier: MIT" "${diverge_sidecar}" \
   && ! grep --quiet --fixed-strings -- "CC0" "${diverge_sidecar}"; then
   pass "divergent glob: sidecar declares MIT, not the usr/share/sbom CC0 glob license"
else
   die "divergent glob: sidecar absorbed the usr/share/sbom CC0 glob license (expected MIT only)"
fi
## SBOM document and sidecar agree: the document's declared license is also MIT, no CC0.
if grep --quiet --fixed-strings -- '"expression": "MIT"' "${diverge_json}" \
   && ! grep --quiet --fixed-strings -- "CC0" "${diverge_json}"; then
   pass "divergent glob: SBOM document license matches the sidecar (MIT, no CC0)"
else
   die "divergent glob: SBOM document license diverged from the sidecar (CC0 leaked in)"
fi
if lint_ok "${diverge}"; then
   pass "divergent glob: reuse lint passes (CC0 glob stays unused, no leak)"
else
   die "divergent glob: reuse lint failed -- a leaked CC0 is declared with no license text"
fi
## Idempotency: a second run leaves the SBOM and sidecar BYTE-identical. Snapshot
## to copies OUTSIDE the tree (a copy under usr/share/sbom would be scanned by the
## second run), then 'cmp' bytes -- '$(cat)' would strip trailing newlines and a
## failed cat under errtrace would read as an empty, falsely-matching file.
if [ -f "${diverge_json}" ] && [ -f "${diverge_sidecar}" ]; then
   cp -- "${diverge_json}" "${workdir}/diverge-json.first"
   cp -- "${diverge_sidecar}" "${workdir}/diverge-sidecar.first"
   run_sbom "${diverge}"
   if cmp -s -- "${diverge_json}" "${workdir}/diverge-json.first" \
      && cmp -s -- "${diverge_sidecar}" "${workdir}/diverge-sidecar.first"; then
      pass "divergent glob: SBOM + sidecar are idempotent across a second run"
   else
      die "divergent glob: second run mutated the SBOM or sidecar (non-idempotent)"
   fi
else
   die "divergent glob: SBOM or sidecar missing before the idempotency re-run"
fi

## ---- empty-license tree: abort BEFORE writing, leaving no orphaned .cdx.json -----------------
## A REUSE.toml with no declared licenses -> the sidecar id is empty. genmkfile must fail closed
## BEFORE generating any SBOM, so no uncovered .cdx.json is left behind. Pre-fix the empty check
## ran AFTER the .cdx.json was moved into the tree, orphaning it.
empty="${workdir}/empty"
mkdir --parents -- "${empty}/debian" "${empty}/usr/share/sbom"
cat > "${empty}/debian/control" <<'EOF'
Source: sbomreusedemo
Section: net
Priority: optional
Maintainer: Test <test@example.com>
Build-Depends: debhelper-compat (= 13)
Standards-Version: 4.7.2

Package: sbomreusedemo
Architecture: all
Depends: bash, ${misc:Depends}
Description: genmkfile SBOM empty-license fixture
 REUSE.toml declaring no licenses.
EOF
cat > "${empty}/debian/changelog" <<'EOF'
sbomreusedemo (1.0-1) unstable; urgency=medium

  * Fixture.

 -- Test <test@example.com>  Tue, 14 Nov 2023 00:00:00 +0000
EOF
printf '%s\n' 'version = 1' > "${empty}/REUSE.toml"

## Unset SOURCE_DATE_EPOCH (as run_sbom does) so a bad caller value cannot abort
## early and masquerade as the empty-license guard; keep the output and require the
## guard's own message, so "fails closed" means closed for the RIGHT reason.
empty_rc=0
( unset SOURCE_DATE_EPOCH; cd -- "${empty}" && "${genmkfile_bin}" sbom ) >"${empty}/sbom.out" 2>&1 || empty_rc=$?
if [ "${empty_rc}" -ne 0 ] \
   && grep --quiet --fixed-strings -- "declared no used licenses" "${empty}/sbom.out"; then
   pass "empty-license tree: genmkfile sbom fails closed on the empty-license guard (exit ${empty_rc})"
else
   printf '%s\n' "--- empty-license genmkfile output ---" >&2
   cat -- "${empty}/sbom.out" >&2
   die "empty-license tree: genmkfile did not fail closed on the empty-license guard"
fi
## Exact path (the fixture's known binary package name), not a glob of the mktemp
## path -- a '$TMPDIR' with glob metacharacters would make 'compgen -G' fail open.
if [ -e "${empty}/usr/share/sbom/sbomreusedemo.cdx.json" ]; then
   die "empty-license tree: an orphaned SBOM was left on disk after the abort"
else
   pass "empty-license tree: no orphaned SBOM written (aborted before generation)"
fi

[ "${fail}" -eq 0 ] || exit 1
printf '%s\n' "OK: genmkfile SBOM REUSE sidecar regression passed."
exit 0
