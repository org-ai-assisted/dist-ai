#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Where 'genmkfile sbom' writes, driving the REAL target on throwaway trees:
##   - <pkg>_<version without epoch>_source.cdx.json in dist_sbom_packages_dir, one per
##     binary package, defaulting to ~/sourcesown/dist-sbom-packages.
##   - NOTHING in the source tree: a copy committed there goes stale on the next
##     version bump.
##   - the document declares the license found by 'reuse', and a rerun is byte-identical.
##
## 'reuse' is a hard requirement (genmkfile's make_require fails loud without it).
## Exit: 0 pass | 1 fail | 77 skip (no genmkfile checkout wired).

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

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
# shellcheck disable=SC2317  ## runs via the EXIT trap
cleanup() {
  safe-rm --recursive --force -- "${workdir}"
}
trap cleanup EXIT

test_failures=0
pass_count=0
pass() {
  pass_count=$(( pass_count + 1 ))
  printf '%s\n' "PASS: $*"
}
fail() {
  test_failures=$(( test_failures + 1 ))
  printf '%s\n' "FAIL: $*" >&2
}

tree="${workdir}/tree"
mkdir --parents -- "${tree}/debian" "${tree}/LICENSES"
cat > "${tree}/debian/control" <<'CONTROL'
Source: sbomoutdemo
Section: net
Priority: optional
Maintainer: Test <test@example.com>
Build-Depends: debhelper-compat (= 13)
Standards-Version: 4.7.2

Package: sbomoutdemo
Architecture: all
Depends: bash, ${misc:Depends}
Description: genmkfile SBOM output fixture
 First binary.

Package: sbomoutdemo-extra
Architecture: any
Depends: ${misc:Depends}
Description: genmkfile SBOM output fixture, second binary
 Second binary.
CONTROL
cat > "${tree}/debian/changelog" <<'CHANGELOG'
sbomoutdemo (3:1.0-1) unstable; urgency=medium

  * Fixture.

 -- Test <test@example.com>  Tue, 14 Nov 2023 00:00:00 +0000
CHANGELOG
printf '%s\n' 'placeholder license text' > "${tree}/LICENSES/MIT.txt"
cat > "${tree}/REUSE.toml" <<'REUSE'
version = 1

[[annotations]]
path = ["debian/**"]
precedence = "closest"
SPDX-FileCopyrightText = "Test"
SPDX-License-Identifier = "MIT"
REUSE

tree_listing() {
  find "${tree}" -mindepth 1 -printf '%P\n' | sort
}

## $1: value for dist_sbom_packages_dir, empty = leave unset. HOME is always a scratch
## directory, so a wrong default cannot touch the operator's archive.
run_sbom() {
  local archive_dir="$1"
  (
    unset SOURCE_DATE_EPOCH dist_sbom_packages_dir
    export HOME="${workdir}/home"
    if [ -n "${archive_dir}" ]; then
      export dist_sbom_packages_dir="${archive_dir}"
    fi
    cd -- "${tree}"
    "${genmkfile_bin}" sbom
  ) >"${workdir}/sbom.log" 2>&1 || {
    printf '%s\n' "FATAL: 'genmkfile sbom' failed:" >&2
    cat -- "${workdir}/sbom.log" >&2
    exit 1
  }
}

expected="$(printf '%s\n' \
  'sbomoutdemo-extra_1.0-1_source.cdx.json' 'sbomoutdemo_1.0-1_source.cdx.json' | sort)"
mkdir --parents -- "${workdir}/home"
tree_before="$(tree_listing)"

archive="${workdir}/archive"
run_sbom "${archive}"
archive_listing="$(find "${archive}" -mindepth 1 -printf '%P\n' | sort)"
if [ "${archive_listing}" = "${expected}" ]; then
  pass "one <pkg>_<version>_source.cdx.json per binary package, epoch stripped, no residue"
else
  fail "unexpected archive content: ${archive_listing}"
fi

if [ "$(tree_listing)" = "${tree_before}" ]; then
  pass "the source tree is left untouched"
else
  fail "'genmkfile sbom' wrote into the source tree: $(tree_listing)"
fi

sbom_file="${archive}/sbomoutdemo_1.0-1_source.cdx.json"
if jq --exit-status '.metadata.component
    | .version == "3:1.0-1" and ([.licenses[]?.expression] == ["MIT"])' \
    "${sbom_file}" >/dev/null; then
  pass "the document carries the full version and the license found by 'reuse'"
else
  fail "wrong version or license in the document"
fi

cp -- "${sbom_file}" "${workdir}/first.json"
run_sbom "${archive}"
if cmp --silent -- "${sbom_file}" "${workdir}/first.json"; then
  pass "a rerun is byte-identical"
else
  fail "a rerun changed the document"
fi

run_sbom ""
if [ -f "${workdir}/home/sourcesown/dist-sbom-packages/sbomoutdemo_1.0-1_source.cdx.json" ]; then
  pass "the default archive is ~/sourcesown/dist-sbom-packages"
else
  fail "no SBOM in the default archive ~/sourcesown/dist-sbom-packages"
fi

printf '%s\n' "${pass_count} pass, ${test_failures} fail, 0 skip"
[ "${test_failures}" -eq 0 ]
