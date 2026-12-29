#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## 'genmkfile reprepro-add' for two architectures: a package with only
## 'Architecture: all' binaries has a .changes file for the first one only and must be
## added once. A missing .changes file of an 'Architecture: any' package is an error.
##
## 'genmkfile reprepro-remove': removes all packages in one call, not one by one.
##
## Real genmkfile. Only the reprepro wrapper is stubbed.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

[ -n "${TMP:-}" ] || TMP=/tmp

_common_dir="$(dirname -- "$(readlink --canonicalize -- "${BASH_SOURCE[0]}")")/../dist-ai-tests-common"
[ -r "${_common_dir}/genmkfile-locate.bash" ] || _common_dir="/usr/share/dist-ai-tests-common"
# shellcheck source=../dist-ai-tests-common/genmkfile-locate.bash
source "${_common_dir}/genmkfile-locate.bash"
genmkfile_require_bin
# shellcheck disable=SC2154  ## set by genmkfile_require_bin in the sourced helper
printf '%s\n' "INFO: genmkfile under test: ${genmkfile_bin_path}"

work_dir="$(mktemp --directory -- "${TMP}/genmkfile-reprepro-add.XXXXXX")"
# shellcheck disable=SC2317  ## runs via the EXIT trap
cleanup_handler() {
  safe-rm --recursive --force -- "${work_dir}"
}
trap cleanup_handler EXIT

pass_count=0
test_failures=0
pass() {
  pass_count=$(( pass_count + 1 ))
  printf '%s\n' "PASS: $*"
}
fail() {
  test_failures=$(( test_failures + 1 ))
  printf '%s\n' "FAIL: $*" >&2
}

export calls="${work_dir}/calls"
mkdir --parents -- "${work_dir}/bin" "${work_dir}/dist" "${work_dir}/pkg/debian/source"
cat > "${work_dir}/bin/reprepro-stub" <<'STUB'
#!/bin/bash
printf '%s\n' "${*: -3}" >> "${calls}"
STUB
chmod 0755 -- "${work_dir}/bin/reprepro-stub"

printf '%s\n' '3.0 (quilt)' > "${work_dir}/pkg/debian/source/format"
cat > "${work_dir}/pkg/debian/changelog" <<'CHANGELOG'
gmf-add-pkg (1.0-1) unstable; urgency=medium

  * Fixture.

 -- test <test@example.com>  Thu, 01 Jan 1970 00:00:00 +0000
CHANGELOG

## Args: <genmkfile target> <architectures>
run_genmkfile() {
  true > "${calls}"
  rc=0
  (
    cd -- "${work_dir}/pkg"
    unset dist_build_apt_codename
    export PATH="${work_dir}/bin:${PATH}"
    export make_reprepro_wrapper=reprepro-stub
    export make_use_cowbuilder=true
    export make_cowbuilder_dist_folder="${work_dir}/dist"
    export make_cross_build_platform_list="$2"
    genmkfile_invoke -- "$1"
  ) > "${work_dir}/log" 2>&1 || rc=$?
}

## Args: <Architecture field>
reprepro_add() {
  cat > "${work_dir}/pkg/debian/control" <<CONTROL
Source: gmf-add-pkg
Section: misc
Priority: optional
Maintainer: test <test@example.com>
Build-Depends: debhelper-compat (= 13)

Package: gmf-add-pkg
Architecture: $1
Description: fixture
 Not a real package.
CONTROL
  run_genmkfile reprepro-add 'amd64 arm64'
}

changes="${work_dir}/dist/gmf-add-pkg_1.0-1"
true > "${changes}_amd64.changes"

reprepro_add all
if [ "${rc}" -eq 0 ] && [ "$(cat -- "${calls}")" = "include local ${changes}_amd64.changes" ]; then
  pass "Architecture: all is added once"
else
  fail "Architecture: all: rc ${rc}, calls: $(cat -- "${calls}"), log: $(tail --lines=5 -- "${work_dir}/log")"
fi

reprepro_add any
if [ "${rc}" -ne 0 ]; then
  pass "Architecture: any with a missing .changes file fails"
else
  fail "Architecture: any with a missing .changes file succeeds"
fi

true > "${changes}_arm64.changes"
reprepro_add any
if [ "${rc}" -eq 0 ] \
  && [ "$(cat -- "${calls}")" = "include local ${changes}_amd64.changes"$'\n'"include local ${changes}_arm64.changes" ]; then
  pass "Architecture: any is added for both architectures"
else
  fail "Architecture: any: rc ${rc}, calls: $(cat -- "${calls}"), log: $(tail --lines=5 -- "${work_dir}/log")"
fi

cat > "${work_dir}/bin/reprepro-stub" <<'STUB'
#!/bin/bash
printf '%s\n' "${*@Q}" >> "${calls}"
STUB
cat > "${work_dir}/pkg/debian/control" <<'CONTROL'
Source: gmf-add-pkg
Section: misc
Priority: optional
Maintainer: test <test@example.com>
Build-Depends: debhelper-compat (= 13)

Package: gmf-one
Architecture: all
Description: fixture
 Not a real package.

Package: gmf-two
Architecture: all
Description: fixture
 Not a real package.
CONTROL
run_genmkfile reprepro-remove amd64
expected="$(printf '%s\n' "'remove' 'local' 'gmf-add-pkg' 'gmf-one' 'gmf-two'" \
  "'removesrcs' 'local' 'gmf-add-pkg' 'gmf-one' 'gmf-two'" "'deleteunreferenced'")"
if [ "${rc}" -eq 0 ] && [ "$(cat -- "${calls}")" = "${expected}" ]; then
  pass "all packages are removed in one call"
else
  fail "reprepro-remove: rc ${rc}, calls: $(cat -- "${calls}"), log: $(tail --lines=5 -- "${work_dir}/log")"
fi

printf '%s\n' "${pass_count} pass, ${test_failures} fail, 0 skip"
[ "${test_failures}" -eq 0 ]
