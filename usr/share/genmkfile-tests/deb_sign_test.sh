#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## 'genmkfile deb-pkg' for two architectures must leave every .changes, .buildinfo and
## .dsc signed, and every checksum in both .changes files correct. Each build writes the
## shared .dsc again: signing per architecture leaves a .dsc that the .changes of the
## earlier architecture does not match, and 'reprepro include' then refuses it.
##
## Real genmkfile, debsign and sq with a throwaway key. Only 'sudo', 'cowbuilder' and
## 'apt-get' are stubbed: no root, no chroot, no network, no installation.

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
genmkfile_bin="${genmkfile_bin_path}"
printf '%s\n' "INFO: genmkfile under test: ${genmkfile_bin}"

work_dir="$(mktemp --directory -- "${TMP}/genmkfile-deb-sign.XXXXXX")"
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

stub_dir="${work_dir}/bin"
pkg_dir="${work_dir}/gmf-sign-pkg"
dist_dir="${work_dir}/dist"
build_log="${work_dir}/build.log"
mkdir --parents -- "${stub_dir}" "${pkg_dir}/debian/source" "${pkg_dir}/usr/share/gmf-sign-pkg" "${dist_dir}"

cat > "${stub_dir}/sudo" <<'STUB'
#!/bin/bash
"$@"
STUB

## Like the real one: writes the .dsc again, unsigned, next to the results.
cat > "${stub_dir}/cowbuilder" <<'STUB'
#!/bin/bash
set -o errexit
set -o nounset
while [ "$#" -gt 0 ]; do
  case "$1" in
    --architecture)
      arch="$2"
      ;;
    --build)
      dsc="$2"
      ;;
    --buildresult)
      result="$2"
      ;;
  esac
  shift
done
base="$(basename -- "${dsc}" .dsc)"
cp -- "${UNSIGNED_DSC_DIR}/${base}.dsc" "${result}/" 2>/dev/null || {
  cp -- "${dsc}" "${UNSIGNED_DSC_DIR}/"
  cp -- "${dsc}" "${result}/"
}
cd -- "${result}"
printf '%s\n' "deb ${arch}" > "${base}_${arch}.deb"
printf '%s\n' 'Format: 1.0' 'Source: gmf-sign-pkg' "Architecture: ${arch}" 'Version: 1.0-1' \
  > "${base}_${arch}.buildinfo"
files=( "${base}.dsc" "${base}_${arch}.buildinfo" "${base}_${arch}.deb" )
{
  printf '%s\n' 'Format: 1.8' 'Source: gmf-sign-pkg' "Architecture: source ${arch}" \
    'Version: 1.0-1' 'Distribution: unstable' "Maintainer: ${DEBFULLNAME} <${DEBEMAIL}>" \
    "Changed-By: ${DEBFULLNAME} <${DEBEMAIL}>"
  printf '%s\n' 'Checksums-Sha1:'
  for file in "${files[@]}"; do
    printf ' %s %s %s\n' "$(sha1sum < "${file}" | cut --delimiter=' ' --fields=1)" "$(stat --format=%s "${file}")" "${file}"
  done
  printf '%s\n' 'Checksums-Sha256:'
  for file in "${files[@]}"; do
    printf ' %s %s %s\n' "$(sha256sum < "${file}" | cut --delimiter=' ' --fields=1)" "$(stat --format=%s "${file}")" "${file}"
  done
  printf '%s\n' 'Files:'
  for file in "${files[@]}"; do
    printf ' %s %s misc optional %s\n' "$(md5sum < "${file}" | cut --delimiter=' ' --fields=1)" "$(stat --format=%s "${file}")" "${file}"
  done
} > "${base}_${arch}.changes"
STUB

## Called by debsign in place of gpg: '... --output <signed file> <file>'.
cat > "${stub_dir}/test-signer" <<'STUB'
#!/bin/bash
set -o errexit
while [ "$#" -gt 1 ]; do
  if [ "$1" = '--output' ]; then
    output="$2"
  fi
  shift
done
sq sign --cleartext --signer-email "${DEBEMAIL}" --output "${output}" -- "$1"
STUB

## For deb-icup: installs nothing, copies the files, as deb-icup deletes them afterwards.
cat > "${stub_dir}/apt-get" <<'STUB'
#!/bin/bash
set -o errexit
cd -- "${make_cowbuilder_dist_folder}"
cp -- *.dsc *.buildinfo *.changes *.deb "${ICUP_DIR}/"
STUB
chmod 0755 -- "${stub_dir}/sudo" "${stub_dir}/cowbuilder" "${stub_dir}/test-signer" "${stub_dir}/apt-get"

printf '%s\n' 'fixture' > "${pkg_dir}/usr/share/gmf-sign-pkg/file"
printf '%s\n' '3.0 (quilt)' > "${pkg_dir}/debian/source/format"
cat > "${pkg_dir}/debian/rules" <<'RULES'
#!/usr/bin/make -f
%:
	dh $@
RULES
chmod 0755 -- "${pkg_dir}/debian/rules"
cat > "${pkg_dir}/debian/changelog" <<'CHANGELOG'
gmf-sign-pkg (1.0-1) unstable; urgency=medium

  * Fixture.

 -- test <test@example.com>  Thu, 01 Jan 1970 00:00:00 +0000
CHANGELOG
cat > "${pkg_dir}/debian/control" <<'CONTROL'
Source: gmf-sign-pkg
Section: misc
Priority: optional
Maintainer: test <test@example.com>
Build-Depends: debhelper-compat (= 13)

Package: gmf-sign-pkg
Architecture: any
Description: arch-dependent fixture
 Not a real package.
CONTROL

export SEQUOIA_HOME="${work_dir}/sequoia"
sq key generate --own-key --without-password --name test --email test@example.com >/dev/null 2>&1

export UNSIGNED_DSC_DIR="${work_dir}/unsigned"
mkdir -- "${UNSIGNED_DSC_DIR}"
export ICUP_DIR="${work_dir}/icup"

run_genmkfile() {
  (
    cd -- "${pkg_dir}"
    env PATH="${stub_dir}:${PATH}" \
      DEBEMAIL="${test_email:-test@example.com}" \
      DEBFULLNAME=test \
      SUDO_TO_ROOT=sudo \
      COWBUILDER_PREFIX= \
      UNSHARE_PID_NS= \
      make_use_cowbuilder=true \
      make_use_lintian=false \
      make_use_installcheck=false \
      make_use_debsign="${use_debsign:-true}" \
      make_debsign_opts="${debsign_opts:--p ${stub_dir}/test-signer}" \
      make_cowbuilder_dist_folder="${dist_dir}" \
      make_cowbuilder_distribution=trixie \
      cowbuilder_cache_dir="${work_dir}/cache" \
      make_cross_build_platform_list='amd64 arm64' \
      "${genmkfile_bin}" "$@"
  ) > "${build_log}" 2>&1
}

is_signed() {
  sq verify --signer-email test@example.com --cleartext "$1" >/dev/null 2>&1
}

## Checksums-Sha256 of a .changes file, in 'sha256sum --check' format.
changes_checksums_ok() {
  sed --quiet '/^Checksums-Sha256:/,/^Files:/s/^ \([0-9a-f]\{64\}\) [0-9]* \(.*\)$/\1  \2/p' "$1" \
    > "${work_dir}/sums"
  [ "$(wc --lines < "${work_dir}/sums")" -eq 3 ] || return 1
  ( cd -- "$(dirname -- "$1")" && sha256sum --check --quiet "${work_dir}/sums" ) >/dev/null 2>&1
}

rc=0
run_genmkfile deb-pkg || rc=$?
if [ "${rc}" -eq 0 ]; then
  pass "deb-pkg for two architectures succeeds with signing on"
else
  fail "deb-pkg: rc ${rc}"
  cat -- "${build_log}" >&2
fi
base="${dist_dir}/gmf-sign-pkg_1.0-1"
for file in "${base}.dsc" "${base}_amd64.buildinfo" "${base}_arm64.buildinfo" \
  "${base}_amd64.changes" "${base}_arm64.changes"; do
  if is_signed "${file}"; then
    pass "signed: ${file##*/}"
  else
    fail "not signed: ${file##*/}"
  fi
done
for arch in amd64 arm64; do
  if changes_checksums_ok "${base}_${arch}.changes"; then
    pass "the ${arch} .changes checksums match the signed files"
  else
    fail "the ${arch} .changes checksums do not match the files"
  fi
done

rc=0
debsign_opts="-p ${stub_dir}/test-signer --re-sign" run_genmkfile deb-pkg || rc=$?
if [ "${rc}" -eq 0 ] && changes_checksums_ok "${base}_amd64.changes" \
  && changes_checksums_ok "${base}_arm64.changes"; then
  pass "--re-sign in make_debsign_opts does not break the checksums"
else
  fail "--re-sign in make_debsign_opts: rc ${rc}: $(tail --lines=5 -- "${build_log}")"
fi

rc=0
run_genmkfile deb-sign || rc=$?
if [ "${rc}" -eq 0 ]; then
  pass "deb-sign succeeds if all files are signed"
else
  fail "deb-sign with signed files: rc ${rc}: $(tail --lines=5 -- "${build_log}")"
fi

## The .changes files are signed already, the .dsc is not: must not pass as signed.
cp -- "${UNSIGNED_DSC_DIR}/gmf-sign-pkg_1.0-1.dsc" "${base}.dsc"
rc=0
run_genmkfile deb-sign || rc=$?
if [ "${rc}" -ne 0 ]; then
  pass "deb-sign fails if the .dsc stays unsigned"
else
  fail "deb-sign succeeds although the .dsc is unsigned"
fi

rc=0
use_debsign=false run_genmkfile deb-pkg || rc=$?
## 1: grep read all files and found no signature. 2: a file is missing.
grep_rc=0
grep --quiet --fixed-strings 'BEGIN PGP' "${base}.dsc" "${base}_amd64.buildinfo" "${base}_arm64.buildinfo" \
  "${base}_amd64.changes" "${base}_arm64.changes" || grep_rc=$?
if [ "${rc}" -eq 0 ] && [ "${grep_rc}" -eq 1 ]; then
  pass "signing off: the build succeeds without signatures"
else
  fail "signing off: rc ${rc}, grep rc ${grep_rc}"
fi

rc=0
run_genmkfile deb-sign-check || rc=$?
if [ "${rc}" -eq 0 ]; then
  pass "deb-sign-check succeeds with a key"
else
  fail "deb-sign-check with a key: rc ${rc}: $(tail --lines=5 -- "${build_log}")"
fi
rc=0
test_email=nokey@example.com run_genmkfile deb-sign-check || rc=$?
if [ "${rc}" -ne 0 ]; then
  pass "deb-sign-check fails without a key"
else
  fail "deb-sign-check succeeds without a key"
fi

## Args: <make_use_debsign> <expected number of signed files>
check_deb_icup() {
  local icup_base file arch signed_count problems
  safe-rm --recursive --force -- "${ICUP_DIR}"
  mkdir -- "${ICUP_DIR}"
  icup_base="${ICUP_DIR}/gmf-sign-pkg_1.0-1"
  signed_count=0
  problems=""
  rc=0
  use_debsign="$1" run_genmkfile deb-icup || rc=$?
  for file in "${icup_base}.dsc" "${icup_base}_amd64.buildinfo" "${icup_base}_arm64.buildinfo" \
    "${icup_base}_amd64.changes" "${icup_base}_arm64.changes"; do
    if [ ! -f "${file}" ]; then
      problems+=" missing:${file##*/}"
    elif is_signed "${file}"; then
      signed_count=$(( signed_count + 1 ))
    elif grep --quiet --fixed-strings 'BEGIN PGP' "${file}"; then
      problems+=" bad-signature:${file##*/}"
    fi
  done
  for arch in amd64 arm64; do
    changes_checksums_ok "${icup_base}_${arch}.changes" || problems+=" checksums:${arch}"
  done
  if [ "${rc}" -eq 0 ] && [ -z "${problems}" ] && [ "${signed_count}" -eq "$2" ]; then
    pass "deb-icup with make_use_debsign=$1: $2 signed files, checksums match"
  else
    fail "deb-icup with make_use_debsign=$1: rc ${rc}, signed files: ${signed_count},${problems}: $(tail --lines=5 -- "${build_log}")"
  fi
}
check_deb_icup true 5
check_deb_icup false 0

printf '%s\n' "${pass_count} pass, ${test_failures} fail, 0 skip"
[ "${test_failures}" -eq 0 ]
