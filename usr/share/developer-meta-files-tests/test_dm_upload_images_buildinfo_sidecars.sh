#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Regression test for 'show_files' in developer-meta-files
## 'usr/bin/dm-upload-images'.
##
## THE BUG: show_files built the per-image upload list (image + .asc/.sig,
## .torrent*, .sha512sums*) but NEVER the reproducibility sidecars
## '.dm-buildinfo', '.dm-buildinfo.asc', '.dm-buildinfo.sig'. dm-reproducible-fetch
## downloads all three (--fail, hard error on 404), so a reproducible image
## uploaded by this tool could be fetched but its buildinfo verification then
## failed -- the sidecars needed to verify a reproducible build were never
## uploaded. Every image needs its buildinfo and SBOMs; only the installer script,
## the Windows installer and the source archive have none.
##
## 'dm-upload-images' cannot be sourced without a build environment (it sources
## help-steps/pre + variables at top level), so show_files is EXTRACTED at runtime
## from the REAL subject and exercised on its own -- the same technique
## 'dm_upload_images_dns_test.sh' uses for the same subject. show_files is pure
## (image path in, upload_file_list out), so the extract is faithful.
##
## Needs no root and no network.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

## Read by show_files.
unset dist_build_type_long vm_multiple
export binary_image_installer_dist_file='/nonexistent/dist-installer-cli'
export binary_image_windows_installer_file='/nonexistent/image.exe'
export source_archive_xz_file='/nonexistent/source.xz'

## Resolve the developer-meta-files checkout. Prefer the explicit overrides;
## reference ${HOME} ONLY when neither is set (expanding it unconditionally
## aborts under 'nounset' in a HOME-less environment, even when an override
## would have won).
if [ -n "${DEVELOPER_META_FILES_DIR:-}" ]; then
  dmf_dir="${DEVELOPER_META_FILES_DIR}"
elif [ -n "${DERIVATIVE_MAKER_DIR:-}" ]; then
  dmf_dir="${DERIVATIVE_MAKER_DIR}/packages/kicksecure/developer-meta-files"
else
  dmf_dir="${HOME}/derivative-maker/packages/kicksecure/developer-meta-files"
fi
subject="${dmf_dir}/usr/bin/dm-upload-images"
if [ ! -r "${subject}" ]; then
  printf '%s\n' "FATAL: dm-upload-images not found at '${subject}' (set DEVELOPER_META_FILES_DIR or DERIVATIVE_MAKER_DIR)." >&2
  exit 1
fi

pass() {
  printf '%s\n' "PASS: $*"
}
test_failures=0
fail() {
  printf '%s\n' "FAIL: $*" >&2
  test_failures=$((test_failures + 1))
}

scratch="$(mktemp --directory)"
# shellcheck disable=SC2317  # reached only via the EXIT trap
cleanup() {
  safe-rm --recursive --force -- "${scratch}"
}
trap cleanup EXIT

## Extract show_files from the REAL subject at runtime (no static copy -> no drift).
extracted="${scratch}/show_files.bsh"
sed -n '/^show_files() {$/,/^}$/p' -- "${subject}" > "${extracted}"
if [ ! -s "${extracted}" ]; then
  printf '%s\n' "FATAL: could not extract show_files() from '${subject}'." >&2
  exit 1
fi
# shellcheck disable=SC1090  # runtime-extracted from the wired subject
source "${extracted}"

if [ "$(type -t show_files)" = 'function' ]; then
  pass "show_files() extracted from dm-upload-images"
else
  fail "show_files() not extractable -- signature changed"
fi

## show_files requires the image AND every file it lists to exist (its closing
## 'test -f' loop). Create the common sidecars every image carries.
make_common_sidecars() {
  local image="$1"
  touch -- \
    "${image}" \
    "${image}.asc" \
    "${image}.torrent" \
    "${image}.torrent.asc" \
    "${image}.torrent.sig" \
    "${image}.sha512sums" \
    "${image}.sha512sums.asc" \
    "${image}.sha512sums.sig"
}

list_has() {
  local haystack
  haystack="$(printf '%s\n' "${upload_file_list[@]}")"
  grep --quiet --line-regexp --fixed-strings -- "$1" <<< "${haystack}"
}

## 1. Reproducible image: a '.dm-buildinfo' (+ .asc/.sig) is present, so all three
## sidecars must be uploaded. Pre-fix: show_files omitted them -> this FAILS.
repro="${scratch}/Kicksecure-Xfce-17.4.qcow2"
make_common_sidecars "${repro}"
touch -- \
  "${repro}.dm-buildinfo" \
  "${repro}.dm-buildinfo.asc" \
  "${repro}.dm-buildinfo.sig" \
  "${repro}.cdx.json" \
  "${repro}.cdx.json.asc" \
  "${repro}.cdx.json.sig"
upload_file_list=()
rc=0
show_files "${repro}" >/dev/null 2>&1 || rc=$?
if [ "${rc}" -ne 0 ]; then
  fail "show_files failed (exit ${rc}) on a complete reproducible image set"
elif list_has "${repro}.dm-buildinfo" \
  && list_has "${repro}.dm-buildinfo.asc" \
  && list_has "${repro}.dm-buildinfo.sig"; then
  pass "a reproducible image uploads all three .dm-buildinfo sidecars"
else
  fail "reproducible image MISSING a .dm-buildinfo sidecar in upload_file_list (pre-fix behaviour)"
fi
if list_has "${repro}.cdx.json" \
  && list_has "${repro}.cdx.json.asc" \
  && list_has "${repro}.cdx.json.sig"; then
  pass "an image uploads its SBOM and both SBOM signatures"
else
  fail "image SBOM (.cdx.json, .asc, .sig) MISSING from upload_file_list"
fi

## 2. installer-dist/windows/source have no provenance sidecars; listing them would make
## show_files require absent files.
for plain_variable in binary_image_installer_dist_file binary_image_windows_installer_file \
  source_archive_xz_file; do
  plain="${scratch}/${plain_variable}"
  make_common_sidecars "${plain}"
  touch -- "${plain}.sig"
  upload_file_list=()
  rc=0
  declare "${plain_variable}=${plain}"
  show_files "${plain}" >/dev/null 2>&1 || rc=$?
  if [ "${rc}" -ne 0 ]; then
    fail "show_files failed (exit ${rc}) for ${plain_variable}"
  elif list_has "${plain}.dm-buildinfo" \
    || list_has "${plain}.dm-buildinfo.asc" \
    || list_has "${plain}.dm-buildinfo.sig" \
    || list_has "${plain}.cdx.json" \
    || list_has "${plain}.cdx.json.asc" \
    || list_has "${plain}.cdx.json.sig"; then
    fail "${plain_variable} wrongly listed a .dm-buildinfo or .cdx.json sidecar"
  else
    pass "${plain_variable} adds no .dm-buildinfo or .cdx.json sidecars"
  fi
  ## Only the installer script is signed with signify. Any other '.sig' is a leftover
  ## of an earlier build and does not verify.
  if [ "${plain_variable}" = 'binary_image_installer_dist_file' ]; then
    if list_has "${plain}.sig"; then
      pass "the installer script uploads its signify signature"
    else
      fail "the installer script does not upload its signify signature"
    fi
  elif list_has "${plain}.sig"; then
    fail "${plain_variable} uploads a stale .sig"
  else
    pass "${plain_variable} does not upload a stale .sig"
  fi
done

touch -- "${repro}.sig"
upload_file_list=()
show_files "${repro}" >/dev/null 2>&1
if list_has "${repro}.sig"; then
  fail "an image uploads a stale .sig"
else
  pass "an image does not upload a stale .sig"
fi

## 3. FAIL CLOSED: a '.dm-buildinfo' present but a signature MISSING must make
## show_files fail (its 'test -f' loop), never silently upload a partial set. Run
## show_files in a CHILD bash under errexit via a generated driver SCRIPT (not
## 'bash -c', per R-192). Capturing show_files in-process would neuter errexit
## (bash ignores a re-enabled 'set -e' inside a compound command run where -e is
## ignored, e.g. the LHS of '||'), so its internal 'test -f' would not abort. A
## separate process keeps errexit live; '|| rc=$?' captures only the CHILD's code.
partial="${scratch}/Kicksecure-Xfce-partial.qcow2"
make_common_sidecars "${partial}"
touch -- "${partial}.dm-buildinfo" "${partial}.dm-buildinfo.sig" \
  "${partial}.cdx.json" "${partial}.cdx.json.asc" "${partial}.cdx.json.sig"
driver="${scratch}/fail_closed_driver.sh"
## The extracted-function path and the image path are passed as POSITIONAL
## ARGUMENTS ('$1'/'$2', LITERAL here -- the CHILD bash expands them at runtime),
## never interpolated into the driver source: a path is data, not code to splice
## into a generated script. A sourcing failure (a broken extract) is reported as
## exit 90 so it is NOT mistaken for the fail-closed under test; a non-zero rc
## that is not 90 then means specifically that show_files's 'test -f' loop aborted.
# shellcheck disable=SC2016
printf '%s\n' \
  '#!/bin/bash' \
  'set -o errexit' \
  'source "$1" || exit 90' \
  'upload_file_list=()' \
  'show_files "$2"' \
  > "${driver}"
rc=0
bash -- "${driver}" "${extracted}" "${partial}" >/dev/null 2>&1 || rc=$?
if [ "${rc}" -eq 90 ]; then
  fail "fail-closed driver could not source show_files (setup error, exit 90)"
elif [ "${rc}" -ne 0 ]; then
  pass "a reproducible image missing a .dm-buildinfo signature fails closed (exit ${rc})"
else
  fail "a partial .dm-buildinfo set did NOT fail closed -- a missing signature would upload silently"
fi

## 4. FAIL CLOSED: an image without its SBOM must not be uploaded.
nosbom="${scratch}/Kicksecure-Xfce-nosbom.qcow2"
make_common_sidecars "${nosbom}"
touch -- "${nosbom}.dm-buildinfo" "${nosbom}.dm-buildinfo.asc" "${nosbom}.dm-buildinfo.sig"
rc=0
bash -- "${driver}" "${extracted}" "${nosbom}" >/dev/null 2>&1 || rc=$?
if [ "${rc}" -eq 90 ]; then
  fail "no-SBOM driver could not source show_files (setup error, exit 90)"
elif [ "${rc}" -ne 0 ]; then
  pass "an image without its SBOM fails closed (exit ${rc})"
else
  fail "an image without its SBOM did NOT fail closed"
fi

## An image without ANY provenance sidecar must not pass as a file that needs none.
bare="${scratch}/Kicksecure-Xfce-bare.qcow2"
make_common_sidecars "${bare}"
rc=0
bash -- "${driver}" "${extracted}" "${bare}" >/dev/null 2>&1 || rc=$?
if [ "${rc}" -eq 90 ]; then
  fail "no-provenance driver could not source show_files (setup error, exit 90)"
elif [ "${rc}" -ne 0 ]; then
  pass "an image without buildinfo and SBOM fails closed (exit ${rc})"
else
  fail "an image without buildinfo and SBOM did NOT fail closed"
fi

## 5. A unified Whonix image also needs the Gateway SBOM; custom-workstation needs none.
rc=0
vm_multiple=true bash -- "${driver}" "${extracted}" "${repro}" >/dev/null 2>&1 || rc=$?
if [ "${rc}" -ne 0 ] && [ "${rc}" -ne 90 ]; then
  pass "a unified image without the Gateway SBOM fails closed (exit ${rc})"
else
  fail "a unified image without the Gateway SBOM did NOT fail closed (exit ${rc})"
fi
touch -- "${repro}.gateway.cdx.json" "${repro}.gateway.cdx.json.asc" "${repro}.gateway.cdx.json.sig"
vm_multiple=true show_files "${repro}" >/dev/null 2>&1
if list_has "${repro}.cdx.json" && list_has "${repro}.cdx.json.asc" \
  && list_has "${repro}.cdx.json.sig" && list_has "${repro}.gateway.cdx.json" \
  && list_has "${repro}.gateway.cdx.json.asc" && list_has "${repro}.gateway.cdx.json.sig"; then
  pass "a unified image uploads both SBOMs"
else
  fail "a unified image does not upload both SBOMs"
fi
rc=0
dist_build_type_long=custom-workstation bash -- "${driver}" "${extracted}" "${nosbom}" >/dev/null 2>&1 || rc=$?
if [ "${rc}" -eq 0 ]; then
  pass "a custom-workstation image uploads without an SBOM"
else
  fail "a custom-workstation image was refused (exit ${rc})"
fi

if [ "${test_failures}" -ne 0 ]; then
  printf '%s\n' "FAILED: ${test_failures} assertion(s)." >&2
  exit 1
fi
printf '%s\n' "OK: dm-upload-images show_files .dm-buildinfo and .cdx.json sidecars."
