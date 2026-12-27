#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## developer-meta-files 'dm-prepare-release': copy_and_sign_sbom publishes the
## embedded CycloneDX SBOM of every VM in an image as signed sidecars, and
## archive_image_sboms collects them in a local git repo.
##
## CONSUMER side of the cross-flavor clobbering fix (ai-review, 3 reviewers):
## the sidecar content MUST come from this build's own
## ${binary_image_raw_file}.cdx.json (named per flavor/target). The image-vs-non-
## image decision lives at the CALL SITE: copy_and_sign_sbom is invoked only under
## 'if [ -n "${dm_target_item}" ]', so only IMAGE artifacts (ova/raw/qcow2/iso)
## get a sidecar and source/installer artifacts do not, matching .dm-buildinfo.
## The function itself fails closed when the staging SBOM is missing.
##
## dm-prepare-release sources help-steps/pre + variables at load, so it cannot
## be sourced whole; dm-build-step-fn extracts just these functions. The test
## defines them with sign_and_verify_all stubbed (recording), against tmpdir
## fixtures. No root, no network, no build.

# shellcheck disable=SC2034  ## variables are read by the extracted functions

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

if [ -n "${DERIVATIVE_MAKER_DIR:-}" ]; then
   dm_checkout="${DERIVATIVE_MAKER_DIR}"
else
   dm_checkout="${HOME}/derivative-maker"
fi
subject=""
for candidate in "${DM_PREPARE_RELEASE:-}" \
   "${DEVELOPER_META_FILES_DIR:+${DEVELOPER_META_FILES_DIR}/usr/bin/dm-prepare-release}" \
   "${dm_checkout}/packages/kicksecure/developer-meta-files/usr/bin/dm-prepare-release" \
   "/usr/bin/dm-prepare-release"; do
   [ -n "${candidate}" ] || continue
   if [ -r "${candidate}" ]; then
      subject="${candidate}"
      break
   fi
done
if [ -z "${subject}" ]; then
   printf '%s\n' "FATAL: dm-prepare-release not found (set DM_PREPARE_RELEASE)." >&2
   exit 1
fi

if [ -n "${DIST_AI_DIR:-}" ]; then
   dist_ai_dir="${DIST_AI_DIR}"
else
   dist_ai_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../../.." && pwd)"
fi
tool="${dist_ai_dir}/usr/bin/dm-build-step-fn"
[ -x "${tool}" ] || tool="$(type -P dm-build-step-fn || true)"
if [ -z "${tool}" ] || [ ! -x "${tool}" ]; then
   printf '%s\n' "FATAL: dm-build-step-fn not found or not executable" >&2
   exit 1
fi

work="$(mktemp --directory)"
cleanup() { safe-rm --recursive --force -- "${work}"; }
trap cleanup EXIT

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
exists() { if [ -e "$1" ]; then printf '%s' yes; else printf '%s' no; fi; }

## Stub the signer: record the file it is asked to sign.
signed_rec="${work}/signed.list"
printf '%s' "" > "${signed_rec}"
sign_and_verify_all() { printf '%s\n' "$1" >> "${signed_rec}"; }
signed_with() { grep --quiet --fixed-strings --line-regexp -- "$1" "${signed_rec}"; }
yn() { if "$@"; then printf '%s' yes; else printf '%s' no; fi; }

## This build's per-flavor SBOM staging file (what 4300 produced).
export binary_image_raw_file="${work}/Kicksecure-A-18.0.amd64.raw"
printf '%s\n' 'SBOM-OF-THIS-BUILD' > "${binary_image_raw_file}.cdx.json"

for function_name in publish_sbom copy_and_sign_sbom archive_image_sboms; do
   eval "$("${tool}" --file "${subject}" --fn "${function_name}")"
done
## Read by the extracted functions.
unset dist_build_type_long dist_build_fast2 dist_build_redistributable build_dry_run dist_sbom_images_dir
vm_multiple="false"
image_sbom_list=()
check "function extracted" "$(type -t copy_and_sign_sbom)" "function"

## Sets rc. A background job keeps errexit active, as in the real caller; on the
## left of '||' it would be off.
run_copy() {
   copy_and_sign_sbom "$1" &
   rc=0
   wait "$!" || rc=$?
}

## ---- staging present: sidecar is copied from THIS build's SBOM and signed ----
printf '%s' "" > "${signed_rec}"
raw_xz="${work}/Kicksecure-A-18.0.amd64.raw.libvirt.xz"
copy_and_sign_sbom "${raw_xz}"
check "staging: sidecar created next to the artifact" "$(exists "${raw_xz}.cdx.json")" "yes"
check "staging: sidecar content from THIS build's staging" "$(cat -- "${raw_xz}.cdx.json" 2>/dev/null)" "SBOM-OF-THIS-BUILD"
check "staging: the sidecar was signed" "$(yn signed_with "${raw_xz}.cdx.json")" "yes"

## ---- staging copy survives, so a rerun of the release step still finds it ----
copy_and_sign_sbom "${raw_xz}"
check "rerun: sidecar still produced" "$(cat -- "${raw_xz}.cdx.json" 2>/dev/null)" "SBOM-OF-THIS-BUILD"
check "rerun: dm-prepare-release never deletes the staging SBOM" \
   "$(yn grep --quiet --extended-regexp 'safe-rm.*binary_image_raw_file\}\.cdx\.json' "${subject}")" "no"

## ---- staging SBOM absent or empty -> the release FAILS ----
iso="${work}/Kicksecure-A-18.0.amd64.iso"
error() { printf '%s\n' "$*" > "${work}/error.msg"; }
expect_refused() {
   local label="$1" rc=0
   printf '%s' "" > "${signed_rec}"
   printf '%s' "" > "${work}/error.msg"
   run_copy "${iso}"
   check "${label}: refused" "${rc}" "1"
   check "${label}: error names the missing SBOM" \
      "$(yn grep --quiet --fixed-strings -- "${binary_image_raw_file}.cdx.json" "${work}/error.msg")" "yes"
   check "${label}: no sidecar" "$(exists "${iso}.cdx.json")" "no"
   check "${label}: nothing signed" "$(yn signed_with "${iso}.cdx.json")" "no"
}
printf '%s' "" > "${binary_image_raw_file}.cdx.json"
expect_refused "empty staging"
safe-rm --force -- "${binary_image_raw_file}.cdx.json"
expect_refused "absent staging"

## ---- custom-workstation ships an empty image: exempt ----
rc=0
dist_build_type_long="custom-workstation" run_copy "${iso}"
check "custom-workstation: exempt (returns 0)" "${rc}" "0"
check "custom-workstation: no sidecar" "$(exists "${iso}.cdx.json")" "no"

## ---- unified Whonix image: the SBOMs of BOTH VMs are published ----
vm_multiple="true"
binary_image_raw_file_for_unified="${work}/Whonix-Gateway-18.0.amd64.raw"
unified="${work}/Whonix-18.0.amd64.ova"
printf '%s\n' 'SBOM-WORKSTATION' > "${binary_image_raw_file}.cdx.json"
printf '%s\n' 'SBOM-GATEWAY' > "${binary_image_raw_file_for_unified}.cdx.json"
printf '%s' "" > "${signed_rec}"
image_sbom_list=()
copy_and_sign_sbom "${unified}"
check "unified: Workstation SBOM" "$(cat -- "${unified}.cdx.json" 2>/dev/null)" "SBOM-WORKSTATION"
check "unified: Gateway SBOM" "$(cat -- "${unified}.gateway.cdx.json" 2>/dev/null)" "SBOM-GATEWAY"
check "unified: both signed" "$(cat -- "${signed_rec}")" \
   "$(printf '%s\n' "${unified}.cdx.json" "${unified}.gateway.cdx.json")"

## ---- both are archived, for an official build only ----
dist_developer_meta_files_folder="${work}/dmf"
mkdir --parents -- "${dist_developer_meta_files_folder}/usr/bin"
cat > "${dist_developer_meta_files_folder}/usr/bin/dm-sbom-archive" <<'STUB'
#!/bin/bash
printf '%s\n' "$@" > "${archive_rec}"
STUB
chmod +x -- "${dist_developer_meta_files_folder}/usr/bin/dm-sbom-archive"
export archive_rec="${work}/archive.rec"
dist_build_flavor="whonix-workstation-lxqt"
dist_build_version="18.0"
dist_build_redistributable="false" archive_image_sboms
check "archive: not for an unofficial build" "$(exists "${archive_rec}")" "no"
dist_build_redistributable="true" build_dry_run="true" archive_image_sboms
check "archive: not for a dry run" "$(exists "${archive_rec}")" "no"
HOME="${work}/home" dist_build_redistributable="true" archive_image_sboms
check "archive: official build, both SBOMs, default directory" "$(cat -- "${archive_rec}" 2>/dev/null)" \
   "$(printf '%s\n' images "${work}/home/sourcesown/dist-sbom-images" \
      'sbom: whonix-workstation-lxqt 18.0' "${unified}.cdx.json" "${unified}.gateway.cdx.json")"

safe-rm --force -- "${binary_image_raw_file_for_unified}.cdx.json"
rc=0
run_copy "${unified}"
check "unified: refused without the Gateway SBOM" "${rc}" "1"
check "unified: no stale Gateway SBOM left" "$(exists "${unified}.gateway.cdx.json")" "no"
vm_multiple="false"

## ---- a failing signature aborts ----
signing_rc="$(
   # shellcheck disable=SC2317  ## called by publish_sbom
   sign_and_verify_all() { return 1; }
   run_copy "${unified}" >/dev/null 2>&1
   printf '%s' "${rc}"
)"
check "signing failure: refused" "${signing_rc}" "1"

## ---- '--fast 2': exempt unless official, and a stale signed SBOM is dropped ----
touch -- "${unified}.cdx.json" "${unified}.cdx.json.asc" "${unified}.cdx.json.sig"
safe-rm --force -- "${binary_image_raw_file}.cdx.json"
dist_build_fast2="1" run_copy "${unified}"
check "fast 2: not refused" "${rc}" "0"
check "fast 2: stale SBOM and signatures removed" \
   "$(exists "${unified}.cdx.json")$(exists "${unified}.cdx.json.asc")$(exists "${unified}.cdx.json.sig")" "nonono"
dist_build_fast2="1" dist_build_redistributable="true" run_copy "${unified}"
check "fast 2, official: refused" "${rc}" "1"

## ---- symlink safety: a pre-existing symlink at the dest is replaced ----
printf '%s' "" > "${signed_rec}"
printf '%s\n' 'SBOM-OF-THIS-BUILD-2' > "${binary_image_raw_file}.cdx.json"
ova="${work}/Kicksecure-A-18.0.amd64.ova"
sentinel="${work}/sentinel-must-not-change"
printf '%s\n' 'SENTINEL-UNTOUCHED' > "${sentinel}"
ln --symbolic -- "${sentinel}" "${ova}.cdx.json"
copy_and_sign_sbom "${ova}"
check "symlink: dest is now a regular file" \
   "$(if [ -L "${ova}.cdx.json" ]; then printf '%s' symlink; else printf '%s' regular; fi)" "regular"
check "symlink: the symlink target was NOT overwritten" "$(cat -- "${sentinel}")" "SENTINEL-UNTOUCHED"

## The image-vs-source gate (source/installer artifacts get NO sidecar) lives at
## the CALL SITE ('if [ -n "${dm_target_item}" ]'), not in copy_and_sign_sbom.
## It is deliberately NOT asserted here: verifying lexical block enclosure in bash
## source needs a real parser, and any line-adjacency heuristic both false-fails
## (a comment mentioning the function, an intervening statement) and under-checks
## (a matching guard string next to an unguarded call). This test owns the
## function's behaviour; the caller gate is a caller concern.

printf '%s\n' "" "${pass} pass, ${fail} fail, 0 skip"
if [ "${fail}" -ne 0 ]; then
   printf '%s\n' "FAILED"
   exit 1
fi
printf '%s\n' "OK"
