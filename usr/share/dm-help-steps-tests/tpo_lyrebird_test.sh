#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## lyrebird (webtunnel bridges) from deb.torproject.org into our images:
## - build-steps.d/2100_create-debian-packages downloads it without sources,
##   because there are none, and tor still with sources.
## - build-steps.d/3500_install-packages adds it only if it is available.
## - dm-tor-update-repository compares the versions of any mirrored package.
##
## The real functions are extracted with dm-build-step-fn and called with stubs.
## No root, no network, no build.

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
download_step="${dm_checkout}/build-steps.d/2100_create-debian-packages"
install_step="${dm_checkout}/build-steps.d/3500_install-packages"
dmf="${DEVELOPER_META_FILES_DIR:-${dm_checkout}/packages/kicksecure/developer-meta-files}"
update_tool="${dmf}/usr/bin/dm-tor-update-repository"
for subject in "${download_step}" "${install_step}" "${update_tool}"; do
   if [ ! -r "${subject}" ]; then
      printf '%s\n' "FATAL: not readable: '${subject}'" >&2
      exit 1
   fi
done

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

## ---- download ----
export dist_source_help_steps_folder="/fixture/help-steps"
export source_code_folder_dist="/fixture/source"
export dist_build_sources_list_torproject="/fixture/torproject.sources"
export binary_build_folder_dist="/fixture/binary"

downloads=()
build_run_function() {
   downloads+=( "${newer_package_list}|${download_source_package}|${available_architectures_for_download_only_list}|${temp_newer_packages##*/}|$1" )
}
fn_text="$("${tool}" --file "${download_step}" --fn download_tpo_packages)"
eval "${fn_text}"
download_tpo_packages
engine="get_newer_packages_from_third_party_repositories"
check "two downloads" "${#downloads[@]}" "2"
check "tor with sources" "${downloads[0]:-}" \
   "tor tor-geoipdb deb.torproject.org-keyring|true|amd64 arm64|temp_packages_tpo|${engine}"
check "lyrebird without sources" "${downloads[1]:-}" \
   "lyrebird|false|amd64 arm64|temp_packages_tpo_binary_only|${engine}"

## ---- install ----
## Read by the extracted function.
# shellcheck disable=SC2034
DIST_APTGETOPT=( --fixture )
apt_sourcelist_empty="" apt_sourceparts="" apt_unattended_opts=""
export apt_sourcelist_empty apt_sourceparts apt_unattended_opts
exception_handler_setup() { true; }
chroot_run() { [ "${*: -1}" = "available-package" ]; }
added=""
pkg-add-to-install-list() { added+="$1 "; }
fn_text="$("${tool}" --file "${install_step}" --fn pkg-add-to-install-list-if-available)"
eval "${fn_text}"
pkg-add-to-install-list-if-available missing-package
pkg-add-to-install-list-if-available available-package
check "only the available package is added" "${added}" "available-package "
## Literal source text.
# shellcheck disable=SC2016
check "a gateway image asks for lyrebird" \
   "$(grep --after-context=1 --fixed-strings 'if [ "${dist_build_type_long:-}" = "gateway" ]; then' "${install_step}" \
      | grep --count --fixed-strings 'pkg-add-to-install-list-if-available lyrebird')" "1"

## ---- update check ----
# shellcheck disable=SC1091
source /usr/libexec/helper-scripts/strings.bsh
# shellcheck disable=SC1091
source /usr/libexec/helper-scripts/deb822-extract.bsh
fn_text="$("${tool}" --file "${update_tool}" --fn tpo_package_compare)"
eval "${fn_text}"
work_dir="$(mktemp --directory)"
# shellcheck disable=SC2317,SC2329
cleanup() {
   safe-rm --recursive --force -- "${work_dir}"
}
trap cleanup EXIT
packages_file() {
   local file
   file="${work_dir}/$1"
   shift
   while [ "$#" -gt 0 ]; do
      printf '%s\n' "Package: $1" "Version: $2" ""
      shift 2
   done > "${file}"
}
packages_file remote tor 0.4.9.18-1 lyrebird 0.10.2+tpo-1
compare_with_ours() {
   local tpo_package_state=""
   tpo_package_compare "$1" "${work_dir}/ours" "${work_dir}/remote"
   printf '%s' "${tpo_package_state}"
}
packages_file ours tor 0.4.9.18-1
check "tor is up to date" "$(compare_with_ours tor)" "same"
check "lyrebird not mirrored yet" "$(compare_with_ours lyrebird)" "newer"
packages_file ours tor 0.4.9.17-1 lyrebird 0.10.10+tpo-1
check "tor is outdated" "$(compare_with_ours tor)" "newer"
check "lyrebird rollback" "$(compare_with_ours lyrebird)" "older"

## In the background, because errexit is off inside a tested command.
compare_fails() {
   ( compare_with_ours "$1" ) >/dev/null 2>&1 &
   if wait "$!"; then
      printf '%s' "no"
   else
      printf '%s' "yes"
   fi
}
check "canary: a good comparison does not fail" "$(compare_fails tor)" "no"
check "a package missing at the Tor Project is an error" "$(compare_fails no-such-package)" "yes"
packages_file ours lyrebird 0.10.2+tpo-1
check "our repository without tor is an error" "$(compare_fails tor)" "yes"
packages_file ours tor ""
check "an empty version is an error" "$(compare_fails tor)" "yes"
packages_file ours tor 0.4.9.17-1 tor 0.4.9.19-1
check "two versions of ours are an error" "$(compare_fails tor)" "yes"
packages_file ours tor 0.4.9.17-1
packages_file remote tor "0.4 bad"
check "an invalid remote version is an error" "$(compare_fails tor)" "yes"
packages_file remote tor --force-help
check "a version that is a dpkg option is an error" "$(compare_fails tor)" "yes"
packages_file remote tor 0.4.9.18-1 tor 0.4.9.19-1
check "two remote versions are an error" "$(compare_fails tor)" "yes"

## The function calls unicode-show, which a CI container does not install.
helper_scripts="${HELPER_SCRIPTS_PATH:-${dm_checkout}/packages/kicksecure/helper-scripts}"
unicode-show() {
   PYTHONPATH="${helper_scripts}/usr/lib/python3/dist-packages" "${helper_scripts}/usr/bin/unicode-show" "$@"
}
fn_text="$("${tool}" --file "${update_tool}" --fn tpo_packages_check)"
eval "${fn_text}"
## Prints '<update_needed>|<rollback_detected>', with other lyrebird versions of
## ours for arm64 than for amd64.
check_both_architectures() {
   local update_needed="" rollback_detected=""
   mkdir --parents -- "${work_dir}/dists/main/binary-amd64" "${work_dir}/dists/main/binary-arm64"
   packages_file dists/main/binary-amd64/Packages tor 0.4.9.18-1 lyrebird 0.10.2+tpo-1
   packages_file dists/main/binary-arm64/Packages tor 0.4.9.18-1 lyrebird "$1"
   packages_file lists_main_binary-amd64_Packages tor 0.4.9.18-1 lyrebird 0.10.2+tpo-1
   packages_file lists_main_binary-arm64_Packages tor 0.4.9.18-1 lyrebird 0.10.2+tpo-1+b1
   tpo_packages_check "${work_dir}/dists" "${work_dir}/lists" >/dev/null
   printf '%s' "${update_needed}|${rollback_detected}"
}
check "both architectures are up to date" "$(check_both_architectures 0.10.2+tpo-1+b1)" "|"
check "an update for arm64 only" "$(check_both_architectures 0.10.2+tpo-1)" "true|"
check "a rollback for arm64 only" "$(check_both_architectures 0.10.3+tpo-1)" "|true"
check "both architectures are fetched" \
   "$(grep --only-matching --extended-regexp -- 'APT::Architectures::=[a-z0-9]+' "${update_tool}" | sort | tr '\n' ' ')" \
   "APT::Architectures::=amd64 APT::Architectures::=arm64 "

printf '%s\n' "" "${pass} pass, ${fail} fail, 0 skip"
if [ "${fail}" -ne 0 ]; then
   printf '%s\n' "FAILED"
   exit 1
fi
printf '%s\n' "OK"
