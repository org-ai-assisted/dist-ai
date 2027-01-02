#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## make-helper-one.bsh debian/control parsing:
##  - make_dependencies_filter_helper (flat, no alternative-parsing): must not collapse a
##    space-less 'A|B' to 'AB', and must strip build-profile '<...>' and any '${...}' substvar.
##  - make_get_variables_parse_stanzas' Package/Architecture loop maps each stanza to the
##    expected .deb (single-line fields; not folded) and rejects an unsafe control-derived
##    package name before it reaches a deletion path.
##
## make-helper-one.bsh is sourceable (its main is was_executed-guarded), so we source it once
## and call these functions directly -- no sed extraction, no sentinel-delimited blocks.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

# shellcheck disable=SC2317
error_handler() {
   local exit_code="$?"
   printf '%s\n' "ERROR: exit_code: ${exit_code} | BASH_COMMAND: ${BASH_COMMAND}"
   exit 1
}
trap error_handler ERR

## Shared genmkfile library discovery + checkout capability gate (sibling suites
## source the same helper, so they cannot drift to different subjects/skips).
_common_dir="$(dirname -- "$(readlink --canonicalize -- "${BASH_SOURCE[0]}")")/../dist-ai-tests-common"
[ -r "${_common_dir}/genmkfile-locate.bash" ] || _common_dir="/usr/share/dist-ai-tests-common"
# shellcheck source=../dist-ai-tests-common/genmkfile-locate.bash
source "${_common_dir}/genmkfile-locate.bash"
genmkfile_require_helper
# shellcheck disable=SC2154  ## set by genmkfile_require_helper in the sourced helper
helper_file="${genmkfile_helper_file}"
if ! type -P grep-dctrl >/dev/null 2>&1; then
   printf '%s\n' 'FATAL: grep-dctrl (dctrl-tools) is required.' >&2
   exit 1
fi
if ! type -P dpkg-architecture >/dev/null 2>&1; then
   printf '%s\n' 'FATAL: dpkg-architecture (dpkg-dev) is required.' >&2
   exit 1
fi

## Source the REAL file; sourcing does not run the was_executed-guarded main, so only the
## function definitions load. GENMKFILE_PATH so any runtime source inside the file resolves.
GENMKFILE_PATH="$(dirname -- "${helper_file}")"
export GENMKFILE_PATH
## style-ok: allow-sc1091-disable -- helper_file is located at runtime, unfollowable
# shellcheck disable=SC1090,SC1091
source "${helper_file}"

test_root="$(mktemp --directory)"
# shellcheck disable=SC2317
cleanup_handler() {
   safe-rm -r -f -- "${test_root}"
}
trap cleanup_handler EXIT

tests_total=0
tests_failed=0

pass() { printf '%s\n' "PASS  $1"; }
fail() { tests_failed=$(( tests_failed + 1 )); printf '%s\n' "FAIL  $1" >&2; }

## --- make_dependencies_filter_helper (flat, no alternative-parsing) ---
## The flat filter keeps BOTH names of an 'A | B' alternative on purpose (a real
## first-alternative choice needs a Debian-dep parser). These canary the leaks it MUST NOT
## have: a space-less 'A|B' must not collapse to 'AB'; build-profile '<...>' and any '${...}'
## substvar must be stripped. Compare on whitespace-collapsed output (the real consumer
## word-splits it unquoted anyway).
check_filter() {
   local desc="$1" input="$2" want="$3" got
   ## Collapse runs of whitespace to one space and trim, so spacing is not asserted.
   got="$(printf '%s' "${input}" | make_dependencies_filter_helper | tr -s '[:space:]' ' ')"
   got="${got# }"
   got="${got% }"
   tests_total=$(( tests_total + 1 ))
   if [ "${got}" = "${want}" ]; then
      pass "${desc} -> '${got}'"
   else
      fail "${desc}: want '${want}' got '${got}'"
   fi
}

check_filter 'space-less alternative does not collapse' 'foo|bar' 'foo bar'
check_filter 'spaced alternative keeps both'            'default-mta | mail-transport-agent' 'default-mta mail-transport-agent'
check_filter 'build-profile restriction stripped'       'foo <!nocheck>, bar' 'foo bar'
# shellcheck disable=SC2016  # literal dependency-string fixture; the substvar is the test INPUT, not to expand
check_filter 'any substvar stripped'                    '${perl:Depends}, python3' 'python3'
check_filter 'version + arch qualifiers stripped'       'debhelper (>= 13), pkg [linux-any]' 'debhelper pkg'

## --- the stanza-parse loop maps Package/Architecture to the expected .deb list ---
## Package and Architecture are simple, single-line Debian fields (not folded), so a multi-arch
## list is on ONE line. Target arm64 is covered by 'amd64 arm64 armhf', 'all' is arch-independent,
## and an arch-excluded stanza yields no .deb but is still recorded in make_package_list so
## deb-cleanup/reprepro can handle any stale copy.
cat > "${test_root}/control" <<'EOF'
Source: testsrc

Package: multiarchpkg
Architecture: amd64 arm64 armhf

Package: allpkg
Architecture: all

Package: otherarchpkg
Architecture: amd64
EOF
make_debian_control_file_absolute_path="${test_root}/control"
make_source_package_name='testsrc'
make_pkg_version='1.0'
make_pkg_revision='-1'
target_architecture='arm64'
DISTDIR="${test_root}/dist"
make_cross_build_platform_list='arm64'
make_package_debs_files_list=()
make_package_list=()
all_target_debs_are_arch_all='true'
make_get_variables_parse_stanzas

tests_total=$(( tests_total + 1 ))
want_deb="${DISTDIR}/multiarchpkg_1.0-1_arm64.deb"
found='false'
for d in "${make_package_debs_files_list[@]}"; do
   [ "${d}" = "${want_deb}" ] && found='true'
done
if [ "${found}" = 'true' ]; then
   pass 'single-line multi-arch Architecture covers the target (arm64 .deb expected)'
else
   fail "multi-arch not covered -> ${want_deb} not in [${make_package_debs_files_list[*]}]"
fi

tests_total=$(( tests_total + 1 ))
want_all="${DISTDIR}/allpkg_1.0-1_all.deb"
found='false'
for d in "${make_package_debs_files_list[@]}"; do
   [ "${d}" = "${want_all}" ] && found='true'
done
if [ "${found}" = 'true' ]; then
   pass "'Architecture: all' is arch-independent (all .deb expected)"
else
   fail "'all' not arch-independent -> ${want_all} not in [${make_package_debs_files_list[*]}]"
fi

tests_total=$(( tests_total + 1 ))
excluded='true'
for d in "${make_package_debs_files_list[@]}"; do
   case "${d}" in *otherarchpkg*) excluded='false' ;; esac
done
in_list='false'
for p in "${make_package_list[@]}"; do
   [ "${p}" = 'otherarchpkg' ] && in_list='true'
done
if [ "${excluded}" = 'true' ] && [ "${in_list}" = 'true' ]; then
   pass 'an arch-excluded stanza yields no .deb but stays in make_package_list'
else
   fail "arch-excluded handling wrong: excluded=${excluded} in_list=${in_list} debs=[${make_package_debs_files_list[*]}]"
fi

## --- the LAST stanza must be flushed (regression: single-binary package) ---
## '$(grep-dctrl ...)' strips grep-dctrl's trailing blank line, and the loop flushes a
## stanza only when it reads a following blank line, so without a re-added terminator the
## LAST stanza is dropped. For a single-binary 'Architecture: all' package (e.g.
## developer-meta-files) that empties make_package_debs_files_list entirely, so deb-install
## installs nothing and installcheck then fails. Mirror that exact shape.
cat > "${test_root}/control-single" <<'EOF'
Source: solosrc

Package: solopkg
Architecture: all
EOF
make_debian_control_file_absolute_path="${test_root}/control-single"
make_source_package_name='solosrc'
make_pkg_version='1.0'
make_pkg_revision='-1'
target_architecture='arm64'
DISTDIR="${test_root}/dist"
make_package_debs_files_list=()
make_package_list=()
all_target_debs_are_arch_all='true'
make_get_variables_parse_stanzas

tests_total=$(( tests_total + 1 ))
want_solo="${DISTDIR}/solopkg_1.0-1_all.deb"
found='false'
for d in "${make_package_debs_files_list[@]}"; do
   [ "${d}" = "${want_solo}" ] && found='true'
done
if [ "${found}" = 'true' ]; then
   pass 'the last (single) binary stanza is flushed -> its .deb is listed'
else
   fail "last stanza dropped -> ${want_solo} not in [${make_package_debs_files_list[*]}] (deb-install would install nothing)"
fi

## --- a multi-arch stanza that excludes the current target but covers ANOTHER
## cross-build leg must mark the source as needing a build (regression: matching
## the whole joined 'Architecture:' list as one token against the cross-build set
## missed e.g. 'arm64 riscv64' inside ' amd64 arm64 ', leaving
## all_target_debs_are_arch_all wrongly true and SILENTLY skipping the arm64 leg). ---
cat > "${test_root}/control-crossleg" <<'EOF'
Source: fwsrc

Package: fwpkg
Architecture: arm64 riscv64
EOF
make_debian_control_file_absolute_path="${test_root}/control-crossleg"
make_source_package_name='fwsrc'
# shellcheck disable=SC2034  # make_pkg_version: config input consumed by the function under test
make_pkg_version='1.0'
# shellcheck disable=SC2034  # make_pkg_revision: config input consumed by the function under test
make_pkg_revision='-1'
target_architecture='amd64'
DISTDIR="${test_root}/dist"
# shellcheck disable=SC2034  # make_cross_build_platform_list: config input consumed by the function under test
make_cross_build_platform_list='amd64 arm64'
make_package_debs_files_list=()
make_package_list=()
all_target_debs_are_arch_all='true'
make_get_variables_parse_stanzas

tests_total=$(( tests_total + 1 ))
if [ "${all_target_debs_are_arch_all}" = 'false' ]; then
   pass 'multi-arch stanza covering another cross-build leg is not treated as all-arch-all'
else
   fail "multi-arch cross-leg missed: all_target_debs_are_arch_all=${all_target_debs_are_arch_all} (want false); arm64 build leg would be silently skipped"
fi

## --- a malformed debian/control must ABORT, not silently drop packages ---
## grep-dctrl exits non-zero and emits only the stanzas parsed so far on a syntax error; the parser
## must fail loud, not read the truncated output and drop the rest. Override exit_with_error (its
## make_output_error path needs colour/trace state only a full run sets up) with a recording stub.
# shellcheck disable=SC2317  # invoked indirectly via make_get_variables_parse_stanzas
exit_with_error() { printf '%s\n' "DIE: ${2}" >&2; exit 66; }
cat > "${test_root}/control-bad" <<'EOF'
Source: badsrc

Package: valid1
Architecture: all

Invalid-Line-Without-Colon

Package: valid2
Architecture: any
EOF
make_debian_control_file_absolute_path="${test_root}/control-bad"
make_source_package_name='badsrc'
target_architecture='amd64'
make_package_debs_files_list=()
make_package_list=()
all_target_debs_are_arch_all='true'
tests_total=$(( tests_total + 1 ))
bad_rc=0
( make_get_variables_parse_stanzas ) >/dev/null 2>&1 || bad_rc=$?
if [ "${bad_rc}" -ne 0 ]; then
   pass 'a malformed debian/control aborts the parser (no silent package drop)'
else
   fail "malformed control did not abort: rc=${bad_rc} list=[${make_package_debs_files_list[*]}]"
fi

## --- a path-traversal 'Package:' name from debian/control must be REJECTED ---
## The parsed name is later interpolated into safe-rm --recursive -- "debian/${package}" and
## DISTDIR deletion globs; an unvalidated name could delete outside the tree. The parser must
## reject a name containing '/' OR starting with '.' (mirrors the '#pkgname' guard). Assert the
## SPECIFIC name guard fired -- exit 66 (the override below) AND its message -- not just some
## abort, and cover BOTH branches independently (a '/'-only name that is NOT dot-prefixed, and a
## bare '..'), so a validator that checked only one branch would still fail here.
assert_pkg_rejected() {
   local bad_name="$1" desc="$2" out rc=0
   cat > "${test_root}/control-badname" <<EOF
Source: bnsrc

Package: good-one
Architecture: all

Package: ${bad_name}
Architecture: all
EOF
   make_debian_control_file_absolute_path="${test_root}/control-badname"
   make_source_package_name='bnsrc'
   target_architecture='amd64'
   make_package_debs_files_list=()
   make_package_list=()
   all_target_debs_are_arch_all='true'
   out="$( ( make_get_variables_parse_stanzas ) 2>&1 )" || rc=$?
   tests_total=$(( tests_total + 1 ))
   if [ "${rc}" -eq 66 ] && [[ "${out}" == *'invalid binary package name'* ]]; then
      pass "${desc} rejected by the name guard (exit 66 + message)"
   else
      fail "${desc} NOT rejected by the name guard: rc=${rc} out=[${out}]"
   fi
}
assert_pkg_rejected 'legit/../../victim' "a '/'-bearing traversal name (not dot-prefixed)"
assert_pkg_rejected '..' "a bare '..' name"

## The validation must NOT over-reject: an interior '.' (even consecutive) is a valid Debian
## package name and cannot form a traversal without a '/'. Guards against a too-broad pattern.
cat > "${test_root}/control-dots" <<'EOF'
Source: dotsrc

Package: lib.foo..bar
Architecture: all
EOF
# shellcheck disable=SC2034  # make_debian_control_file_absolute_path: config input consumed by the function under test
make_debian_control_file_absolute_path="${test_root}/control-dots"
# shellcheck disable=SC2034  # make_source_package_name: config input consumed by the function under test
make_source_package_name='dotsrc'
# shellcheck disable=SC2034  # target_architecture: config input consumed by the function under test
target_architecture='amd64'
make_package_debs_files_list=()
make_package_list=()
all_target_debs_are_arch_all='true'
dots_rc=0
( make_get_variables_parse_stanzas ) >/dev/null 2>&1 || dots_rc=$?
tests_total=$(( tests_total + 1 ))
if [ "${dots_rc}" -eq 0 ]; then
   pass 'a valid interior-dot package name (lib.foo..bar) is accepted'
else
   fail "a valid interior-dot package name was wrongly rejected: rc=${dots_rc}"
fi

## --- the 'Architecture:' value is judged by dpkg ---
## A wildcard the parser does not know, or a typo, would empty the artifact list, which the
## build step reads as "nothing to build for this target" and reports as a success.
## $1 architecture field, $2 target architecture. Prints the expected artifacts.
# shellcheck disable=SC2034  # config inputs consumed by the function under test
parse_architecture() {
   cat > "${test_root}/control-arch" <<EOF
Source: archsrc

Package: archpkg
Architecture: $1
EOF
   make_debian_control_file_absolute_path="${test_root}/control-arch"
   make_source_package_name='archsrc'
   target_architecture="$2"
   make_package_debs_files_list=()
   make_package_list=()
   all_target_debs_are_arch_all='true'
   ## The callers use '||', which turns errexit off in here.
   make_get_variables_parse_stanzas || return "$?"
   printf '%s\n' "${make_package_debs_files_list[@]##*/}"
}

check_architecture() {
   local field="$1" target="$2" want="$3" got rc=0
   got="$(parse_architecture "${field}" "${target}" 2>&1)" || rc=$?
   tests_total=$(( tests_total + 1 ))
   if [ "${rc}" -eq 0 ] && [ "${got}" = "${want}" ]; then
      pass "Architecture '${field}' on ${target} -> '${got}'"
   else
      fail "Architecture '${field}' on ${target}: want '${want}' got '${got}' rc=${rc}"
   fi
}
check_architecture 'hurd-any' 'hurd-i386' 'archpkg_1.0-1_hurd-i386.deb'
check_architecture 'any-arm' 'armhf' 'archpkg_1.0-1_armhf.deb'
check_architecture 'linux-amd64' 'amd64' 'archpkg_1.0-1_amd64.deb'
check_architecture 'linux-any' 'arm64' 'archpkg_1.0-1_arm64.deb'
check_architecture 'hurd-any' 'amd64' ''
check_architecture 'linux-amd64' 'arm64' ''
## The requested target counts, not the one in the environment.
export DEB_HOST_ARCH='amd64'
check_architecture 'arm64' 'arm64' 'archpkg_1.0-1_arm64.deb'
check_architecture 'amd64' 'arm64' ''
unset DEB_HOST_ARCH

for bad_field in 'amd46' 'amd64 amr64'; do
   arch_rc=0
   arch_out="$(parse_architecture "${bad_field}" 'amd64' 2>&1)" || arch_rc=$?
   tests_total=$(( tests_total + 1 ))
   if [ "${arch_rc}" -eq 66 ] && [[ "${arch_out}" == *"unknown architecture '${bad_field##* }'"* ]]; then
      pass "Architecture '${bad_field}' is rejected as unknown"
   else
      fail "Architecture '${bad_field}' NOT rejected: rc=${arch_rc} out=[${arch_out}]"
   fi
done

if [ "${tests_failed}" -ne 0 ]; then
   printf '%s\n' "dependency_and_arch_parse_test: ${tests_failed}/${tests_total} FAILED" >&2
   exit 1
fi
printf '%s\n' "dependency_and_arch_parse_test: ${tests_total} pass, 0 fail, 0 skip"
