#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Multi-architecture binary builds hinge on one flag, all_package_debs_are_arch_all,
## and one skip decision in make_deb_pkg_build_shared. Both were silently wrong:
##
##   - The flag is 'true' only when EVERY binary a package emits is
##     'Architecture: all'. The secondary-architecture skip must fire exactly in
##     that case (the arch-all .debs were already produced while targeting the
##     first architecture). It instead fired when the flag was 'false', i.e. when
##     the package DID emit an architecture-dependent binary -- so the arch64/arm64
##     .deb was never built for any non-first architecture, while pure arch-all
##     packages were needlessly rebuilt under emulation.
##
##   - A stanza whose 'Architecture:' restriction excludes the target produces no
##     artifact, yet it cleared the flag too, forcing a pointless secondary build.
##
##   - The secondary-build cleanup 'safe-rm -- .../*_all.deb' runs with nullglob
##     unset. A pure 'Architecture: any' package produces no '*_all.deb', so the
##     unmatched glob passed the literal pattern to safe-rm, which aborts the build
##     under errexit. This only becomes reachable once the skip is fixed.
##
## All three are invisible from a single-architecture build (the default), so this
## suite drives the per-architecture loop with make_cross_build_platform_list.
##
## Hermetic: 'sudo' and 'cowbuilder' are stubbed on PATH. The cowbuilder stub
## records every invocation and materialises the .debs the fixture would produce, so
## the real per-architecture loop, artifact verification and cleanup all run without
## root, chroot, network or an actual build. What is under test is which
## architectures get built and whether the cleanup survives a missing arch-all .deb.
##
## Exit: 0 pass | 1 fail | 77 skip when genmkfile is not present.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

[ -n "${TMP:-}" ] || TMP=/tmp

## Shared genmkfile binary discovery + checkout capability gate (sibling suites
## resolve the same binary, so they cannot drift to different subjects/skips).
_common_dir="$(dirname -- "$(readlink --canonicalize -- "${BASH_SOURCE[0]}")")/../dist-ai-tests-common"
[ -r "${_common_dir}/genmkfile-locate.bash" ] || _common_dir="/usr/share/dist-ai-tests-common"
# shellcheck source=../dist-ai-tests-common/genmkfile-locate.bash
source "${_common_dir}/genmkfile-locate.bash"
genmkfile_require_bin
# shellcheck disable=SC2154  ## set by genmkfile_require_bin in the sourced helper
genmkfile_bin="${genmkfile_bin_path}"
printf '%s\n' "INFO: genmkfile under test: ${genmkfile_bin}"

work_dir="$(mktemp --directory -- "${TMP}/genmkfile-secondary-arch.XXXXXX")"
failures=0
checks=0

## Reached only via the EXIT trap; shellcheck cannot see that path (SC2317).
# shellcheck disable=SC2317
cleanup_handler() {
   safe-rm --recursive --force -- "${work_dir}" || true
   return 0
}
trap cleanup_handler EXIT

stub_dir="${work_dir}/bin"
pkg_dir="${work_dir}/pkg"
dist_dir="${work_dir}/dist"
build_log="${work_dir}/build.log"
invocation_log="${work_dir}/cowbuilder-invocations.log"
mkdir --parents -- "${stub_dir}" "${pkg_dir}/debian" "${dist_dir}"

## sudo stub: drop 'sudo' and run the rest, so the child cowbuilder is reached.
cat > "${stub_dir}/sudo" <<'STUB'
#!/bin/bash
## 'env ...' follows 'sudo' in the real argv; run the remainder verbatim.
"$@"
exit "$?"
STUB

## cowbuilder stub: record one line per invocation, and materialise the .debs the
## fixture emits so the loop's verification and cleanup run against real files.
##   GENMKFILE_STUB_EMIT_ARCH_DEB=true  -> create <base>_<arch>.deb
##   GENMKFILE_STUB_EMIT_ALL_DEB=true   -> create <base>_all.deb
## <arch> is the TARGET architecture: '--host-arch' for a trivially-cross-buildable
## package (Case E), else '--architecture' (emulated); <base> is the .dsc name
## passed via '--build', minus its '.dsc' suffix.
cat > "${stub_dir}/cowbuilder" <<'STUB'
#!/bin/bash
set -o nounset
arch=''
host_arch=''
dsc=''
buildresult=''
base_path=''
no_auto_cross=0
debbuildopts=''
prev=''
for arg in "$@"; do
   case "${arg}" in
      --configfile)
         ## pbuilder reads the options in order: the file replaces earlier ones.
         no_auto_cross=0
         debbuildopts=''
         ;;
      --no-auto-cross)
         no_auto_cross=$(( no_auto_cross + 1 ))
         ;;
      --debbuildopts=*)
         debbuildopts="${arg#*=}"
         ;;
   esac
   case "${prev}" in
      --architecture)
         arch="${arg}"
         ;;
      --host-arch)
         host_arch="${arg}"
         ;;
      --build)
         dsc="${arg}"
         ;;
      --buildresult)
         buildresult="${arg}"
         ;;
      --basepath)
         base_path="${arg}"
         ;;
   esac
   prev="${arg}"
done
## basepath records the cowbuilder BASE arch -- base.cow_<build-host> for a
## trivially-cross build (--host-arch), base.cow_<target> for an emulated one.
printf '%s\n' "arch=${arch} host_arch=${host_arch} basepath=$(basename -- "${base_path}") no_auto_cross=${no_auto_cross} debbuildopts=${debbuildopts}" >> "${GENMKFILE_INVOCATION_LOG}"
base="$(basename -- "${dsc}")"
base="${base%.dsc}"
## The .deb carries the TARGET architecture: --host-arch when cross-building
## (trivially-cross-buildable packages), else --architecture (emulated builds).
target_arch="${host_arch:-${arch}}"
if [ "${GENMKFILE_STUB_EMIT_ARCH_DEB:-false}" = "true" ]; then
   printf '%s\n' 'fixture' > "${buildresult}/${base}_${target_arch}.deb"
fi
if [ "${GENMKFILE_STUB_EMIT_ALL_DEB:-false}" = "true" ]; then
   printf '%s\n' 'fixture' > "${buildresult}/${base}_all.deb"
fi
exit 0
STUB

## lsb_release stub: keeps the distribution lookup off the real system.
cat > "${stub_dir}/lsb_release" <<'STUB'
#!/bin/bash
printf '%s\n' 'stub-codename'
STUB

chmod 0755 -- "${stub_dir}/sudo" "${stub_dir}/cowbuilder" "${stub_dir}/lsb_release"

true > "${work_dir}/pbuilder.conf"

cat > "${pkg_dir}/debian/rules" <<'RULES'
#!/usr/bin/make -f
%:
	dh $@
RULES
chmod 0755 -- "${pkg_dir}/debian/rules"

cat > "${pkg_dir}/debian/changelog" <<'CHANGELOG'
gmf-sec-pkg (1.0-1) unstable; urgency=medium

  * Fixture.

 -- test <test@localhost>  Thu, 01 Jan 1970 00:00:00 +0000
CHANGELOG

## Write debian/control with the given binary stanza block appended.
write_control() {
   local stanzas="$1" source_extra="${2:-}"
   local source_extra_line=""
   [ -z "${source_extra}" ] || source_extra_line=$'\n'"${source_extra}"
   cat > "${pkg_dir}/debian/control" <<CONTROL
Source: gmf-sec-pkg
Section: misc
Priority: optional
Maintainer: test <test@localhost>
Build-Depends: debhelper-compat (= 13)${source_extra_line}

${stanzas}
CONTROL
}

## Source artifacts are architecture-independent and produced once; seed them so
## deb-pkg-build does not refuse to start. The .debs are produced by the stub, NOT
## seeded here -- seeding them would mask a stub that never ran.
seed_source_artifacts() {
   printf '%s\n' 'fixture' > "${dist_dir}/gmf-sec-pkg_1.0.orig.tar.xz"
   printf '%s\n' 'fixture' > "${dist_dir}/gmf-sec-pkg_1.0-1.debian.tar.xz"
   printf '%s\n' 'fixture' > "${dist_dir}/gmf-sec-pkg_1.0-1.dsc"
}

## style-ok: allow-lintian-disable
## R-213 waiver: this unit test drives genmkfile against a STUBBED cowbuilder to
## verify the per-architecture skip decision and invocation log, not to produce a
## real deliverable. lintian and debsign are turned off so the unit exercises the
## build-dispatch logic without invoking the real packaging tools.

## Run 'genmkfile deb-pkg-build' across ${arch_list} and return its exit status.
## The recorded cowbuilder invocations are left in ${invocation_log}.
run_build() {
   local arch_list="$1" emit_arch="$2" emit_all="$3"
   printf '%s' '' > "${invocation_log}"
   ## Drop any .debs a previous case left in dist so each run starts clean.
   safe-rm --force -- "${dist_dir}"/*.deb 2>/dev/null || true
   seed_source_artifacts
   local rc=0
   (
      cd -- "${pkg_dir}" \
      && PATH="${stub_dir}:${PATH}" \
         GENMKFILE_INVOCATION_LOG="${invocation_log}" \
         GENMKFILE_STUB_EMIT_ARCH_DEB="${emit_arch}" \
         GENMKFILE_STUB_EMIT_ALL_DEB="${emit_all}" \
         make_use_cowbuilder=true \
         make_use_lintian=false \
         make_use_debsign=false \
         make_cowbuilder_dist_folder="${dist_dir}" \
         cowbuilder_cache_dir="${work_dir}/cache" \
         dist_build_pbuilder_config_file="${work_dir}/pbuilder.conf" \
         make_cross_build_platform_list="${arch_list}" \
         "${genmkfile_bin}" deb-pkg-build
   ) > "${build_log}" 2>&1 || rc=$?
   return "${rc}"
}

invocation_count() {
   local count=0 line
   while IFS= read -r line; do
      case "${line}" in
         arch=*)
            count=$(( count + 1 ))
            ;;
      esac
   done < "${invocation_log}"
   printf '%s' "${count}"
}

check() {
   local desc="$1" want="$2" got="$3"
   checks=$(( checks + 1 ))
   if [ "${want}" = "${got}" ]; then
      printf '%s\n' "PASS  ${desc}: ${got}"
   else
      failures=$(( failures + 1 ))
      printf '%s\n' "FAIL  ${desc}: want '${want}', got '${got}'" >&2
      printf '%s\n' "----- build.log -----" >&2
      cat -- "${build_log}" >&2 || true
      printf '%s\n' "---------------------" >&2
   fi
}

## --- Case A: pure 'Architecture: any' ---------------------------------------
## Must build on BOTH architectures (the arm64 .deb has to exist). The stub emits
## only the arch-dependent .deb, never an arch-all one, so the secondary cleanup
## meets a glob that matches nothing -- which must not abort the build.
# shellcheck disable=SC2016  # literal debian/control fixture; ${misc:Depends} is a substvar, not to expand
write_control 'Package: gmf-sec-pkg
Architecture: any
Depends: ${misc:Depends}
Description: arch-dependent fixture
 Not a real package.'
a_rc=0
run_build 'amd64 arm64' true false || a_rc=$?
check 'any: architecture-dependent secondary build is not skipped' '2' "$(invocation_count)"
check 'any: build survives a secondary cleanup with no arch-all .deb' '0' "${a_rc}"

## --- Case B: pure 'Architecture: all' ---------------------------------------
## The arch-all .deb is built once, while targeting the first architecture; the
## secondary architecture must be skipped.
# shellcheck disable=SC2016  # literal debian/control fixture; ${misc:Depends} is a substvar, not to expand
write_control 'Package: gmf-sec-pkg
Architecture: all
Depends: ${misc:Depends}
Description: arch-independent fixture
 Not a real package.'
run_build 'amd64 arm64' false true || true
check 'all: arch-all-only package skips the secondary architecture' '1' "$(invocation_count)"

## --- Case C: 'Architecture: all' plus an excluded arch-specific stanza -------
## The 'amd64' stanza produces nothing while targeting s390x, so it must not force
## a secondary build: the package still emits only an arch-all binary there.
# shellcheck disable=SC2016  # literal debian/control fixture; ${misc:Depends} is a substvar, not to expand
write_control 'Package: gmf-sec-pkg
Architecture: all
Depends: ${misc:Depends}
Description: arch-independent fixture
 Not a real package.

Package: gmf-sec-pkg-amd64
Architecture: amd64
Depends: ${misc:Depends}
Description: amd64-only fixture
 Not a real package.'
run_build 'amd64 s390x' true true || true
check 'excluded stanza: arch-all package still skips the secondary architecture' '1' "$(invocation_count)"

## --- Case D: every stanza arch-restricted, target not covered ---------------
## A package whose binaries are ALL architecture-restricted and none 'all' (e.g.
## tirdad, 'Architecture: linux-amd64') emits NO binary at all for an uncovered
## secondary architecture. dpkg-buildpackage would abort "no binary packages to
## build", so make_deb_pkg_build_shared must skip the build when
## make_package_debs_files_list is empty for the target. Regression: before that
## guard the per-architecture loop proceeded to cowbuilder for arm64 (invocation
## count 2) and the real build aborted. first_arch (amd64) still builds.
# shellcheck disable=SC2016  # literal debian/control fixture; ${misc:Depends} is a substvar, not to expand
write_control 'Package: gmf-sec-pkg
Architecture: linux-amd64
Depends: ${misc:Depends}
Description: linux-amd64-only fixture
 Not a real package.'
d_rc=0
run_build 'amd64 arm64' true false || d_rc=$?
check 'restricted-only: uncovered secondary architecture is skipped' '1' "$(invocation_count)"
check 'restricted-only: build succeeds without a spurious uncovered build' '0' "${d_rc}"

## --- Case E: 'any-<cpu>' wildcard matches by Debian CPU, not name suffix ----
## 'Architecture: any-amd64' covers BOTH amd64 and x32 -- x32's Debian CPU is
## amd64 though its arch NAME suffix is 'x32' -- so both build (invocation count
## 2). Two regressions this guards, each of which would yield a WRONG count:
##   - the matcher once handled no 'any-<cpu>' shape at all (count 0);
##   - a suffix compare ('any-${target##*-}') covers amd64 but NOT x32, whose
##     name suffix 'x32' is not its CPU 'amd64' (count 1).
## Only a real CPU-table match (dpkg-architecture) yields 2.
# shellcheck disable=SC2016  # literal debian/control fixture; ${misc:Depends} is a substvar, not to expand
write_control 'Package: gmf-sec-pkg
Architecture: any-amd64
Depends: ${misc:Depends}
Description: any-amd64 wildcard fixture
 Not a real package.'
e_rc=0
run_build 'amd64 x32' true false || e_rc=$?
check 'any-<cpu>: wildcard matches by Debian CPU (amd64 and x32), not name suffix' '2' "$(invocation_count)"
check 'any-<cpu>: build succeeds without a spurious uncovered build' '0' "${e_rc}"

## --- Case F: malformed control fails loud (never a silent skip) -------------
## An empty make_package_debs_files_list must mean "well-formed package, this
## target arch uncovered" (Case D) -- NOT a malformed control. make_get_variables
## rejects both malformed shapes up front so the empty-list skip cannot mask a
## build dpkg-buildpackage would have aborted.
## F1: a binary stanza missing the mandatory 'Architecture:' field.
# shellcheck disable=SC2016  # literal debian/control fixture; ${misc:Depends} is a substvar, not to expand
write_control 'Package: gmf-sec-pkg
Depends: ${misc:Depends}
Description: missing-architecture fixture
 Not a real package.'
f1_rc=0
run_build 'amd64' true false || f1_rc=$?
f1_outcome='zero'
[ "${f1_rc}" -eq 0 ] || f1_outcome='nonzero'
check 'malformed: missing Architecture field fails the build' 'nonzero' "${f1_outcome}"
check 'malformed: missing Architecture never reaches cowbuilder' '0' "$(invocation_count)"
## F2: a source-only control with no binary package stanza at all.
write_control ''
f2_rc=0
run_build 'amd64' true false || f2_rc=$?
f2_outcome='zero'
[ "${f2_rc}" -eq 0 ] || f2_outcome='nonzero'
check 'malformed: no binary package stanza fails the build' 'nonzero' "${f2_outcome}"
check 'malformed: no binary package never reaches cowbuilder' '0' "$(invocation_count)"
## F3: an 'Architecture:' on the Source paragraph must NOT leak into a binary
## stanza that omits its own. The parser resets per stanza; otherwise the leaked
## value (here amd64, uncovered by the arm64 target) yields an empty deb list and
## the build is silently skipped instead of failing loud.
# shellcheck disable=SC2016  # literal debian/control fixture; ${misc:Depends} is a substvar, not to expand
write_control 'Package: gmf-sec-pkg
Depends: ${misc:Depends}
Description: binary stanza missing Architecture, source paragraph leaks one
 Not a real package.' 'Architecture: amd64'
f3_rc=0
run_build 'arm64' true false || f3_rc=$?
f3_outcome='zero'
[ "${f3_rc}" -eq 0 ] || f3_outcome='nonzero'
check 'malformed: source-stanza Architecture does not leak into a binary stanza' 'nonzero' "${f3_outcome}"
check 'malformed: leaked Architecture never reaches cowbuilder' '0' "$(invocation_count)"

## --- Case E: trivially-cross-buildable -> real cross build, not emulation ----
## A package marked 'X-Private-Trivially-Cross-Buildable: yes' (the dist-*
## metapackages) must cross-build for a foreign architecture from the BUILD-HOST
## base: cowbuilder '--architecture <build-host>' with '--host-arch <target>', not
## '--architecture <target>' (emulation). This is the path that lets an
## 'Architecture: any' metapackage be produced for a port such as ppc64 without a
## per-architecture base. Assert the foreign-arch invocation is a cross build.
native_arch="$(dpkg --print-architecture)"
## The second architecture must be FOREIGN to the build host so the subject
## cross-builds it. ppc64 is foreign on every common build host; if the host
## itself is ppc64, use s390x (both are in the portable set) so the case never
## degenerates into "native == foreign" and spuriously fails.
foreign_arch='ppc64'
[ "${native_arch}" != "${foreign_arch}" ] || foreign_arch='s390x'
# shellcheck disable=SC2016  # literal debian/control fixture; ${misc:Depends} is a substvar, not to expand
write_control 'Package: gmf-sec-pkg
Architecture: any
Depends: ${misc:Depends}
Description: trivially-cross-buildable fixture
 Not a real package.' 'X-Private-Trivially-Cross-Buildable: yes'
e_rc=0
run_build "${native_arch} ${foreign_arch}" true false || e_rc=$?
check 'trivially-cross: both architectures are built' '2' "$(invocation_count)"
check 'trivially-cross: build succeeds' '0' "${e_rc}"
## The foreign-arch invocation must be a real cross build FROM the build-host
## base: --architecture <native>, --host-arch <foreign>, and crucially
## --basepath base.cow_<native> (NOT base.cow_<foreign>, which trivially-cross
## builds deliberately avoid -- no per-target base exists for a port).
if grep --quiet --fixed-strings -- \
   "arch=${native_arch} host_arch=${foreign_arch} basepath=base.cow_${native_arch}" \
   "${invocation_log}"; then
   pass_line='yes'
else
   pass_line='no'
fi
check 'trivially-cross: foreign arch cross-builds from the build-host base' 'yes' "${pass_line}"
## Debian has no cross compiler and C library for ports such as ppc64. pbuilder
## installs them unless it gets --no-auto-cross twice, and then no longer passes
## --host-arch to dpkg-buildpackage.
if grep --quiet --fixed-strings --line-regexp -- \
   "arch=${native_arch} host_arch=${foreign_arch} basepath=base.cow_${native_arch} no_auto_cross=2 debbuildopts=-sa --host-arch ${foreign_arch}" \
   "${invocation_log}"; then
   pass_line='yes'
else
   pass_line='no'
fi
check 'trivially-cross: needs no cross compiler of the foreign arch' 'yes' "${pass_line}"

## --- CANARY -----------------------------------------------------------------
## Every count above reads ${invocation_log}. If the cowbuilder stub were never
## reached (wrong PATH, an early die) the log would be empty and every count would
## be '0' -- which must not read as a pass. The first architecture always builds,
## so at least one invocation must have been recorded by the last run.
checks=$(( checks + 1 ))
if [ -s "${invocation_log}" ]; then
   printf '%s\n' 'PASS  canary: the cowbuilder stub really was invoked'
else
   failures=$(( failures + 1 ))
   printf '%s\n' 'FAIL  canary: no cowbuilder invocation recorded -- every check above is vacuous' >&2
fi

printf '%s\n' "" "${checks} check(s), ${failures} failure(s)"
if [ "${failures}" -ne 0 ]; then
   exit 1
fi
printf '%s\n' 'OK: secondary-architecture build selection holds'
exit 0
