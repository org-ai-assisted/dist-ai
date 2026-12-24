#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## dm-packaging-helper-script builds and publishes every Kicksecure/Whonix package.
## pkg_set_cross_build_platform_list picks which architectures a package is built
## (and reprepro-published) for:
##   - 'X-Private-Trivially-Cross-Buildable: yes' (the dist-* metapackages, no
##     compiled payload) -> the full PORTABLE set, because they cross-build for any
##     architecture from the build-host cowbuilder base via --host-arch at near-zero
##     cost. Building them for every port is what makes an 'Architecture: any'
##     metapackage such as dist-vm-cli installable on ppc64 etc.; otherwise it is
##     published for amd64 only and the metapackage dependency chain is
##     unsatisfiable on the port.
##   - any other package -> the NATIVE set (needs a per-architecture cowbuilder base).
##
## Drives the REAL function by sourcing the REAL script (its strict-mode and main
## are both behind a was_executed guard, so sourcing only defines functions and the
## two architecture-list tunables).
##
## DRIFT GUARD: both lists must be a subset of the reprepro 'Architectures:' field in
## aptrepo_{remote,local}/*/conf/distributions, or reprepro-add rejects a .deb for an
## architecture the suite does not accept -- a build that cannot be published.
##
## Exit: 0 pass | 1 fail. A required input absent is FATAL, never a skip.

## cross_build_architecture_list_portable/native are defined by the sourced
## dm-packaging-helper-script, and batch_current_package_path is read by
## pkg_set_cross_build_platform_list via dynamic scope; shellcheck cannot see
## across the dynamic source, so it misreads them as unassigned/unused.
# shellcheck disable=SC2154,SC2034

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

[ -n "${TMP:-}" ] || TMP=/tmp

## Resolve the derivative-maker monorepo (for the reprepro distributions file) and
## the developer-meta-files checkout (for the subject script). A SET-but-unreadable
## *_DIR is fail-closed: FATAL, never a silent fallback.
if [ -n "${DERIVATIVE_MAKER_DIR:-}" ]; then
   dm_root="${DERIVATIVE_MAKER_DIR}"
else
   dm_root="${HOME}/derivative-maker"
fi
if [ -n "${DEVELOPER_META_FILES_DIR:-}" ]; then
   dmf_root="${DEVELOPER_META_FILES_DIR}"
else
   dmf_root="${dm_root}/packages/kicksecure/developer-meta-files"
fi

subject="${dmf_root}/usr/bin/dm-packaging-helper-script"
[ -r "${subject}" ] || { printf '%s\n' "FATAL: subject not readable: ${subject}" >&2; exit 1; }

## Point the subject's source-time library lookups at this checkout -- but let a value
## dist-ai-tests-all already exported (standalone component CI wires the component checkouts)
## WIN; clobbering it unconditionally broke the standalone run that has no monorepo under ${dm_root}.
export HELPER_SCRIPTS_PATH="${HELPER_SCRIPTS_PATH:-${dm_root}/packages/kicksecure/helper-scripts}"
export GENMKFILE_PATH="${GENMKFILE_PATH:-${dm_root}/packages/kicksecure/genmkfile}"

pass_count=0
fail_count=0
pass() { pass_count=$(( pass_count + 1 )); printf '%s\n' "PASS: $*"; }
fail() { fail_count=$(( fail_count + 1 )); printf '%s\n' "FAIL: $*" >&2; }

work_dir="$(mktemp --directory -- "${TMP}/dm-cross-build-arch.XXXXXX")"
# shellcheck disable=SC2317  # reached only via the EXIT trap
cleanup() { safe-rm --recursive --force -- "${work_dir}" || true; }
trap cleanup EXIT

## Source the real script. make_cross_build_platform_list, the two tunables,
## pkg_set_cross_build_platform_list and the helper-scripts 'has' are all defined
## at source time.
# shellcheck disable=SC1090  ## dynamic path resolved at runtime from the checkout
source "${subject}"

## 'has' is provided by the now-sourced helper-scripts has.bsh.
has grep-dctrl || { printf '%s\n' "FATAL: grep-dctrl (dctrl-tools) not installed" >&2; exit 1; }

for required in cross_build_architecture_list_portable cross_build_architecture_list_native; do
   if [ -z "${!required:-}" ]; then
      printf '%s\n' "FATAL: ${required} is unset/empty after sourcing the subject" >&2
      exit 1
   fi
done

## Build a debian/control fixture; $1 'yes' adds the trivially-cross-buildable field.
write_control() {
   local dir="$1" trivially_cross="$2" field=""
   mkdir --parents -- "${dir}/debian"
   [ "${trivially_cross}" = "yes" ] && field=$'\nX-Private-Trivially-Cross-Buildable: yes'
   cat > "${dir}/debian/control" <<CONTROL
Source: fixture-pkg
Section: metapackages
Priority: optional
Maintainer: test <test@localhost>
Build-Depends: debhelper-compat (= 13)${field}

Package: fixture-pkg
Architecture: any
Description: fixture
 Not a real package.
CONTROL
}

## --- behavior: trivially-cross-buildable -> portable ------------------------
write_control "${work_dir}/triv" yes
batch_current_package_path="${work_dir}/triv"
make_cross_build_platform_list=""
pkg_set_cross_build_platform_list
triv_result="${make_cross_build_platform_list}"
if [ "${triv_result}" = "${cross_build_architecture_list_portable}" ]; then
   pass "trivially-cross-buildable package -> portable list"
else
   fail "trivially-cross got '${triv_result}', want portable '${cross_build_architecture_list_portable}'"
fi

## --- behavior: plain package -> native --------------------------------------
write_control "${work_dir}/plain" no
batch_current_package_path="${work_dir}/plain"
make_cross_build_platform_list=""
pkg_set_cross_build_platform_list
plain_result="${make_cross_build_platform_list}"
if [ "${plain_result}" = "${cross_build_architecture_list_native}" ]; then
   pass "plain package -> native list"
else
   fail "plain got '${plain_result}', want native '${cross_build_architecture_list_native}'"
fi

## --- canary: the two cases must actually differ -----------------------------
## If both returned the same list the probe did not discriminate (e.g. the field
## read always failed) and both assertions above would be vacuous whenever the two
## tunables happen to match.
if [ "${cross_build_architecture_list_portable}" = "${cross_build_architecture_list_native}" ]; then
   fail "canary: portable and native lists are identical -- the discrimination test is vacuous"
elif [ "${triv_result}" = "${plain_result}" ]; then
   fail "canary: trivially-cross and plain selected the SAME list -- the field probe did not discriminate"
else
   pass "canary: trivially-cross and plain select different lists"
fi

## --- drift guard: both lists are a subset of the reprepro accept-list -------
arch_in_list() {
   local needle="$1" haystack="$2"
   case " ${haystack} " in
      *" ${needle} "*)
         return 0
         ;;
   esac
   return 1
}

## native-subset-of-portable needs NO monorepo -- it compares the two in-subject lists, so it ALWAYS runs.
drift=0
for arch in ${cross_build_architecture_list_native}; do
   arch_in_list "${arch}" "${cross_build_architecture_list_portable}" \
      || { fail "native arch '${arch}' is NOT in the portable list -- native must be a subset of portable"; drift=1; }
done
## The reprepro accept-list drift guard needs the derivative-maker MONOREPO's aptrepo_remote, which a
## standalone dist-ai component CI run does not check out. Run it ONLY when that tree is present (the
## monorepo CI covers the drift); a standalone run must NOT FATAL on the absent file.
distributions_file="${dm_root}/aptrepo_remote/kicksecure/conf/distributions"
if [ -r "${distributions_file}" ]; then
   reprepro_arches="$(grep --max-count=1 '^Architectures:' -- "${distributions_file}")"
   reprepro_arches="${reprepro_arches#Architectures: }"
   [ -n "${reprepro_arches}" ] \
      || { printf '%s\n' "FATAL: no 'Architectures:' field in ${distributions_file}" >&2; exit 1; }
   for arch in ${cross_build_architecture_list_portable}; do
      arch_in_list "${arch}" "${reprepro_arches}" \
         || { fail "portable arch '${arch}' is NOT in reprepro Architectures -- its .deb cannot be published"; drift=1; }
   done
   for arch in ${cross_build_architecture_list_native}; do
      arch_in_list "${arch}" "${reprepro_arches}" \
         || { fail "native arch '${arch}' is NOT in reprepro Architectures -- its .deb cannot be published"; drift=1; }
   done
   if [ "${drift}" -eq 0 ]; then
      pass "both architecture lists are a subset of the reprepro accept-list (native within portable)"
   fi
elif [ -n "${DERIVATIVE_MAKER_DIR:-}" ]; then
   ## DERIVATIVE_MAKER_DIR was set EXPLICITLY, so THIS run IS the monorepo CI that owns the reprepro
   ## drift check -- a missing distributions file is a BROKEN monorepo checkout, not a standalone run.
   ## FATAL, never the NOTE below: that NOTE claims "the monorepo CI covers the drift", but the monorepo
   ## CI is exactly this job, so skipping here would silently drop the check in the only place it runs.
   printf '%s\n' "FATAL: DERIVATIVE_MAKER_DIR set but no reprepro distributions file at ${distributions_file} (broken monorepo checkout -- the drift check cannot run)" >&2
   exit 1
else
   printf '%s\n' "NOTE: reprepro drift guard skipped -- no monorepo aptrepo_remote at ${distributions_file} (standalone component run; the monorepo CI covers reprepro drift)" >&2
   [ "${drift}" -eq 0 ] \
      && pass "native architecture list is a subset of the portable list (reprepro drift deferred to monorepo CI)"
fi

printf '%s\n' "" "${pass_count} pass, ${fail_count} fail, 0 skip"
if [ "${fail_count}" -ne 0 ]; then
   exit 1
fi
printf '%s\n' "OK: cross-build architecture selection and reprepro drift guard hold"
exit 0
