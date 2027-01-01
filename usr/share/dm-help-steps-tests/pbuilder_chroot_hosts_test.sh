#!/bin/bash

## Copyright (C) 2027 - 2027 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## The build chroot must resolve the hostname of the build system, whatever
## '/etc/hosts' of the build system contains. Otherwise sudo prints a warning in
## the chroot, and dist-installer-cli aborts the image build on that output.
##
## Lets the real variables.d fragments write the pbuilder configuration, then
## fills a chroot folder with the real copy function of pbuilder. No root, no
## network, no build.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

[ -v DERIVATIVE_MAKER_DIR ] || DERIVATIVE_MAKER_DIR="${HOME}/derivative-maker"

pbuilder_modules=/usr/lib/pbuilder/pbuilder-modules
for required in "${DERIVATIVE_MAKER_DIR}/variables.d/70_cowbuilder.bsh" "${pbuilder_modules}"; do
   if [ ! -r "${required}" ]; then
      printf '%s\n' "FATAL: '${required}' not found" >&2
      exit 1
   fi
done

work_dir="$(mktemp --directory)"
# shellcheck disable=SC2317  # reached only via the EXIT trap
cleanup() {
   safe-rm --recursive --force -- "${work_dir}"
}
trap cleanup EXIT

## The pbuilder configuration is a shell script: the path must survive that.
binary_dir="${work_dir}/binary\$HOME"

## Records the mode a file has at the moment it becomes visible: another build
## process can copy it right then.
# shellcheck disable=SC2317  # called by the sourced fragments
mv() {
   command mv "$@"
   stat --format='%a %n' -- "${@: -1}" >> "${work_dir}/modes"
}

## Input of the fragments.
# shellcheck disable=SC2034
write_configuration() {
   local dist_source_help_steps_folder="${DERIVATIVE_MAKER_DIR}/help-steps"
   local binary_build_folder_dist="${binary_dir}"
   local dist_binary_build_folder="${binary_dir}/version"
   local dist_aptgetopt_file="${binary_dir}/aptgetopt.conf"
   local dist_aptgetopt_file_content=""
   local LANG=C LANGUAGE=C
   local -a DIST_APTGETOPT=()
   # shellcheck disable=SC1091
   source "${DERIVATIVE_MAKER_DIR}/variables.d/70_cowbuilder.bsh"
   # shellcheck disable=SC1091
   source "${DERIVATIVE_MAKER_DIR}/variables.d/99_effects.bsh"
}
write_configuration

mkdir --parents -- "${work_dir}/chroot/etc"
printf '%s\n' '127.0.0.1 localhost' > "${work_dir}/chroot/etc/hosts"

## pbuilder is not written for nounset. The caller tests the exit code, which
## turns errexit off in here: every step needs its own 'return'.
# shellcheck disable=SC1090,SC1091,SC2034
fill_chroot() (
   set +o nounset
   umask 0022
   source /usr/share/pbuilder/pbuilderrc || return 1
   source "${binary_dir}/pbuilder.conf" || return 1
   printf '%s\n' "${CONFDIR}" > "${work_dir}/confdir"
   source "${pbuilder_modules}" || return 1
   BUILDPLACE="${work_dir}/chroot"
   copy_local_configuration hosts
)
if ! fill_chroot > "${work_dir}/log" 2>&1; then
   cat -- "${work_dir}/log" >&2
   printf '%s\n' "FAIL: pbuilder could not fill the chroot" >&2
   exit 1
fi

pass=0
fail=0
check() {
   if [ "$2" = "$3" ]; then
      printf '%s\n' "PASS: $1"
      pass=$(( pass + 1 ))
   else
      printf '%s\n' "FAIL: $1: expected '$2', got '$3'" >&2
      fail=$(( fail + 1 ))
   fi
}

expected="127.0.0.1 localhost
127.0.1.1 $(uname --nodename)
::1 localhost ip6-localhost ip6-loopback"
## With a wrong folder, pbuilder silently uses '/etc/hosts' of this system, which
## can have the expected content by chance.
check "pbuilder uses the generated folder" \
   "${binary_dir}/pbuilder-conf-files" "$(cat -- "${work_dir}/confdir")"
check "the chroot resolves only localhost and the hostname" \
   "${expected}" "$(cat -- "${work_dir}/chroot/etc/hosts")"
check "every account in the chroot can read the file" \
   "644" "$(stat --format=%a -- "${work_dir}/chroot/etc/hosts")"

check "the hosts file is readable from the moment it exists" \
   "644 ${binary_dir}/pbuilder-conf-files/hosts" "$(grep -- '/hosts$' "${work_dir}/modes")"
check "only the owner can read the pbuilder configuration, which may contain a proxy password" \
   "600" "$(stat --format=%a -- "${binary_dir}/pbuilder.conf")"

printf '%s\n' "${pass} pass, ${fail} fail, 0 skip"
[ "${fail}" -eq 0 ]
