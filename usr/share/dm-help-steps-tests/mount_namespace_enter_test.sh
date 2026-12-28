#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## help-steps/pre mount_namespace_enter: which scripts restart in a mount
## namespace of their own, and with which path, arguments and folders. Drives the
## real function; the restart itself is recorded, helper-scripts
## mount_namespace_test.sh covers it.

# shellcheck disable=SC2016  ## the fixture lines expand in the scripts

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

dm_checkout="${DERIVATIVE_MAKER_DIR:-${HOME}/derivative-maker}"
pre_path="${dm_checkout}/help-steps/pre"
[ -r "${pre_path}" ] || { printf '%s\n' "FATAL: ${pre_path} not found (set DERIVATIVE_MAKER_DIR)." >&2; exit 1; }

## The function refuses to act for root.
as_user=()
if [ "${EUID}" = "0" ]; then
  as_user=( setpriv --reuid=65534 --regid=65534 --clear-groups -- )
  ## The temporary folder of root can be closed to others.
  export TMPDIR=/var/tmp
fi

work="$(mktemp --directory)"
# shellcheck disable=SC2317  ## runs via the EXIT trap
cleanup() {
  safe-rm --recursive --force -- "${work}"
}
trap cleanup EXIT
work="$(realpath -- "${work}")"

libexec="${work}/helper-scripts/usr/libexec/helper-scripts"
mkdir --parents -- "${libexec}" "${work}/tree/build-steps.d" "${work}/tree/help-steps" "${work}/other"
printf '%s\n' 'mount_namespace_reexec() { printf "<%s>" "$@"; }' > "${libexec}/mount-namespace.sh"
sed --quiet '/^mount_namespace_enter() {$/,/^}$/p' -- "${pre_path}" > "${work}/tree/help-steps/pre"
[ -s "${work}/tree/help-steps/pre" ] || { printf '%s\n' "FATAL: mount_namespace_enter not found in ${pre_path}" >&2; exit 1; }
printf '%s\n' 'mount_namespace_enter "$@"' >> "${work}/tree/help-steps/pre"

## step NAME LINE...: a script of the tree.
step() {
  local file="${work}/tree/build-steps.d/$1"
  shift
  printf '%s\n' '#!/bin/bash' 'set -o errexit -o nounset' \
    'MYDIR="$( cd -- "$( dirname -- "${BASH_SOURCE[0]}" )" && pwd )"' "$@" > "${file}"
  chmod +x -- "${file}"
}
step plain 'cd -- "${MYDIR}/../help-steps"' 'source ./pre'
step keep 'dist_build_keep_mount_namespace="true"' 'source "${MYDIR}/../help-steps/pre"'
step nested 'main() { set -- changed; source "${MYDIR}/../help-steps/pre"; }' 'main'
step no-mydir 'pre="${MYDIR}/../help-steps/pre"' 'unset MYDIR' 'source "${pre}"'
chmod --recursive a+rX -- "${work}"

fail=0
## check NAME EXPECTED COMMAND...: what COMMAND, started in the tree, restarts.
check() {
  local name="$1" expected="$2" got
  shift 2
  got="$(cd -- "${work}/tree" && "${as_user[@]}" env --unset=HOMEVAR --unset=binary_build_folder_dist \
    --unset=CHROOT_FOLDER --unset=dist_build_keep_mount_namespace \
    HOME=/home-of-user HELPER_SCRIPTS_PATH="${work}/helper-scripts" "$@")" || got="exit $?"
  if [ "${got}" = "${expected}" ]; then
    printf '%s\n' "PASS: ${name}"
  else
    printf '%s\n' "FAIL: ${name}: got '${got}', expected '${expected}'"
    fail=1
  fi
}

steps="${work}/tree/build-steps.d"
check "a relative path survives a changed folder, arguments are kept" \
  "</home-of-user><--><${steps}/plain><--flavor><two words>" ./build-steps.d/plain --flavor "two words"
check "an absolute path is kept" "</home-of-user><--><${steps}/plain>" "${steps}/plain"
check "a script without MYDIR is found" "</home-of-user><--><${steps}/no-mydir>" ./build-steps.d/no-mydir
check "a build folder outside of the home is shared too" \
  "</home-of-user><${work}/other><--><${steps}/plain>" \
  env binary_build_folder_dist="${work}/other" CHROOT_FOLDER=/does-not-exist ./build-steps.d/plain
check "a script whose mounts must outlive it does not restart" "" ./build-steps.d/keep
check "pre sourced in a function does not restart with wrong arguments" "" ./build-steps.d/nested
check "pre sourced by a shell does not restart" "" bash -c 'source help-steps/pre' name

## Scripts that keep the namespace mount into the one of their caller.
sed --quiet '/^   if .*dist_build_keep_mount_namespace/,/^   fi$/p' -- \
  "${dm_checkout}/variables.d/95_env-vars-keep.bsh" > "${work}/tree/help-steps/sudo-block"
printf '%s\n' 'printf "%s\n" "${SUDO_TO_ROOT//$$/PID}"' >> "${work}/tree/help-steps/sudo-block"
chmod a+r -- "${work}/tree/help-steps/sudo-block"
check "a script that keeps the namespace mounts into it" \
  "sudo -n nsenter --target=PID --mount --wd" \
  env dist_build_keep_mount_namespace=true SUDO_TO_ROOT="sudo -n" bash help-steps/sudo-block
check "other scripts use plain sudo" "sudo -n" env SUDO_TO_ROOT="sudo -n" bash help-steps/sudo-block

for script in help-steps/{mount,unmount,chroot,unchroot}-raw \
  help-steps/create-local-apt-repo build-steps.d/1300_cowbuilder-setup \
  packages/kicksecure/developer-meta-files/usr/bin/dm-{mount-vdi,unmount-vdi,unmount-vdi-force}; do
  before_source="$(grep --before-context=1 --extended-regexp -- '^ *source (.*/pre"|pre)$' "${dm_checkout}/${script}" | sed 's/^ *//')"
  if [[ "${before_source}" = 'dist_build_keep_mount_namespace="true"'$'\n'* ]]; then
    printf '%s\n' "PASS: ${script} stays in the mount namespace of its caller"
  else
    printf '%s\n' "FAIL: ${script} would restart and lose its mounts"
    fail=1
  fi
done

exit "${fail}"
