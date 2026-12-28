#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## The build must see what it mounts through sudo, although pam_namespace gives
## every sudo a mount namespace of its own. The host must not see it. The build
## keeps the private /tmp and the user name of its caller.
## Drives the real function in a mount namespace, with a sudo that does what
## pam_namespace does.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

test_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
subject="${DM_IMAGE_BUILD:-${test_dir}/../../bin/dm-image-build}"

if [ "${1:-}" != "in-namespace" ]; then
  ## Root needs no user namespace, and a hardened kernel denies it one.
  flags=( --mount --propagation private )
  [ "${EUID}" = "0" ] || flags+=( --user --map-root-user )
  if ! unshare "${flags[@]}" -- true; then
    printf '%s\n' "ENV-UNMET: this environment does not allow a mount namespace"
    exit 78  ## style-ok: allow-skip: the kernel or container forbids mount namespaces here
  fi
  rc=0
  unshare "${flags[@]}" -- bash -- "${BASH_SOURCE[0]}" in-namespace || rc="$?"
  exit "${rc}"
fi

## Shared like on a real host. Private first: a mount must not reach the host.
mount --make-rshared /

work="$(mktemp --directory)"
# shellcheck disable=SC2317  ## runs via the EXIT trap
cleanup() {
  if mountpoint --quiet "${PRIVATE_TMP}"; then umount --lazy "${PRIVATE_TMP}"; fi
  safe-rm --recursive --force -- "${work}"
}
export PRIVATE_TMP="${work}/private-tmp"
trap cleanup EXIT

export HOME="${work}/home"
export RECORD="${work}/record"
mkdir --parents -- "${HOME}/image" "${work}/bin" "${PRIVATE_TMP}"

# shellcheck disable=SC2016  ## expands when the stub runs
printf '%s\n' '#!/bin/bash' \
  'while [[ "$1" = --* ]]; do shift; done' \
  'propagation=unchanged' \
  '[[ "$(findmnt --noheadings --output PROPAGATION --mountpoint / | tail --lines=1)" = *shared* ]] && propagation=slave' \
  'export USER=sudo-user LOGNAME=sudo-user' \
  'exec unshare --mount --propagation "${propagation}" -- "${UNMOUNT_PRIVATE_TMP}" "$@"' > "${work}/bin/sudo"
export UNMOUNT_PRIVATE_TMP="${work}/bin/unmount-private-tmp"
# shellcheck disable=SC2016
printf '%s\n' '#!/bin/bash' \
  'if mountpoint --quiet "${PRIVATE_TMP}"; then umount --lazy "${PRIVATE_TMP}"; fi' \
  'exec "$@"' > "${UNMOUNT_PRIVATE_TMP}"
## One mapped user: nothing to switch to.
# shellcheck disable=SC2016
printf '%s\n' '#!/bin/bash' 'while [[ "$1" = --* ]]; do shift; done' 'exec "$@"' > "${work}/bin/setpriv"
# shellcheck disable=SC2016
printf '%s\n' '#!/bin/bash' \
  'sudo -- mount --types tmpfs tmpfs "${HOME}/image"' \
  'mountpoint --quiet "${HOME}/image" && printf "%s\n" "visible $*" >> "${RECORD}"' \
  'sudo -- umount "${HOME}/image"' \
  'mountpoint --quiet "${HOME}/image" || printf "%s\n" "unmounted ${PWD}" >> "${RECORD}"' > "${work}/build"
chmod +x -- "${work}/bin/"* "${work}/build"
export PATH="${work}/bin:${PATH}"

# shellcheck disable=SC1090
source "${subject}"

fail=0
check() {
  if [ "$2" = "$3" ]; then
    printf '%s\n' "PASS: $1"
  else
    printf '%s\n' "FAIL: $1: got '$2', expected '$3'"
    fail=1
  fi
}

true > "${RECORD}"
"${work}/build" plain >/dev/null 2>&1 || true
check "the stub hides a mount like pam_namespace does" "$(grep --count visible -- "${RECORD}" || true)" "0"

true > "${RECORD}"
cd -- "${HOME}"
( run_in_build_mount_namespace "${work}/build" "two words" ) || true
check "the build sees its mounts, arguments and folder" \
  "$(cat -- "${RECORD}")" "visible two words"$'\n'"unmounted ${HOME}"

# shellcheck disable=SC2016  ## expands in the build
( run_in_build_mount_namespace bash -c 'sudo -- mount --types tmpfs tmpfs "${HOME}/image"' )
mount --types tmpfs tmpfs "${PRIVATE_TMP}"
true > "${PRIVATE_TMP}/file"
rc=0
sudo -- test -e "${PRIVATE_TMP}/file" || rc="$?"
check "the stub hides the private folder like pam_namespace does" "${rc}" "1"
rc=0
( cd -- "${PRIVATE_TMP}"; run_in_build_mount_namespace test -e "${PWD}/file" ) || rc="$?"
check "the build keeps the private folder" "${rc}" "0"

# shellcheck disable=SC2016  ## expands in the build
check "the build keeps the user name" \
  "$( run_in_build_mount_namespace bash -c 'printf "%s\n" "${USER} ${LOGNAME}"' )" "$(id --user --name) $(id --user --name)"

umount --lazy "${PRIVATE_TMP}"

host_rc=0
mountpoint --quiet -- "${HOME}/image" || host_rc="$?"
check "the host does not see them" "${host_rc}" "32"

rc=0
( run_in_build_mount_namespace bash -c 'exit 7' ) || rc="$?"
check "the exit code is kept" "${rc}" "7"

exit "${fail}"
