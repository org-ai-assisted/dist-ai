#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## The build must see what it mounts through sudo, although pam_namespace gives
## every sudo a mount namespace of its own. The host must not see it.
## Drives the real function in a user namespace, with a sudo that does what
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
  rc=0
  unshare --user --map-root-user --mount --propagation shared -- \
    bash -- "${BASH_SOURCE[0]}" in-namespace || rc="$?"
  exit "${rc}"
fi

work="$(mktemp --directory)"
# shellcheck disable=SC2317  ## runs via the EXIT trap
cleanup() { safe-rm --recursive --force -- "${work}"; }
trap cleanup EXIT

export HOME="${work}/home"
export RECORD="${work}/record"
mkdir --parents -- "${HOME}/image" "${work}/bin"

# shellcheck disable=SC2016  ## expands when the stub runs
printf '%s\n' '#!/bin/bash' \
  'while [[ "$1" = --* ]]; do shift; done' \
  'propagation=unchanged' \
  '[[ "$(findmnt --noheadings --output PROPAGATION --mountpoint / | tail --lines=1)" = *shared* ]] && propagation=slave' \
  'exec unshare --mount --propagation "${propagation}" -- "$@"' > "${work}/bin/sudo"
## One mapped user: nothing to switch to.
# shellcheck disable=SC2016
printf '%s\n' '#!/bin/bash' 'while [[ "$1" = --* ]]; do shift; done' 'exec "$@"' > "${work}/bin/setpriv"
# shellcheck disable=SC2016
printf '%s\n' '#!/bin/bash' \
  'sudo -- mount --types tmpfs tmpfs "${HOME}/image"' \
  'mountpoint --quiet "${HOME}/image" && printf "%s\n" "visible $*" >> "${RECORD}"' \
  'sudo -- umount "${HOME}/image"' \
  'mountpoint --quiet "${HOME}/image" || printf "%s\n" "unmounted ${PWD}" >> "${RECORD}"' > "${work}/build"
chmod +x -- "${work}/bin/sudo" "${work}/bin/setpriv" "${work}/build"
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
host_rc=0
mountpoint --quiet -- "${HOME}/image" || host_rc="$?"
check "the host does not see them" "${host_rc}" "32"

rc=0
( run_in_build_mount_namespace bash -c 'exit 7' ) || rc="$?"
check "the exit code is kept" "${rc}" "7"

exit "${fail}"
