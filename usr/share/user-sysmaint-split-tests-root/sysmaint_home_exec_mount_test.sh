#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Runs the real sysmaint-home-remount-exec hook on real mounts, in a private mount
## namespace with a noexec /home. mount(8) keeps 'noexec' on a remount unless told
## 'exec', and still exits 0, so only the resulting mount tells whether it worked.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

repo="${USER_SYSMAINT_SPLIT_REPO:?set USER_SYSMAINT_SPLIT_REPO to a user-sysmaint-split checkout}"
helper="${repo}/usr/libexec/user-sysmaint-split/sysmaint-home-remount-exec"
[ -r "${helper}" ] || { printf '%s\n' "FATAL: missing: ${helper}" >&2; exit 1; }

if [ "${1:-}" != '--in-namespace' ]; then
  rc=0
  unshare --mount -- bash -- "$0" --in-namespace || rc=$?
  exit "${rc}"
fi

failed=0
check() {
  local description
  description="$1"
  shift
  if "$@"; then
    printf '%s\n' "PASS: ${description}"
  else
    printf '%s\n' "FAIL: ${description}" >&2
    failed=1
  fi
}

# shellcheck disable=SC2317
runs() {
  "$1" >/dev/null 2>&1
}
# shellcheck disable=SC2317
runs_not() {
  ! runs "$1"
}
# shellcheck disable=SC2317
has_option() {
  ## Without '+', findmnt reads the 'no' of 'nosuid' as a negation.
  findmnt --mountpoint "$1" --options "+$2" >/dev/null
}

## The repository may be below /home, which the next mount hides.
helper_copy="$(mktemp --tmpdir=/var/tmp sysmaint-home-exec.XXXXXX)"
# shellcheck disable=SC2317
cleanup() {
  safe-rm --force -- "${helper_copy}"
}
trap cleanup EXIT
cp -- "${helper}" "${helper_copy}"

mount -t tmpfs -o nosuid,nodev,noexec tmpfs /home
mkdir -- /home/sysmaint /home/user
printf '%s\n' '#!/bin/sh' 'exit 0' | tee -- /home/user/program > /home/sysmaint/program
chmod -- +x /home/user/program /home/sysmaint/program
check 'noexec is in effect before the hook' runs_not /home/sysmaint/program

PAM_USER=sysmaint PAM_TYPE=open_session bash -- "${helper_copy}"

check 'sysmaint can execute from its home' runs /home/sysmaint/program
check 'nosuid is kept' has_option /home/sysmaint nosuid
check 'nodev is kept' has_option /home/sysmaint nodev
check 'another home stays noexec' runs_not /home/user/program
exit "${failed}"
