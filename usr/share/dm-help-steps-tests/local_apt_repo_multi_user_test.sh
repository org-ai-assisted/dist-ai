#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## derivative-maker: two users of one system build, each with an own local APT
## repository below /srv/derivative-maker. Neither can write or replace the repo of
## the other. Drives the real local_apt_repo_store_ensure in a mount namespace of
## its own, where /srv is an empty tmpfs. Needs root.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C
umask 0022

test_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

# shellcheck source=./help_steps_test_lib.bsh
source "${test_dir}/help_steps_test_lib.bsh"

if [ ! "${EUID}" = "0" ]; then
  printf '%s\n' "FATAL: not root; the ownership checks need it. Run as root (CI does), or in the sandbox VM." >&2
  exit 1
fi

if [ ! "${1:-}" = "inner" ]; then
  unshare --mount --propagation private -- "${BASH}" "${test_dir}/${BASH_SOURCE[0]##*/}" inner
  exit 0
fi
if [ "$(readlink -- /proc/self/ns/mnt)" = "$(readlink -- /proc/1/ns/mnt)" ]; then
  printf '%s\n' "FATAL: 'inner' mounts over /srv: only for the namespace made above." >&2
  exit 1
fi
mount -t tmpfs tmpfs /srv

error() {
  printf '%s\n' "error: $*" >&2
  exit 1
}
# shellcheck source=../../../../../derivative-maker/help-steps/local-apt-repo-store.bsh
source "${dm_checkout}/help-steps/local-apt-repo-store.bsh"

check() {
  local description="$1"
  shift
  if "$@"; then
    pass "${description}"
  else
    fail "${description}"
  fi
}

refused() {
  ! "$@" 2>/dev/null
}

as_user() {
  setpriv --reuid="$1" --regid="$(id --group "$1")" --clear-groups -- "${@:2}"
}

## build USER [SLOT]: the store that a build of USER sets up.
build() {
  user_name="$1"
  local_apt_repository_base="/srv/derivative-maker/${user_name}${2:+/$2}"
  # shellcheck disable=SC2034  ## read by the function
  SUDO_TO_ROOT=""
  local_apt_repo_store_ensure
}

parent=/srv/derivative-maker
## As left by a build with the parent as its store.
install --directory --owner=daemon --group=daemon -- "${parent}"

build daemon slot
build daemon
build games
build daemon

check "the parent belongs to root" test "$(stat --format='%U:%G %a' -- "${parent}")" = "root:root 755"
for user in daemon games; do
  check "${user} owns its store" test "$(stat --format='%U %a' -- "${parent}/${user}")" = "${user} 755"
  check "${user} can write its store" as_user "${user}" mkdir -- "${parent}/${user}/aptrepo_local"
done
check "daemon owns its --build-slot store" test "$(stat --format='%U %a' -- "${parent}/daemon/slot")" = "daemon 755"
check "daemon cannot write the store of games" refused as_user daemon touch -- "${parent}/games/file"
check "daemon cannot replace the store of games" refused as_user daemon mv -- "${parent}/games" "${parent}/moved"
check "_apt can read the store of games" as_user _apt ls -- "${parent}/games/aptrepo_local"

# shellcheck disable=SC2016  ## literal source text
check "the default folder is per user, then per slot" grep --quiet --fixed-strings \
  '"/srv/derivative-maker/${user_name}${dist_build_slot:+/${dist_build_slot}}"' "${dm_checkout}/variables.d/05_load-config.bsh"

## create-local-apt-repo opens a repo for all users, also one of another user, who can write to it.
repo="${parent}/games/aptrepo_local/kicksecure"
as_user games mkdir --parents -- "${repo}/dists/local"
as_user games touch -- "${repo}/dists/local/Release"
as_user games chmod --recursive o= -- "${parent}/games/aptrepo_local"
mkdir --mode=0700 -- /srv/secret
( cd -- /srv/secret && local_apt_repo_store_make_readable "${repo}" )
check "_apt can read a repo made with a umask of 027" as_user _apt cat -- "${repo}/dists/local/Release"
as_user games ln --symbolic -- /srv/secret "${parent}/games/aptrepo_local/whonix"
( local_apt_repo_store_make_readable "${parent}/games/aptrepo_local/whonix" ) 2>/dev/null || true
check "a symlink in a store cannot open a folder of root" test "$(stat --format=%a -- /srv/secret)" = "700"
mkdir --mode=0700 -- /srv/secret/kicksecure /srv/secret/aptrepo_local /srv/secret/aptrepo_local/kicksecure
as_user daemon ln --symbolic -- /srv/secret "${parent}/daemon/slot/aptrepo_local"
( local_apt_repo_store_make_readable "${parent}/daemon/slot/aptrepo_local/kicksecure" ) 2>/dev/null || true
check "aptrepo_local as a symlink cannot open a folder of root" \
  test "$(stat --format=%a -- /srv/secret /srv/secret/kicksecure | sort --unique)" = "700"
as_user daemon ln --symbolic -- /srv/secret "${parent}/daemon/link"
( local_apt_repo_store_make_readable "${parent}/daemon/link/aptrepo_local/kicksecure" ) 2>/dev/null || true
check "a store as a symlink cannot open a folder of root" \
  test "$(stat --format=%a -- /srv/secret/aptrepo_local /srv/secret/aptrepo_local/kicksecure | sort --unique)" = "700"
# shellcheck disable=SC2016  ## literal source text
check "create-local-apt-repo opens the repo with this function" grep --quiet --fixed-strings \
  'local_apt_repo_store_make_readable "${dist_apt_repository_folder}"' "${dm_checkout}/help-steps/create-local-apt-repo"

if [ "${test_failures}" -ne 0 ]; then
  printf '%s\n' "FAILED: ${test_failures} assertion(s)." >&2
  exit 1
fi
printf '%s\n' "OK: one local APT repository per user."
