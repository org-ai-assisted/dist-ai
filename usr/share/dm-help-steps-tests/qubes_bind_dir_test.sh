#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## derivative-maker help-steps/qubes-bind-dir.bsh: a directory of the root volume
## survives the reboot of a Qubes App Qube. A config without a seeded
## /rw/bind-dirs is skipped by Qubes at boot, so the content is lost.
##
## Drives the real function in a mount and PID namespace of its own: PID 1, which
## the function mounts into, is this test. /run, /rw and /srv are empty tmpfs there.
## Needs root.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

test_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

# shellcheck source=./help_steps_test_lib.bsh
source "${test_dir}/help_steps_test_lib.bsh"

helper="${dm_checkout}/help-steps/qubes-bind-dir.bsh"
prepare="${dm_checkout}/build-steps.d/1200_prepare-build-machine"
[ -r "${helper}" ] || { printf '%s\n' "FATAL: ${helper} not found (set DERIVATIVE_MAKER_DIR)." >&2; exit 1; }

if [ ! "${EUID}" = "0" ]; then
   printf '%s\n' "FATAL: not root; the mounts need it. Run as root (CI does), or in the sandbox VM." >&2
   exit 1
fi

if [ "${1:-}" = "step" ]; then
   ## A build step: a mount namespace of its own, which receives the mounts of PID 1.
   # shellcheck source=../../../../../derivative-maker/help-steps/qubes-bind-dir.bsh
   source "${helper}"
   # shellcheck disable=SC2034  ## read by the function
   SUDO_TO_ROOT=""
   qubes_bind_dir_persist "$2" "$3"
   if [ -n "${4:-}" ]; then
      printf '%s\n' "written after the bind" > "$2/$4"
   fi
   exit 0
fi

if [ ! "${1:-}" = "inner" ]; then
   if [ ! -d /rw ]; then
      # shellcheck disable=SC2317  # reached only via the EXIT trap
      remove_rw() {
         rmdir -- /rw
      }
      trap remove_rw EXIT
      mkdir -- /rw
   fi
   unshare --mount --propagation private --pid --fork --kill-child --mount-proc -- \
      "${BASH}" "${test_dir}/${BASH_SOURCE[0]##*/}" inner
   exit 0
fi

if [ ! "$$" = "1" ]; then
   printf '%s\n' "FATAL: 'inner' mounts over /run, /rw and /srv: only for the namespace made above." >&2
   exit 1
fi

step() {
   unshare --mount --propagation slave -- "${BASH}" "${test_dir}/${BASH_SOURCE[0]##*/}" step "$@"
}

check() {
   local description="$1"
   shift
   if "$@"; then
      pass "${description}"
   else
      fail "${description}"
   fi
}

is_empty() {
   [ -z "$(ls --almost-all -- "$1")" ]
}

not_mounted() {
   ! mountpoint --quiet -- "$1"
}

for directory in /run /rw /srv; do
   mount -t tmpfs tmpfs "${directory}"
done
## '/' stays private, as in an App Qube: a mount of PID 1 does not reach a step
## that runs already.

## Not the real store: that one can be a mount already, which a count would include.
store=/srv/qubes-bind-dir-test
persistent=/rw/bind-dirs/srv/qubes-bind-dir-test
config=/rw/config/qubes-bind-dirs.d/41_test.conf
mkdir -- "${store}"
chown 1:1 -- "${store}"
printf '%s\n' "existing" > "${store}/existing"

step "${store}" 41_test
check "not an App Qube: /rw is untouched" is_empty /rw
check "not an App Qube: nothing is mounted" not_mounted "${store}"

mkdir -- /run/qubes
touch -- /run/qubes/persistent-rw-only

step /home/user/store 41_test
check "a directory below /home needs no bind" is_empty /rw

step "${store}" 41_test new
check "App Qube: bound in the namespace of PID 1" mountpoint --quiet -- "${store}"
check "App Qube: existing content is kept" test -f "${persistent}/existing"
check "App Qube: what the same build step writes is persistent" test -f "${persistent}/new"
check "App Qube: the owner is kept" test "$(stat --format='%u:%g' -- "${persistent}")" = "1:1"

step "${store}" 41_test
check "a second build does not mount again" \
   test "$(findmnt --noheadings --list --output TARGET | grep --count --line-regexp --fixed-strings -- "${store}")" = "1"

## /rw is full during the first copy, and has room at the next build.
large=/srv/large/store
mkdir --parents -- "${large}"
head --bytes=1M /dev/zero > "${large}/content"
## With the source given, mount does not add the options of /rw from /etc/fstab.
mount -t tmpfs -o remount,size=128k tmpfs /rw
if step "${large}" 43_test; then
   fail "a failed copy is an error"
else
   pass "a failed copy is an error"
fi
check "a failed copy leaves no directory that Qubes would bind" test ! -e "/rw/bind-dirs${large}"
check "a failed copy leaves no config" test ! -e /rw/config/qubes-bind-dirs.d/43_test.conf
mount -t tmpfs -o remount,size=16m tmpfs /rw
step "${large}" 43_test
check "the next build copies all content" test "$(stat --format='%s' -- "/rw/bind-dirs${large}/content")" = "1048576"
check "the next build leaves no partial copy" test -z "$(find /rw -name '*.partial')"
umount -- "${large}"

## A directory to keep can have any name, also that of a partial copy of another one.
mkdir -- /srv/name /srv/name.partial
step /srv/name.partial 44_test kept
step /srv/name 45_test
check "a directory named like a partial copy is kept" test -f /rw/bind-dirs/srv/name.partial/kept
umount -- /srv/name /srv/name.partial

## Two builds started together: the second one waits for the first one.
mkdir -- /srv/turns
exec {lock_fd}</rw
flock "${lock_fd}"
step /srv/turns 46_test {lock_fd}<&- &
step_pid="$!"
sleep 2
check "a build waits while another one sets up its bind" test ! -e /rw/bind-dirs/srv/turns
exec {lock_fd}<&-
wait "${step_pid}"
check "the build goes on after the other one" test -d /rw/bind-dirs/srv/turns
umount -- /srv/turns

config_suffix() (
   # shellcheck source=../../../../../derivative-maker/help-steps/qubes-bind-dir.bsh
   source "${helper}"
   qubes_bind_dir_config_suffix "$1"
)
check "the config of the default repo folder has a readable name" \
   test "$(config_suffix /srv/derivative-maker)" = "_srv_derivative-maker"
check "each directory has a config of its own" \
   test "$(printf '%s\n' "$(config_suffix /a_b/c)" "$(config_suffix /a/b_c)" "$(config_suffix /a/b%5Fc)" | sort --unique | wc --lines)" = "3"

mount --make-rshared /
shared=/srv/shared
mkdir -- "${shared}"
step "${shared}" 42_test new
check "'/' is shared: what the same build step writes is persistent" test -f "/rw/bind-dirs${shared}/new"
check "'/' is shared: mounted once" \
   test "$(findmnt --noheadings --list --output TARGET | grep --count --line-regexp --fixed-strings -- "${shared}")" = "1"
umount -- "${shared}"

## Reboot: the root volume is reset, Qubes reads the config.
umount -- "${store}"
mount -t tmpfs tmpfs /srv
check "after a reboot: the config names the directory" \
   test "$(cat -- "${config}")" = "binds+=( '${store}' )"
check "after a reboot: Qubes finds the content to bind" test -f "${persistent}/new"

check "1200 persists the local apt repo stores of all users with one bind" \
   grep --quiet --line-regexp --fixed-strings '         persistent_directory="/srv/derivative-maker"' "${prepare}"
check "1200 persists the local apt repo store" \
   grep --quiet --extended-regexp '^ +qubes_bind_dir_persist "\$\{persistent_directory\}"' "${prepare}"
check "1200 mounts in the namespace of its caller, so that the next steps see it" \
   grep --quiet --line-regexp --fixed-strings 'dist_build_keep_mount_namespace="true"' "${prepare}"
check "1200 persists the approx cache" \
   grep --quiet --extended-regexp '^ +qubes_bind_dir_persist /var/cache/approx-derivative-maker ' "${prepare}"

if [ "${test_failures}" -ne 0 ]; then
   printf '%s\n' "FAILED: ${test_failures} assertion(s)." >&2
   exit 1
fi
printf '%s\n' "OK: qubes_bind_dir_persist."
