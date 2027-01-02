#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## lock-screen: an unset or unknown XDG_SESSION_TYPE must reach the script's
## own error MESSAGE, not abort before it.
##
## THE BUG, and why the assertion is worded the way it is: lock-screen runs
## under nounset, and the FIRST attempt at this fix defaulted only the 'case'
## while leaving the '*' arm's message interpolating ${XDG_SESSION_TYPE} bare.
## The script therefore still aborted on exactly the path the fix was for. So
## these cases assert the MESSAGE is produced -- not merely that the case
## statement was reached, which the broken fix would also have satisfied.
##
## Only the session-type dispatch is driven: the real script goes on to exec a
## screen locker, which is not under test. The two lockers are stubbed so the
## dispatch arms are observable.
##
## No root, no network, no session.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

[ -n "${TMP:-}" ] || TMP=/tmp
[ -v LOCK_SCREEN_REPO ] || LOCK_SCREEN_REPO=""

if [ -n "${LOCK_SCREEN_REPO}" ]; then
   subject="${LOCK_SCREEN_REPO}/usr/bin/lock-screen"
   export PATH="${LOCK_SCREEN_REPO}/usr/bin:${PATH}"
   export PYTHONPATH="${LOCK_SCREEN_REPO}/usr/lib/python3/dist-packages${PYTHONPATH:+:${PYTHONPATH}}"
else
   subject='/usr/bin/lock-screen'
fi

if [ ! -r "${subject}" ]; then
   printf '%s\n' "FATAL: lock-screen not found at '${subject}'" >&2
   printf '%s\n' "set LOCK_SCREEN_REPO to a helper-scripts checkout, or install the package" >&2
   exit 1
fi

work_dir="$(mktemp --directory -- "${TMP}/lock-screen-test.XXXXXX")"

test_cleanup_handler() {
   safe-rm --recursive --force -- "${work_dir}"
}

trap test_cleanup_handler EXIT

pass_count=0
fail_count=0
export XDG_RUNTIME_DIR="${work_dir}"

## SC2016: the driver body is LITERAL code written into a file.
## SC2086: env_spec is a pre-split assignment list, deliberately unquoted.
# shellcheck disable=SC2016,SC2086
run_dispatch() {
   local env_spec base bin tool real

   env_spec="$1"
   ## Two calls can run at the same time.
   base="$(mktemp --directory -- "${work_dir}/case.XXXXXX")"
   bin="${base}/bin"
   mkdir --parents -- "${bin}"

   ## The case body calls REAL binaries and reads ${title}, which the full
   ## script sets earlier. Stubbing invented function names instead tested
   ## nothing.
   printf '%s\n' '#!/bin/bash' 'printf "%s\n" "LOCKED x11"' >"${bin}/xscreensaver-command"
   printf '%s\n' '#!/bin/bash' 'printf "%s\n" "LOCKED wayland <b>"' \
      '[ -z "${SWAYLOCK_STARTED:-}" ] || touch -- "${SWAYLOCK_STARTED}"' \
      '[ -z "${SWAYLOCK_WAIT_FOR:-}" ] || until [ -e "${SWAYLOCK_WAIT_FOR}" ]; do sleep 0.1; done' \
      'sleep "${SWAYLOCK_SECONDS:-0}"' 'exit "${SWAYLOCK_RC:-0}"' >"${bin}/swaylock"
   chmod 0755 -- "${bin}/xscreensaver-command" "${bin}/swaylock"
   for tool in id bash sh printf grep sed cat timeout env flock sleep touch sanitize-string; do
      real="$(type -P "${tool}" || true)"
      if [ -n "${real}" ]; then
         ln --symbolic --force -- "$(realpath -- "${real}")" "${bin}/${tool}"
      fi
   done

   {
      printf '%s\n' '#!/bin/bash'
      printf '%s\n' 'set -o errexit' 'set -o nounset' 'set -o pipefail'
      printf '%s\n' 'title="Lock Screen"'
      printf '%s\n' 'lock_failure_warn() { printf "%s\n" "WARN: $4"; }'
      printf '%s\n' 'error_exit() { printf "%s\n" "ERROR_EXIT $1"; exit "$1"; }'
      sed -n '/^XDG_SESSION_TYPE=\|^case "[$]{\?XDG_SESSION_TYPE}\?" in$/,/^esac$/p' "${subject}"
      printf '%s\n' 'printf "%s\n" "REACHED_END"'
   } >"${base}/driver"

   ## An empty extraction is the silent killer here: the driver still runs,
   ## still prints REACHED_END, and every case reads as a pass.
   if ! grep --fixed-strings -- 'esac' "${base}/driver" >/dev/null; then
      printf '%s' 'EXTRACTION_EMPTY'
      return 0
   fi

   ( env --unset=SWAYLOCK_RC --unset=SWAYLOCK_SECONDS --unset=SWAYLOCK_STARTED --unset=SWAYLOCK_WAIT_FOR --unset=WAYLAND_DISPLAY ${env_spec} PATH="${bin}" timeout 20 bash "${base}/driver" 2>&1 ) || printf '%s\n' "EXIT CODE $?"
}

## check <description> <must-contain> <env spec>
check() {
   local description must_contain output verdict

   description="$1"
   must_contain="$2"
   output="$(run_dispatch "$3")"

   verdict=PASS
   if printf '%s\n' "${output}" | grep --fixed-strings -- 'EXTRACTION_EMPTY' >/dev/null; then
      verdict=FAIL
      printf '%s\n' "FAIL: ${description}: the dispatch block extracted EMPTY; this test would pass vacuously"
   elif printf '%s\n' "${output}" | grep --fixed-strings -- 'unbound variable' >/dev/null; then
      verdict=FAIL
      printf '%s\n' "FAIL: ${description}: nounset abort -- this is the bug"
   elif ! printf '%s\n' "${output}" | grep --fixed-strings -- "${must_contain}" >/dev/null; then
      verdict=FAIL
      printf '%s\n' "FAIL: ${description}: expected '${must_contain}'"
   fi

   if [ "${verdict}" = PASS ]; then
      pass_count=$(( pass_count + 1 ))
      printf '%s\n' "PASS: ${description}"
   else
      fail_count=$(( fail_count + 1 ))
      printf '%s\n' "  output: $(printf '%s' "${output}" | tr '\n' '|' | head -c 200)"
   fi
}

## The path the fix was for: the MESSAGE, not merely the case statement.
check 'an UNSET XDG_SESSION_TYPE reaches the error message' 'must be set to' \
   '--unset=XDG_SESSION_TYPE'
check 'an unknown value reaches the error message' 'must be set to' \
   'XDG_SESSION_TYPE=weird'
## The working arms, so the fix cannot be bought by erroring on everything.
check 'x11 still dispatches to its locker' 'LOCKED x11' 'XDG_SESSION_TYPE=x11'
check 'wayland still reaches the end' 'REACHED_END' 'XDG_SESSION_TYPE=wayland'

## A failure to lock must be reported. Exit code 2 means "already locked" only if
## another call holds the lock of this display; otherwise the compositor refused.
check 'a refused lock is reported' "exited with code '2'" 'XDG_SESSION_TYPE=wayland SWAYLOCK_RC=2'
check 'a swaylock failure is reported' "exited with code '1'" 'XDG_SESSION_TYPE=wayland SWAYLOCK_RC=1'
check 'swaylock output adds no markup' 'LOCKED wayland' 'XDG_SESSION_TYPE=wayland SWAYLOCK_RC=1'
if [[ "$(run_dispatch 'XDG_SESSION_TYPE=wayland SWAYLOCK_RC=1')" = *'<b>'* ]]; then
   fail_count=$(( fail_count + 1 ))
   printf '%s\n' 'FAIL: swaylock output adds markup'
fi
check 'a refused lock is reported if no other call runs' "exited with code '2'" \
   'XDG_SESSION_TYPE=wayland WAYLAND_DISPLAY=wayland-a SWAYLOCK_RC=2'
ln --symbolic -- /dev/full "${work_dir}/lock-screen-wayland-full.lock"
check 'a refused lock is reported if the file system is full' "exited with code '2'" \
   'XDG_SESSION_TYPE=wayland WAYLAND_DISPLAY=wayland-full SWAYLOCK_RC=2'
exec {held_fd}>"${work_dir}/lock-screen-wayland-a.lock"
flock --nonblock "${held_fd}"
check 'a missing lock file folder does not prevent locking' "exited with code '1'" \
   'XDG_SESSION_TYPE=wayland WAYLAND_DISPLAY=wayland-a XDG_RUNTIME_DIR=/nonexistent SWAYLOCK_RC=1'
check 'a lock on another display does not count' "exited with code '2'" \
   'XDG_SESSION_TYPE=wayland WAYLAND_DISPLAY=wayland-b SWAYLOCK_RC=2'
output="$(run_dispatch 'XDG_SESSION_TYPE=wayland WAYLAND_DISPLAY=wayland-a SWAYLOCK_RC=2')"
exec {held_fd}>&-
## Ends $2 seconds after swaylock of the second call has started, so the two
## always overlap. swaylock only starts once the call has the lock.
first_call() {
   safe-rm --force -- "${work_dir}/first" "${work_dir}/second"
   run_dispatch "XDG_SESSION_TYPE=wayland WAYLAND_DISPLAY=wayland-a SWAYLOCK_RC=$1 SWAYLOCK_SECONDS=$2 SWAYLOCK_STARTED=${work_dir}/first SWAYLOCK_WAIT_FOR=${work_dir}/second" >/dev/null &
   for (( try = 0; try < 200; try++ )); do
      if [ -e "${work_dir}/first" ]; then
         return 0
      fi
      sleep 0.1
   done
   printf '%s\n' 'FAIL: swaylock of the first call did not start' >&2
   exit 1
}
second_call="XDG_SESSION_TYPE=wayland WAYLAND_DISPLAY=wayland-a SWAYLOCK_RC=2 SWAYLOCK_STARTED=${work_dir}/second"
first_call 2 0
check 'two refused locks are both reported' "exited with code '2'" \
   "${second_call} SWAYLOCK_SECONDS=2"
wait
first_call 2 1
check 'a refused lock is reported if the other call is refused later' "exited with code '2'" \
   "${second_call}"
wait
## Also shows that the result of the earlier call is forgotten.
first_call 0 1
output="${output}$(run_dispatch "${second_call}")"
wait
if [ -z "${output}" ]; then
   pass_count=$(( pass_count + 1 ))
   printf '%s\n' 'PASS: an already locked screen is a quiet success, also if unlocked soon'
else
   fail_count=$(( fail_count + 1 ))
   printf '%s\n' "FAIL: an already locked screen is a quiet success: ${output}"
fi

printf '%s\n' ""
printf '%s\n' "${pass_count} pass, ${fail_count} fail"
[ "${fail_count}" -eq 0 ]
