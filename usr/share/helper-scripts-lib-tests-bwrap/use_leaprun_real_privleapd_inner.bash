#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Namespace side of use_leaprun_real_privleapd_test.sh, never run directly.
## Prints use_leaprun.sh's verdict. Writes what privleapd logged for the probe to
## the file $1, apart from anything use_leaprun.sh prints.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

[ -v HELPER_SCRIPTS_REPO ] || HELPER_SCRIPTS_REPO=""
[ -v PRIVLEAP_REPO ] || PRIVLEAP_REPO=""
probe_log="$1"

privleapd_pid=''
stop_privleapd() {
  [ -n "${privleapd_pid}" ] && kill "${privleapd_pid}" 2>/dev/null
  return 0
}
trap stop_privleapd EXIT

if [ -n "${PRIVLEAP_REPO}" ]; then
  export PYTHONPATH="${PRIVLEAP_REPO}/usr/lib/python3/dist-packages"
  export PATH="${PRIVLEAP_REPO}/usr/bin:${PATH}"
fi

mkdir --parents -- /etc/privleap/conf.d
cat -- /mnt/helper-scripts.conf > /etc/privleap/conf.d/helper-scripts.conf
printf '%s\n' '[persistent-users]' 'User=0' > /etc/privleap/conf.d/root.conf
chmod 0755 /etc/privleap/conf.d
chmod 0644 /etc/privleap/conf.d/helper-scripts.conf /etc/privleap/conf.d/root.conf

log='/run/privleapd.log'
"${PRIVLEAP_REPO}/usr/bin/privleapd" > "${log}" 2>&1 &
privleapd_pid="$!"

waited=0
while [ ! -S /run/privleapd/comm/0 ]; do
  sleep 0.1
  waited=$(( waited + 1 ))
  if [ "${waited}" -ge 100 ]; then
    printf '%s\n' "FATAL: privleapd did not create the comm socket" >&2
    cat -- "${log}" >&2
    exit 1
  fi
done

## Only what the probe itself causes is under test, not daemon startup.
startup_size="$(stat --format='%s' -- "${log}")"

use_leaprun=''
# shellcheck disable=SC1091
source "${HELPER_SCRIPTS_REPO}/usr/libexec/helper-scripts/use_leaprun.sh"
printf '%s\n' "use_leaprun=${use_leaprun:-empty}"

## privleapd logs a dropped client from its own thread, after the client exited.
sleep 1
if ! kill -0 "${privleapd_pid}"; then
  printf '%s\n' "FATAL: privleapd died; full log:" >&2
  cat -- "${log}" >&2
  exit 1
fi
tail --bytes="+$(( startup_size + 1 ))" -- "${log}" > "${probe_log}"
