#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## start-wlgreet-with-labwc: the seat must have had a pointer before wlgreet
## starts, else the login screen crashes on a machine without a mouse. With a
## mouse, no virtual pointer is created.
## Runs the real script with stub programs. No root, no network, no session.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

[ -v DESKTOP_CONFIG_DIST_REPO ] || DESKTOP_CONFIG_DIST_REPO=""

subject="${DESKTOP_CONFIG_DIST_REPO}/usr/libexec/desktop-config-dist/start-wlgreet-with-labwc"

work_dir="$(mktemp --directory)"
## invoked indirectly via 'trap ... EXIT'
# shellcheck disable=SC2317
cleanup() {
  safe-rm --recursive --force -- "${work_dir}"
}
trap cleanup EXIT

call_log="${work_dir}/calls"
export call_log
device_file="${work_dir}/devices"
export device_file
for name in wlrctl wlgreet labwc; do
  # shellcheck disable=SC2016  # stub body: expanded when the stub runs
  printf '%s\n' '#!/bin/bash' 'printf "%s\n" "${0##*/} $*" >> "${call_log}"' \
    'exit "${STUB_RC:-0}"' > "${work_dir}/${name}"
  chmod +x -- "${work_dir}/${name}"
done
# shellcheck disable=SC2016  # stub body: expanded when the stub runs
printf '%s\n' '#!/bin/bash' 'cat -- "${device_file}"' \
  'exit "${STUB_UDEVADM_RC}"' > "${work_dir}/udevadm"
chmod +x -- "${work_dir}/udevadm"
## The script names wlgreet by absolute path.
sed "s|/usr/sbin/wlgreet|${work_dir}/wlgreet|" -- "${subject}" > "${work_dir}/subject"

failed=0
## $1: case name, $2: yes|no (virtual pointer wanted), $3: udevadm output,
## $4: udevadm exit code
check() {
  local name="$1" pointer="$2" devices="$3" udevadm_rc="$4"
  local want got stub_rc
  printf '%s\n' "${devices}" > "${device_file}"
  want=$'wlgreet \nlabwc --exit'
  if [ "${pointer}" = 'yes' ]; then
    want="wlrctl pointer move 0 0"$'\n'"${want}"
  fi
  for stub_rc in 0 1; do
    true > "${call_log}"
    STUB_RC="${stub_rc}" STUB_UDEVADM_RC="${udevadm_rc}" \
      PATH="${work_dir}:${PATH}" bash "${work_dir}/subject" || true
    got="$(cat -- "${call_log}")"
    if [ "${got}" = "${want}" ]; then
      printf '%s\n' "PASS: ${name} (programs exit ${stub_rc})"
    else
      printf '%s\n' "FAIL: ${name} (programs exit ${stub_rc}): want '${want}', got '${got}'" >&2
      failed=1
    fi
  done
}

keyboard=$'E: ID_INPUT=1\nE: ID_INPUT_KEY=1\nE: ID_INPUT_KEYBOARD=1'
## Longer than a pipe buffer, with the mouse first.
filler="$(printf '%s\n' {1..20000})"
check 'keyboard only' yes "${keyboard}" 0
check 'touchscreen is not a pointer' yes "${keyboard}"$'\nE: ID_INPUT_TOUCHSCREEN=1' 0
check 'property is not set' yes "${keyboard}"$'\nE: ID_INPUT_MOUSE=0' 0
check 'no device list' yes '' 1
check 'mouse' no "${keyboard}"$'\nE: ID_INPUT_MOUSE=1' 0
check 'touchpad' no "${keyboard}"$'\nE: ID_INPUT_TOUCHPAD=1' 0
check 'pointing stick' no "${keyboard}"$'\nE: ID_INPUT_POINTINGSTICK=1' 0
check 'mouse in a long device list' no $'E: ID_INPUT_MOUSE=1\n'"${filler}" 0
exit "${failed}"
