#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## start-wlgreet-with-labwc: the seat must have had a pointer before wlgreet
## starts, else the login screen crashes on a machine without a mouse.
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
for name in wlrctl wlgreet labwc; do
  # shellcheck disable=SC2016  # stub body: expanded when the stub runs
  printf '%s\n' '#!/bin/bash' 'printf "%s\n" "${0##*/} $*" >> "${call_log}"' \
    'exit "${STUB_RC:-0}"' > "${work_dir}/${name}"
  chmod +x -- "${work_dir}/${name}"
done
## The script names wlgreet by absolute path.
sed "s|/usr/sbin/wlgreet|${work_dir}/wlgreet|" -- "${subject}" > "${work_dir}/subject"

want=$'wlrctl pointer move 0 0\nwlgreet \nlabwc --exit'
failed=0
for stub_rc in 0 1; do
  true > "${call_log}"
  STUB_RC="${stub_rc}" PATH="${work_dir}:${PATH}" bash "${work_dir}/subject" || true
  got="$(cat -- "${call_log}")"
  if [ "${got}" = "${want}" ]; then
    printf '%s\n' "PASS: pointer, then greeter, then compositor exit (programs exit ${stub_rc})"
  else
    printf '%s\n' "FAIL: programs exit ${stub_rc}: want '${want}', got '${got}'" >&2
    failed=1
  fi
done
exit "${failed}"
