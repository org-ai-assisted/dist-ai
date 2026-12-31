#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## The 'Tor Data' shortcut must open the file manager as root under Wayland.
## lxqt-sudo drops XDG_RUNTIME_DIR, so root cannot find the compositor, and
## pcmanfm-qt exits without a window if there is no D-Bus session.
##
## Runs the real script. The programs that need root or a display are
## stand-ins that record how they are called. No root, no network.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

[ -v ANON_GW_ANONYMIZER_CONFIG_REPO ] || ANON_GW_ANONYMIZER_CONFIG_REPO=""

subject="${ANON_GW_ANONYMIZER_CONFIG_REPO}/usr/libexec/gateway-shortcuts/tordata"
if [ ! -r "${subject}" ]; then
  printf '%s\n' "FATAL: '${subject}' not found -- set ANON_GW_ANONYMIZER_CONFIG_REPO to a checkout" >&2
  exit 1
fi

work_dir="$(mktemp --directory)"
# shellcheck disable=SC2317  # reached only via the EXIT trap
cleanup() {
  safe-rm --recursive --force -- "${work_dir}"
}
trap cleanup EXIT

export CALL_LOG="${work_dir}/calls"
mkdir -- "${work_dir}/bin"
for name in sudo gsudo-wl lxqt-sudo; do
  cat > "${work_dir}/bin/${name}" <<'STANDIN'
#!/bin/bash
printf '<%s>' "$(basename -- "$0")" "$@" >> "${CALL_LOG}"
STANDIN
  chmod +x -- "${work_dir}/bin/${name}"
done
export PATH="${work_dir}/bin:${PATH}"

fail=0

check_call() {
  local description expected actual
  description="$1"
  expected="$2"
  shift 2
  true > "${CALL_LOG}"
  env "$@" "${subject}" >/dev/null 2>&1 || true
  actual="$(cat -- "${CALL_LOG}")"
  if [ "${actual}" = "${expected}" ]; then
    printf '%s\n' "PASS: ${description}"
  else
    printf '%s\n' "FAIL: ${description} (got '${actual}', expected '${expected}')"
    fail=1
  fi
}

open_command='<env><XDG_CURRENT_DESKTOP=X-Generic><xdg-open></var/lib/tor>'
check_call "Wayland: gsudo-wl with a D-Bus session" \
  "<gsudo-wl><dbus-run-session><-->${open_command}" WAYLAND_DISPLAY=wayland-0
check_call "no Wayland: lxqt-sudo" \
  "<lxqt-sudo>${open_command}" --unset=WAYLAND_DISPLAY

exit "${fail}"
