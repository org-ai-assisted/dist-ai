#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## gsudo-wl and gsudo-x set LC_ALL=C for themselves. It must not reach the
## application, which would then ignore the language of the user.
##
## Runs both real tools as uid 0 of an unprivileged bwrap namespace with an
## empty /run. The compositor, the mounts and xhost are stand-ins. No root, no
## network.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

script_dir="$(dirname -- "$(readlink --canonicalize -- "$0")")"
# shellcheck source=./bwrap_capability.bash
source "${script_dir}/bwrap_capability.bash"

[ -v HELPER_SCRIPTS_REPO ] || HELPER_SCRIPTS_REPO=""

for name in gsudo-wl gsudo-x; do
  if [ ! -r "${HELPER_SCRIPTS_REPO}/usr/bin/${name}" ]; then
    printf '%s\n' "FATAL: '${HELPER_SCRIPTS_REPO}/usr/bin/${name}' not found -- set HELPER_SCRIPTS_REPO to a checkout" >&2
    exit 1
  fi
done

bwrap_require

work_dir="$(mktemp --directory)"
# shellcheck disable=SC2317  # reached only via the EXIT trap
cleanup() {
  safe-rm --recursive --force -- "${work_dir}"
}
trap cleanup EXIT

cat > "${work_dir}/stand-ins.bsh" <<'STANDINS'
/usr/libexec/helper-scripts/find_wl_compositor() {
  printf '%s\n' "/run/user/1000/wayland-0"
}
mount() {
  true
}
mountpoint() {
  true
}
umount() {
  true
}
sudo() {
  true
}
STANDINS

fail=0

check() {
  local description actual expected
  description="$1"
  actual="$2"
  expected="$3"
  if [ "${actual}" = "${expected}" ]; then
    printf '%s\n' "PASS: ${description}"
  else
    printf '%s\n' "FAIL: ${description} (got '${actual}', expected '${expected}')"
    fail=1
  fi
}

for name in gsudo-wl gsudo-x; do
  bwrap --unshare-user --uid 0 --gid 0 --bind / / --dev /dev --proc /proc --tmpfs /run \
    --setenv BASH_ENV "${work_dir}/stand-ins.bsh" --setenv HELPER_SCRIPTS_PATH "${HELPER_SCRIPTS_REPO}" \
    --setenv LANG de_DE.UTF-8 --setenv DISPLAY :0 --setenv SUDO_USER user --unsetenv LC_ALL \
    bash "${HELPER_SCRIPTS_REPO}/usr/bin/${name}" env > "${work_dir}/env" 2> "${work_dir}/err" \
    || { printf '%s\n' "${name} failed:"; cat -- "${work_dir}/err"; }
  check "${name}: the application gets the language of the user" \
    "$(grep '^LANG=' -- "${work_dir}/env" || true)" "LANG=de_DE.UTF-8"
  check "${name}: the application does not get LC_ALL" \
    "$(grep '^LC_ALL=' -- "${work_dir}/env" || true)" ""
done

exit "${fail}"
