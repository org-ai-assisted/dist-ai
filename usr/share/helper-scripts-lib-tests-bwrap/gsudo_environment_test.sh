#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## gsudo-wl and gsudo-x must not change the language settings of the user,
## neither for sudo nor for the application.
##
## They must also set a graphical password prompt for sudo, keep the variables
## that select the icons, and give the application its own D-Bus session, which
## must not start services as root.
##
## Runs both real tools as user and as uid 0 of an unprivileged bwrap namespace
## with an empty /run. The compositor, the mounts and xhost are stand-ins. No root, no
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
  if [ "$(id --user)" != '0' ]; then
    env
    printf '%s\n' "SUDO_OPTION=$1"
  fi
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

askpass="${HELPER_SCRIPTS_REPO}/usr/libexec/helper-scripts/sudo-askpass-gui"

## Prints the language settings that reach sudo (user) or the application (root),
## and the exit code if the tool fails, so that the comparison fails too.
language_after() {
  local name uid
  name="$1"
  uid="$2"
  shift 2
  bwrap --unshare-user --uid "${uid}" --gid "${uid}" --bind / / --dev /dev --proc /proc --tmpfs /run \
    --setenv BASH_ENV "${work_dir}/stand-ins.bsh" --setenv HELPER_SCRIPTS_PATH "${HELPER_SCRIPTS_REPO}" \
    --setenv DISPLAY :0 --setenv SUDO_USER user --setenv LANG C.UTF-8 --unsetenv LC_ALL \
    --unsetenv SUDO_ASKPASS --setenv DBUS_SESSION_BUS_ADDRESS unix:path=/user-bus "$@" \
    bash "${HELPER_SCRIPTS_REPO}/usr/bin/${name}" sh -c 'env; busctl --user --activatable --no-legend list | sed "s/^/ACTIVATABLE=/"' > "${work_dir}/env" 2> "${work_dir}/err" \
    || { printf '%s' "exit code $? "; cat -- "${work_dir}/err" >&2; }
  grep -E '^(LANG|LC_ALL)=' -- "${work_dir}/env" | sort | tr '\n' ' ' || true
}

for name in gsudo-wl gsudo-x; do
  for uid in 1000 0; do
    check "${name}, uid ${uid}: LANG only" "$(language_after "${name}" "${uid}")" "LANG=C.UTF-8 "
    check "${name}, uid ${uid}: LC_ALL of the user" \
      "$(language_after "${name}" "${uid}" --setenv LC_ALL POSIX)" "LANG=C.UTF-8 LC_ALL=POSIX "
    if [ "${uid}" = '0' ]; then
      check "${name}: own D-Bus session" "$(grep '^DBUS_SESSION_BUS_ADDRESS=' -- "${work_dir}/env" | grep -c -v user-bus || true)" "1"
      check "${name}: D-Bus starts no services" "$(grep '^ACTIVATABLE=' -- "${work_dir}/env" | cut -d ' ' -f 1 || true)" \
        "ACTIVATABLE=org.freedesktop.DBus"
      continue
    fi
    check "${name}: password prompt" "$(grep '^SUDO_ASKPASS=' -- "${work_dir}/env" || true)" "SUDO_ASKPASS=${askpass}"
    check "${name}: icons" "$(grep '^SUDO_OPTION=' -- "${work_dir}/env" || true)" \
      "SUDO_OPTION=--preserve-env=QT_QPA_PLATFORMTHEME,XDG_CONFIG_DIRS"
  done
done

check "the password prompt exists and is executable" "$([ -x "${askpass}" ] && printf '%s' yes)" "yes"

exit "${fail}"
