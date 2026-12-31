#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## gsudo-wl and gsudo-x must not change the language settings of the user,
## neither for sudo nor for the application.
##
## They must also:
## - use the graphical password prompt if there is no terminal, even without DISPLAY.
## - set the variables that select the icons, but not take them from the user: they
##   can make root load code.
## - give the application its own D-Bus session, which must not start services as root.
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
    printf '%s\n' "${@/#/SUDO_ARGUMENT=}"
  fi
}
STANDINS

## Stand-in for /etc/profile, the trusted source of XDG_CONFIG_DIRS. Like real profile
## scripts it is not written for 'nounset', and may change PATH and the arguments.
cat > "${work_dir}/profile" <<'PROFILE'
if [ -z "$NOT_SET_ANYWHERE" ]; then
  export XDG_CONFIG_DIRS="/from-profile${XDG_CONFIG_DIRS:+:${XDG_CONFIG_DIRS}}"
fi
export XDG_DATA_DIRS="${HOME}/data-from-profile${XDG_DATA_DIRS:+:${XDG_DATA_DIRS}}"
export BROWSER="/browser-from-profile"
case ":${PATH}:" in
  *:.:*) export XDG_CONFIG_DIRS="/current-directory-in-path" ;;
esac
export PATH="/from-profile:${PATH}"
set --
PROFILE
## Must not be read: HOME can be the one of the user.
printf '%s\n' 'export XDG_CONFIG_DIRS=/from-home' > "${work_dir}/.profile"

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

## Runs a command as the given uid. The variables with 'from-user' must not reach root.
## Only gsudo-x needs DISPLAY: a Wayland session can be without it.
## SHELLOPTS: exported if the tools are started with 'bash -x'.
in_namespace() {
  local name uid
  local -a display
  name="$1"
  uid="$2"
  shift 2
  display=( --unsetenv DISPLAY )
  if [ "${name}" = 'gsudo-x' ]; then
    display=( --setenv DISPLAY :0 )
  fi
  bwrap --new-session --unshare-user --uid "${uid}" --gid "${uid}" --bind / / --dev /dev --proc /proc --tmpfs /run \
    --ro-bind "${work_dir}/profile" /etc/profile --setenv HOME "${work_dir}" --setenv SHELL /bin/sh \
    --setenv SHELLOPTS errexit:nounset --setenv XDG_CONFIG_DIRS /from-user --setenv QT_QPA_PLATFORMTHEME from-user \
    --setenv XDG_DATA_DIRS /data-from-user --setenv BROWSER /browser-from-user \
    --setenv BASH_ENV "${work_dir}/stand-ins.bsh" --setenv HELPER_SCRIPTS_PATH "${HELPER_SCRIPTS_REPO}" \
    "${display[@]}" --setenv SUDO_USER user --setenv LANG C.UTF-8 --unsetenv LC_ALL \
    --unsetenv SUDO_ASKPASS --setenv DBUS_SESSION_BUS_ADDRESS unix:path=/user-bus \
    --setenv TOOL "${HELPER_SCRIPTS_REPO}/usr/bin/${name}" "$@"
}

## Prints the language settings that reach sudo (user) or the application (root),
## and the exit code if the tool fails, so that the comparison fails too.
language_after() {
  local name uid
  name="$1"
  uid="$2"
  shift 2
  in_namespace "${name}" "${uid}" "$@" \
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
      check "${name}: icons" "$(grep -E '^(QT_QPA_PLATFORMTHEME|XDG_CONFIG_DIRS)=' -- "${work_dir}/env" | sort | tr '\n' ' ' || true)" \
        "QT_QPA_PLATFORMTHEME=lxqt XDG_CONFIG_DIRS=/from-profile "
      check "${name}: applications for files and links" \
        "$(grep -E '^(XDG_DATA_DIRS|BROWSER)=' -- "${work_dir}/env" | sort | tr '\n' ' ' || true)" \
        "BROWSER=/browser-from-profile XDG_DATA_DIRS=/root/data-from-profile "
      check "${name}: PATH unchanged" "$(grep -c '^PATH=.*from-profile' -- "${work_dir}/env" || true)" "0"
      continue
    fi
    check "${name}: password prompt" "$(grep '^SUDO_ASKPASS=' -- "${work_dir}/env" || true)" "SUDO_ASKPASS=${askpass}"
    check "${name}: sudo uses the prompt without a terminal" \
      "$(grep -c '^SUDO_ARGUMENT=--askpass$' -- "${work_dir}/env" || true)" "1"
    check "${name}: takes no variables of the user to root" \
      "$(grep -E '^SUDO_ARGUMENT=(--preserve-env|-[A-Za-z]*E|.*from-user)' -- "${work_dir}/env" || true)" ""
  done
  ## 'script' provides the terminal.
  # shellcheck disable=SC2016  # expanded by the shell that 'script' starts
  in_namespace "${name}" 1000 script --quiet --return --command 'bash "${TOOL}" true' /dev/null \
    < /dev/null | tr -d '\r' > "${work_dir}/terminal" || true
  check "${name}: sudo asks in the terminal if there is one" \
    "$(grep -c '^SUDO_ARGUMENT=--askpass$' -- "${work_dir}/terminal" || true) $(grep -c '^SUDO_ARGUMENT=true$' -- "${work_dir}/terminal" || true)" "0 1"
done

check "the password prompt exists and is executable" "$([ -x "${askpass}" ] && printf '%s' yes)" "yes"

exit "${fail}"
