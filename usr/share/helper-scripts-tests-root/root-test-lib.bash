#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: no-strict -- sourced library; the sourcing test sets strict mode.
## style-ok: no-tmp-hardcode -- mounts a private /tmp for programs that use that path
# shellcheck disable=SC2034  # variables for the sourcing test

## Real-root environment for the tests of this directory. Source it, then call
## 'enter_namespace "$@"' first.
##
## Everything happens in private mount, network and PID namespaces:
## - The checkouts are laid over /usr, because sudo drops HELPER_SCRIPTS_PATH: as root,
##   the tools use the absolute paths. The scripts under test are the real files.
## - /etc is an overlay too, so the account, its password and the sudo rule exist only
##   here.
## - All processes and mounts end with the test.
## - Tests can run at the same time: abstract X11 sockets belong to the network namespace.

test_lib_dir="$(dirname -- "$(readlink --canonicalize -- "${BASH_SOURCE[0]}")")"
# shellcheck source=../dist-ai-tests-common/harness.bash
source "${test_lib_dir}/../dist-ai-tests-common/harness.bash"

test_account='gsudo-test'
test_password='correct horse'
test_display=':20'

## Usage: overlay DIRECTORY [CHECKOUT_DIRECTORY...]
overlay() {
  local directory name lower checkout short_path
  directory="$1"
  shift
  name="/run/overlay${directory}"
  mkdir --parents -- "${name}/upper" "${name}/work"
  lower="${directory}"
  for checkout in "$@"; do
    ## The kernel refuses a 'lowerdir=' longer than 255 characters.
    short_path="$(mktemp --directory --tmpdir=/run c.XXXX)"
    mount --bind -- "${checkout}" "${short_path}"
    lower="${short_path}:${lower}"
  done
  mount --types overlay overlay --options "lowerdir=${lower},upperdir=${name}/upper,workdir=${name}/work" "${directory}"
  ## The umask of a checkout can hide the files from the test account. Changes the
  ## overlay, not the checkout.
  for checkout in "$@"; do
    (
      cd -- "${checkout}" || exit 1
      find . -print0
    ) | (
      cd -- "${directory}" || exit 1
      xargs --null chown --no-dereference root:root --
    )
    (
      cd -- "${checkout}" || exit 1
      find . -not -type l -print0
    ) | (
      cd -- "${directory}" || exit 1
      xargs --null chmod go=rX --
    )
  done
}

enter_namespace() {
  if [ "${1:-}" != '--in-namespace' ]; then
    local exit_code
    exit_code=0
    ## The lock: VTs have no namespace, so two runs of the same test would share one.
    flock -- "/run/helper-scripts-tests-root-${0##*/}.lock" \
      unshare --mount --net --pid --fork --kill-child --mount-proc --propagation private -- \
        bash -- "$0" --in-namespace || exit_code="$?"
    exit "${exit_code}"
  fi

  umask 0022
  mount --types tmpfs --options mode=0755 tmpfs /run
  overlay /etc
  ## sudo resolves the host name. There is no DNS in the network namespace.
  printf '%s\n' "127.0.0.1 localhost $(uname --nodename)" > /etc/hosts
  # shellcheck disable=SC2154  # set by the runner
  overlay /usr "${HELPER_SCRIPTS_REPO}/usr" "${USABILITY_MISC_REPO}/usr" "${ANON_GW_ANONYMIZER_CONFIG_REPO}/usr"
  overlay /var/lib
  ## After the overlays: a checkout can be below /tmp or /root.
  mount --types tmpfs --options mode=1777 tmpfs /tmp
  mount --types tmpfs --options mode=0700 tmpfs /root
  unset HELPER_SCRIPTS_PATH PYTHONPATH

  mkdir -- /run/home /run/user /run/test
  chmod 1777 /run/test
  useradd --create-home --home-dir "/run/home/${test_account}" --shell /bin/bash -- "${test_account}"
  printf '%s\n' "${test_account}:${test_password}" | chpasswd
  test_uid="$(id --user -- "${test_account}")"
  test_runtime_dir="/run/user/${test_uid}"
  install --directory --mode=0700 --owner="${test_account}" --group="${test_account}" -- "${test_runtime_dir}"
  sudo_rule 'NOPASSWD: ALL'
}

## Usage: sudo_rule 'NOPASSWD: ALL'
sudo_rule() {
  printf '%s\n' "${test_account} ALL=(ALL:ALL) $1" > /etc/sudoers.d/zzz-gsudo-test
  chmod 0440 /etc/sudoers.d/zzz-gsudo-test
}

## Runs a command as the test account, as a process group of its own and without a
## terminal. 'user_env' adds variables. '--default-signal': bash starts background jobs
## with SIGINT ignored.
user_env=()
as_user() {
  setsid setpriv --reuid="${test_account}" --regid="${test_account}" --init-groups -- \
    env --ignore-environment --default-signal --chdir="/run/home/${test_account}" \
    HOME="/run/home/${test_account}" USER="${test_account}" LOGNAME="${test_account}" \
    PATH='/usr/local/bin:/usr/bin:/bin' LANG='C.UTF-8' XDG_RUNTIME_DIR="${test_runtime_dir}" \
    "${user_env[@]}" "$@"
}

## Usage: wait_until COMMAND [ARGUMENT...]
## Gives up after 10 seconds, or wait_attempts / 10.
wait_until() {
  local attempt
  for ((attempt = 0; attempt < ${wait_attempts:-100}; attempt++)); do
    if "$@" >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.1
  done
  return 1
}

not() {
  ! "$@"
}

## Usage: check DESCRIPTION COMMAND [ARGUMENT...]
check() {
  local description
  description="$1"
  shift
  if "$@"; then
    pass "${description}"
  else
    fail "${description}"
  fi
}

## Runs a command, output in /run/test/out. Prints the exit code.
exit_code_of() {
  local exit_code
  exit_code=0
  "$@" > /run/test/out 2>&1 < /dev/null || exit_code="$?"
  printf '%s\n' "${exit_code}"
}

## Usage: start_compositor VT
## VT: a number that no other test uses, because VTs have no namespace.
## Starts labwc on a VT that nobody uses, without switching to it, where the real find_wl_compositor finds it. Only
## the question for the active VT gets a fixed answer. wl-headless-lib.bash does not fit:
## it starts labwc for the caller and without a VT.
start_compositor() {
  local test_vt
  test_vt="$1"
  printf '%s\n' '#!/bin/sh' "echo ${test_vt}" > /run/test/fgconsole
  chmod 0755 /run/test/fgconsole
  mount --bind -- /run/test/fgconsole /usr/bin/fgconsole
  ## --force: openvt cannot ask the console which VTs are free in every sandbox.
  openvt --force --console="${test_vt}" -- \
    setpriv --reuid="${test_account}" --regid="${test_account}" --init-groups -- \
    env --ignore-environment HOME="/run/home/${test_account}" PATH='/usr/bin:/bin' \
    XDG_RUNTIME_DIR="${test_runtime_dir}" WLR_BACKENDS=headless WLR_RENDERER=pixman \
    WLR_LIBINPUT_NO_DEVICES=1 labwc
  if ! wait_until test -S "${test_runtime_dir}/wayland-0"; then
    printf '%s\n' 'FATAL: labwc did not start' >&2
    exit 1
  fi
  user_env=( WAYLAND_DISPLAY=wayland-0 )
}

## Starts Xvfb with a cookie, and permits the test account by name, like a desktop
## session does. '-noreset': a desktop session always has a client, and without one the
## server would forget the permissions.
start_x_server() {
  local cookie_file
  cookie_file="/run/home/${test_account}/.Xauthority"
  as_user xauth -f "${cookie_file}" add "${test_display}" . "$(mcookie)" 2>/dev/null
  as_user Xvfb "${test_display}" -screen 0 1280x800x24 -noreset -nolisten tcp -auth "${cookie_file}" >/dev/null 2>&1 &
  user_env=( DISPLAY="${test_display}" XAUTHORITY="${cookie_file}" )
  if ! wait_until as_user xhost "+si:localuser:${test_account}"; then
    printf '%s\n' 'FATAL: Xvfb did not start' >&2
    exit 1
  fi
}

## Usage: start_instance TOOL NAME
## Starts an instance of the tool that runs until the file /run/test/stop-NAME exists.
## The file /run/test/started-NAME gets its process group.
start_instance() {
  # shellcheck disable=SC2016  # expanded by the shell that the tool starts
  as_user "$1" bash -c 'ps -o pgid= --pid "$$" > "/run/test/started-$1"; until [ -e "/run/test/stop-$1" ]; do sleep 0.1; done' bash "$2" \
    > "/run/test/out-$2" 2>&1 < /dev/null &
  instance_pid="$!"
  wait_until test -s "/run/test/started-$2" || cat -- "/run/test/out-$2" >&2
}

## Usage: signal_instance SIGNAL NAME
## Like Ctrl+C in a terminal: all processes of the group get the signal.
signal_instance() {
  kill -s "$1" -- "-$(tr -d ' ' < "/run/test/started-$2")"
}

## Types into the password prompt. Usage: answer_prompt TEXT Return|Escape
## Return comes from wlrctl: GTK does not recognize the one of wtype, whose keyboard has
## a made-up layout. Text comes from wtype: wlrctl knows only ASCII.
answer_prompt() {
  wait_until as_user wlrctl toplevel find title:askpass state:active || return 1
  ## The pause: the window misses keys while it loads the layout of the new keyboard.
  [ -z "$1" ] || as_user wtype -s 500 -- "$1"
  if [ "$2" = 'Return' ]; then
    as_user wlrctl keyboard type $'\n'
  else
    as_user wtype -s 500 -k "$2"
  fi
}

wayland_window() {
  as_user wlrctl toplevel find "title:$1"
}

uid_of() {
  local pid
  if ! pid="$(pgrep --newest --exact -- "$1")"; then
    printf '%s\n' "no process '$1'"
    return 0
  fi
  stat --format=%u -- "/proc/${pid}"
}

## Usage: ended_with_error EXIT_CODE
## 124 is a program that hangs until 'timeout' ends it.
ended_with_error() {
  [ "$1" -ne 0 ] && [ "$1" -ne 124 ]
}

finish() {
  harness_summary
  exit "$(harness_rc)"
}
