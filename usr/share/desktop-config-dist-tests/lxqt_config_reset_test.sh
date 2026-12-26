#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## start-lxqt-session deletes the pcmanfm-qt 'lxqt' profile when, and only when,
## every line of its broken-config heuristic matches. Both directions matter: a
## check that never matches leaves the user on a black desktop, one that matches
## too much deletes a customized config. A failed cleanup must not stop the login.
##
## Drives the real script with a throwaway HOME. Only the session binary and the
## boot-role lookup are stubbed. No root, no network, no session.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

[ -v DESKTOP_CONFIG_DIST_REPO ] || DESKTOP_CONFIG_DIST_REPO=""

script_dir="$(dirname -- "$(readlink --canonicalize -- "$0")")"
common_dir="${script_dir}/../dist-ai-tests-common"
[ -d "${common_dir}" ] || common_dir='/usr/share/dist-ai-tests-common'
# shellcheck source=../dist-ai-tests-common/harness.bash
source "${common_dir}/harness.bash"
# shellcheck source=../dist-ai-tests-common/stub-path-harness.bash
source "${common_dir}/stub-path-harness.bash"

subject="${DESKTOP_CONFIG_DIST_REPO}/usr/libexec/desktop-config-dist/start-lxqt-session"
if [ ! -x "${subject}" ]; then
  printf '%s\n' "FATAL: no session script at '${subject}'" >&2
  exit 1
fi

trap stub_path_cleanup EXIT
stub_path_init
stub_cmd startlxqtwayland
stub_cmd get-kernel-param

failing_bin="${STUB_PATH_ROOT}/failing-bin"
mkdir --parents -- "${failing_bin}"
ln --symbolic -- "$(type -P false)" "${failing_bin}/safe-rm"
ln --symbolic -- "$(type -P false)" "${failing_bin}/rmdir"

test_home="${STUB_PATH_ROOT}/home"
profile_dir="${test_home}/.config/pcmanfm-qt/lxqt"
panel_conf="${test_home}/.config/lxqt/panel.conf"
session_stderr="${STUB_PATH_ROOT}/session-stderr"

## write_config BGCOLOR WALLPAPER WALLPAPERMODE MARGINS TERMINAL PANEL_POSITION
write_config() {
  safe-rm --recursive --force -- "${test_home}"
  mkdir --parents -- "${profile_dir}" "${test_home}/.config/pcmanfm-qt/default" \
    "${panel_conf%/*}" "${test_home}/.local/share/kicksecure/do_once"
  ## Marks the speaker volume as already set, so no case touches real audio.
  touch -- "${test_home}/.local/share/kicksecure/do_once/set_safe_speaker_volume"
  printf '%s\n' '[Desktop]' "BgColor=$1" "Wallpaper=$2" "WallpaperMode=$3" \
    "WorkAreaMargins=$4" '' '[System]' "Terminal=$5" > "${profile_dir}/settings.conf"
  printf '%s\n' '[panel1]' "position=$6" > "${panel_conf}"
  printf '%s\n' 'sibling profile' > "${test_home}/.config/pcmanfm-qt/default/settings.conf"
}

write_broken_config() {
  write_config '#000000' '' 'none' '12, 12, 12, 12' 'xterm' 'Top'
}

config_state() {
  find "${test_home}/.config" -type f -exec sha256sum -- '{}' + | sort
}

## run_session DESC [PATH_PREFIX]: run the subject and require the session start.
run_session() {
  local session_rc
  session_rc=0
  safe-rm --force -- "${STUB_PATH_REC}/startlxqtwayland.argv"
  HOME="${test_home}" PATH="${2:+$2:}${PATH}" "${subject}" \
    >/dev/null 2>"${session_stderr}" || session_rc=$?
  if [ "${session_rc}" -eq 0 ] && [ -f "${STUB_PATH_REC}/startlxqtwayland.argv" ]; then
    pass "$1: session starts"
  else
    fail "$1: session not started (rc ${session_rc}): $(cat -- "${session_stderr}")"
  fi
}

expect_kept() {
  local state_before
  state_before="$(config_state)"
  run_session "$1"
  check_eq "$(config_state)" "${state_before}" "$1: config unchanged"
}

## expect_warning DESC TEXT: the last run reported the failure injected into it.
expect_warning() {
  if grep --quiet --line-regexp --fixed-strings -- "WARNING: $2" "${session_stderr}"; then
    pass "$1: warning printed"
  else
    fail "$1: no warning on stderr"
  fi
}

write_broken_config
run_session 'broken config'
if [ -e "${profile_dir}" ]; then
  fail 'broken config: lxqt profile still present'
else
  pass 'broken config: lxqt profile removed'
fi
if [ -f "${panel_conf}" ] && [ -f "${test_home}/.config/pcmanfm-qt/default/settings.conf" ]; then
  pass 'broken config: panel.conf and sibling profile kept'
else
  fail 'broken config: removed more than the lxqt profile'
fi

## One deviation from the heuristic each: any single one must prevent the reset.
write_config '#000001' '' 'none' '12, 12, 12, 12' 'xterm' 'Top'
expect_kept 'custom BgColor'
write_config '#000000' '/usr/share/example.png' 'none' '12, 12, 12, 12' 'xterm' 'Top'
expect_kept 'custom Wallpaper'
write_config '#000000' '' 'stretch' '12, 12, 12, 12' 'xterm' 'Top'
expect_kept 'custom WallpaperMode'
write_config '#000000' '' 'none' '12, 12, 12, 120' 'xterm' 'Top'
expect_kept 'custom WorkAreaMargins'
write_config '#000000' '' 'none' '12, 12, 12, 12' 'xterm-256color' 'Top'
expect_kept 'custom Terminal'
write_config '#000000' '' 'none' '12, 12, 12, 12' 'xterm' 'Bottom'
expect_kept 'custom panel position'

## Values shipped by kicksecure-base-files and anon-gw-base-files.
write_config '#1f6a7f' '/usr/share/kicksecure/kicksecure-desktop-background.png' \
  'stretch' '12, 48, 12, 12' 'qterminal' 'Top'
expect_kept 'Kicksecure defaults'
write_config '#77767b' '' 'none' '12, 48, 12, 12' 'qterminal' 'Top'
expect_kept 'Whonix-Gateway defaults'

write_broken_config
safe-rm --force -- "${panel_conf}"
expect_kept 'missing panel.conf'

## Failing tools rather than an unwritable HOME: root ignores file permissions.
write_broken_config
run_session 'failed profile removal' "${failing_bin}"
expect_warning 'failed profile removal' 'Cannot reset broken pcmanfm-qt configuration.'

write_config '#1f6a7f' '' 'none' '12, 48, 12, 12' 'qterminal' 'Top'
touch -- "${profile_dir}/settings.conf.lock"
run_session 'failed lock removal' "${failing_bin}"
expect_warning 'failed lock removal' 'Cannot remove stale pcmanfm-qt lock file.'

write_broken_config
safe-rm --force -- "${profile_dir}/settings.conf"
run_session 'failed empty directory removal' "${failing_bin}"
expect_warning 'failed empty directory removal' \
  'Cannot remove empty pcmanfm-qt configuration directory.'

harness_summary
exit "$(harness_rc)"
