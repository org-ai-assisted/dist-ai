#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003

## backlight_tool_dist ErrorWindow regression checks (offscreen Qt): the Qt 6.14
## textFormat flip and the html.escape of traceback / subprocess output in every
## error window. The real logic lives in the sibling python checker; this wrapper
## only resolves the checkout and wires PYTHONPATH (backlight imports
## helper-scripts' guimessages). No root, no network, no display.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C
export PYTHONDONTWRITEBYTECODE=1
## No implicit CWD on sys.path, so the origin checker and the checker (separate
## processes) resolve backlight_tool_dist identically from PYTHONPATH.
export PYTHONSAFEPATH=1
export QT_QPA_PLATFORM=offscreen

[ -v DESKTOP_CONFIG_DIST_REPO ] || DESKTOP_CONFIG_DIST_REPO=""
[ -v HELPER_SCRIPTS_REPO ] || HELPER_SCRIPTS_REPO=""
[ -v HELPER_SCRIPTS_PATH ] || HELPER_SCRIPTS_PATH=""

script_dir="$(dirname -- "$(readlink --canonicalize -- "$0")")"
pythonpath_lib="${script_dir}/../dist-ai-tests-common/pythonpath-lib.bash"
[ -r "${pythonpath_lib}" ] || pythonpath_lib='/usr/share/dist-ai-tests-common/pythonpath-lib.bash'
# shellcheck source=../dist-ai-tests-common/pythonpath-lib.bash
source "${pythonpath_lib}"
checker="${script_dir}/backlight_error_window_check.py"

if [ ! -r "${checker}" ]; then
   printf '%s\n' "FATAL: checker not found at '${checker}'" >&2
   exit 1
fi

origin_checker="${script_dir}/../dist-ai-tests-common/check-module-origin.py"
[ -x "${origin_checker}" ] || origin_checker='/usr/share/dist-ai-tests-common/check-module-origin.py'

python_path=""
if [ -n "${DESKTOP_CONFIG_DIST_REPO}" ]; then
   assert_pythonpath_safe DESKTOP_CONFIG_DIST_REPO "${DESKTOP_CONFIG_DIST_REPO}"
   python_path="${DESKTOP_CONFIG_DIST_REPO%/}/usr/lib/python3/dist-packages"
fi

helper_scripts_root="${HELPER_SCRIPTS_REPO:-${HELPER_SCRIPTS_PATH}}"
if [ -n "${helper_scripts_root}" ]; then
   assert_pythonpath_safe HELPER_SCRIPTS_REPO/HELPER_SCRIPTS_PATH "${helper_scripts_root}"
   ## Append helper-scripts AFTER the subject so it cannot shadow the subject.
   python_path="${python_path:+${python_path}:}${helper_scripts_root%/}/usr/lib/python3/dist-packages"
fi

## PYTHONPATH from checkout paths only (never the caller's); installed mode (empty
## python_path) unsets it. PYTHONSAFEPATH suppresses the implicit CWD prepend, and
## not inheriting the caller's value keeps an explicit empty component out too.
set_test_pythonpath "${python_path}"

## Fail closed: verify each module RESOLVES from its checkout, not the installed
## copy (robust against '/', symlinks, PEP 420, ':').
if [ -n "${DESKTOP_CONFIG_DIST_REPO}" ]; then
   "${origin_checker}" "${DESKTOP_CONFIG_DIST_REPO}" backlight_tool_dist
fi
if [ -n "${helper_scripts_root}" ]; then
   "${origin_checker}" "${helper_scripts_root}" guimessages
fi

## The checker is +x with a '#!/usr/bin/python3 -Bsu' shebang; run it directly
## so those flags are honored (invoking python3 on it would drop them).
"${checker}"
