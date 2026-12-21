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
export QT_QPA_PLATFORM=offscreen

[ -v DESKTOP_CONFIG_DIST_REPO ] || DESKTOP_CONFIG_DIST_REPO=""
[ -v HELPER_SCRIPTS_REPO ] || HELPER_SCRIPTS_REPO=""
[ -v HELPER_SCRIPTS_PATH ] || HELPER_SCRIPTS_PATH=""

script_dir="$(dirname -- "$(readlink --canonicalize -- "$0")")"
checker="${script_dir}/backlight_error_window_check.py"

if [ ! -r "${checker}" ]; then
   printf '%s\n' "FATAL: checker not found at '${checker}'" >&2
   exit 1
fi

python_path=""
if [ -n "${DESKTOP_CONFIG_DIST_REPO}" ]; then
   ## Fail closed: a set-but-unusable checkout must NOT fall back to the
   ## installed backlight_tool_dist (a green for a checkout never tested).
   if [ ! -d "${DESKTOP_CONFIG_DIST_REPO%/}/usr/lib/python3/dist-packages" ]; then
      printf '%s\n' "FATAL: DESKTOP_CONFIG_DIST_REPO='${DESKTOP_CONFIG_DIST_REPO}' is not a usable desktop-config-dist checkout" >&2
      exit 1
   fi
   python_path="${DESKTOP_CONFIG_DIST_REPO%/}/usr/lib/python3/dist-packages"
fi

helper_scripts_root="${HELPER_SCRIPTS_REPO:-${HELPER_SCRIPTS_PATH}}"
if [ -n "${helper_scripts_root}" ]; then
   if [ ! -d "${helper_scripts_root%/}/usr/lib/python3/dist-packages" ]; then
      printf '%s\n' "FATAL: helper-scripts root '${helper_scripts_root}' has no usr/lib/python3/dist-packages" >&2
      exit 1
   fi
   python_path="${helper_scripts_root%/}/usr/lib/python3/dist-packages${python_path:+:${python_path}}"
fi

if [ -n "${python_path}" ]; then
   PYTHONPATH="${python_path}${PYTHONPATH:+:${PYTHONPATH}}"
   export PYTHONPATH
fi

## The checker is +x with a '#!/usr/bin/python3 -Bsu' shebang; run it directly
## so those flags are honored (invoking python3 on it would drop them).
"${checker}"
