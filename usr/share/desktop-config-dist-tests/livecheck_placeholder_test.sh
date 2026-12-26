#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Runs livecheck_placeholder_check.py against the checkout or the installed
## package.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

[ -v DESKTOP_CONFIG_DIST_REPO ] || DESKTOP_CONFIG_DIST_REPO=""
[ -v HELPER_SCRIPTS_REPO ] || HELPER_SCRIPTS_REPO=""

script_dir="$(dirname -- "$(readlink --canonicalize -- "$0")")"

python_path="${DESKTOP_CONFIG_DIST_REPO}/usr/lib/python3/dist-packages"
python_path="${python_path}:${HELPER_SCRIPTS_REPO}/usr/lib/python3/dist-packages"
export PYTHONPATH="${python_path}${PYTHONPATH:+:${PYTHONPATH}}"

"${script_dir}/livecheck_placeholder_check.py"
