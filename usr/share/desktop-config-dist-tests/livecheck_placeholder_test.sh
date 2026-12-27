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
export PYTHONSAFEPATH=1
export QT_QPA_PLATFORM=offscreen

[ -v DESKTOP_CONFIG_DIST_REPO ] || DESKTOP_CONFIG_DIST_REPO=""
[ -v HELPER_SCRIPTS_REPO ] || HELPER_SCRIPTS_REPO=""

script_dir="$(dirname -- "$(readlink --canonicalize -- "$0")")"
common_dir="${script_dir}/../dist-ai-tests-common"
[ -d "${common_dir}" ] || common_dir='/usr/share/dist-ai-tests-common'
# shellcheck source=../dist-ai-tests-common/pythonpath-lib.bash
source "${common_dir}/pythonpath-lib.bash"

python_path=""
if [ -n "${DESKTOP_CONFIG_DIST_REPO}" ]; then
  assert_pythonpath_safe DESKTOP_CONFIG_DIST_REPO "${DESKTOP_CONFIG_DIST_REPO}"
  python_path="${DESKTOP_CONFIG_DIST_REPO%/}/usr/lib/python3/dist-packages"
fi
if [ -n "${HELPER_SCRIPTS_REPO}" ]; then
  assert_pythonpath_safe HELPER_SCRIPTS_REPO "${HELPER_SCRIPTS_REPO}"
  python_path="${python_path:+${python_path}:}${HELPER_SCRIPTS_REPO%/}/usr/lib/python3/dist-packages"
fi
set_test_pythonpath "${python_path}"

## A checkout without the module must not fall back to the installed copy.
if [ -n "${DESKTOP_CONFIG_DIST_REPO}" ]; then
  "${common_dir}/check-module-origin.py" "${DESKTOP_CONFIG_DIST_REPO}" livecheck
fi
if [ -n "${HELPER_SCRIPTS_REPO}" ]; then
  "${common_dir}/check-module-origin.py" "${HELPER_SCRIPTS_REPO}" \
    stdisplay term_colors guimessages
fi

"${script_dir}/livecheck_placeholder_check.py"
