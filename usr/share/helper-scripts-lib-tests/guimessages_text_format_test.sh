#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## The real guimessages dialog shows plain and HTML messages in full.
## Offscreen Qt. No root, no network.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

script_dir="$(dirname -- "$(readlink --canonicalize -- "$0")")"
helper_scripts="${HELPER_SCRIPTS_REPO:-}"

## Qt needs a UTF-8 locale.
LC_ALL=C.UTF-8 PYTHONPATH="${helper_scripts}/usr/lib/python3/dist-packages" \
  "${script_dir}/guimessages_text_format_check.py"
