#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## A build step that runs a developer-meta-files tool as root must go through
## run-via-helper-scripts. sudo resets PATH, and log_run_die.sh, which those tools
## source, looks up stecho / sanitize-string by bare name, so a direct call aborts
## the build on any host without helper-scripts installed.
##
## Simple text match: a call whose tool path directly follows ${SUDO_TO_ROOT}.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

dm_checkout="${DERIVATIVE_MAKER_DIR:-${HOME}/derivative-maker}"
if [ ! -d "${dm_checkout}/build-steps.d" ]; then
  printf '%s\n' "FATAL: no derivative-maker checkout at '${dm_checkout}' (set DERIVATIVE_MAKER_DIR)." >&2
  exit 1
fi

# shellcheck disable=SC2016  # literal source text, not an expansion
tool_dir='"${dist_developer_meta_files_folder}/usr/bin/'
# shellcheck disable=SC2016  # literal source text, not an expansion
direct_call='${SUDO_TO_ROOT} '"${tool_dir}"

## Positive control: a renamed variable would otherwise make this pass vacuously.
if ! grep --recursive --quiet --fixed-strings -- "${tool_dir}" "${dm_checkout}/build-steps.d"; then
  printf '%s\n' "FAIL: no build step references a developer-meta-files tool; the match is stale" >&2
  exit 1
fi

if hits="$(grep --recursive --line-number --fixed-strings -- "${direct_call}" \
  "${dm_checkout}/build-steps.d" "${dm_checkout}/help-steps")"; then
  printf '%s\n' "FAIL: run as root without run-via-helper-scripts:" "${hits}" >&2
  exit 1
fi
printf '%s\n' "PASS: root-run developer-meta-files tools go through run-via-helper-scripts"
