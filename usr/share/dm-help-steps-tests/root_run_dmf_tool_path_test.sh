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
## Both scan roots must exist: a missing one makes grep below exit 2 (scan error),
## which must FATAL rather than read as "no forbidden calls" (false green).
for scan_dir in build-steps.d help-steps; do
  if [ ! -d "${dm_checkout}/${scan_dir}" ]; then
    printf '%s\n' "FATAL: no derivative-maker checkout at '${dm_checkout}' (missing ${scan_dir}; set DERIVATIVE_MAKER_DIR)." >&2
    exit 1
  fi
done

# shellcheck disable=SC2016  # literal source text, not an expansion
tool_dir='"${dist_developer_meta_files_folder}/usr/bin/'
# shellcheck disable=SC2016  # literal source text, not an expansion
direct_call='${SUDO_TO_ROOT} '"${tool_dir}"

## Positive control: a renamed variable would otherwise make this pass vacuously.
if ! grep --recursive --quiet --fixed-strings -- "${tool_dir}" "${dm_checkout}/build-steps.d"; then
  printf '%s\n' "FAIL: no build step references a developer-meta-files tool; the match is stale" >&2
  exit 1
fi

## grep exit status: 0 = match (forbidden call found), 1 = no match (pass),
## 2 = scan error. Distinguish them: treating 2 as "no match" is a false green
## (dist-ai required-dep-absence = FATAL, never a silent pass).
grep_rc=0
hits="$(grep --recursive --line-number --fixed-strings -- "${direct_call}" \
  "${dm_checkout}/build-steps.d" "${dm_checkout}/help-steps")" || grep_rc=$?
if [ "${grep_rc}" = "0" ]; then
  printf '%s\n' "FAIL: run as root without run-via-helper-scripts:" "${hits}" >&2
  exit 1
fi
if [ "${grep_rc}" != "1" ]; then
  printf '%s\n' "FATAL: grep scan error (rc=${grep_rc}); a scan path is unreadable" >&2
  exit 1
fi
printf '%s\n' "PASS: root-run developer-meta-files tools go through run-via-helper-scripts"
