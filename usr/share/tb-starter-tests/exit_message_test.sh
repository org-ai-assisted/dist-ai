#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## tb-starter torbrowser: the message shown when the browser fails quotes the
## start command, which contains the link that was opened. A link must not add
## markup to that message, the message's own documentation link must survive, and
## the unmodified command must stay available on the terminal.
##
## Drives the REAL torbrowser (sourced) with 'output' replaced by a recorder.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

[ -v TB_STARTER_REPO ] || TB_STARTER_REPO=""
[ -v HELPER_SCRIPTS_REPO ] || HELPER_SCRIPTS_REPO=""

script_dir="$(dirname -- "$(readlink --canonicalize -- "$0")")"
common_dir="${script_dir}/../dist-ai-tests-common"
[ -d "${common_dir}" ] || common_dir='/usr/share/dist-ai-tests-common'
# shellcheck source=../dist-ai-tests-common/harness.bash
source "${common_dir}/harness.bash"

subject="${TB_STARTER_REPO}/usr/bin/torbrowser"
if [ ! -r "${subject}" ]; then
  printf '%s\n' "FATAL: torbrowser not readable at '${subject}'" >&2
  exit 1
fi

export HELPER_SCRIPTS_PATH="${HELPER_SCRIPTS_REPO}"
if [ -n "${HELPER_SCRIPTS_REPO}" ]; then
  export PATH="${HELPER_SCRIPTS_REPO}/usr/bin:${PATH}"
  export PYTHONPATH="${HELPER_SCRIPTS_REPO}/usr/lib/python3/dist-packages${PYTHONPATH:+:${PYTHONPATH}}"
fi

test_dir="$(mktemp --directory)"
cleanup_handler() {
  # shellcheck disable=SC2317  # reached via the EXIT trap, not a direct call.
  safe-rm --recursive --force -- "${test_dir}" || true
}
trap cleanup_handler EXIT

# shellcheck disable=SC1090,SC1091
source "${subject}"

# shellcheck disable=SC2317  # called by the sourced function through 'output'.
record_message() {
  local argument previous
  previous=""
  for argument in "$@"; do
    if [ "${previous}" = '--message' ]; then
      printf '%s\n' "${argument}" >> "${test_dir}/message"
    fi
    previous="${argument}"
  done
}

link='http://example.com/?a=1&b=2<img src="/etc/hostname">'

# shellcheck disable=SC2034  # read by the sourced function.
{
  output='record_message'
  output_opts=()
  TITLE='test'
  tb_title='Tor Browser'
  tb_wiki='Tor_Browser'
  tb_documentation_base_url_clearnet='https://www.example.com'
  tb_used_open_link_confirmation='false'
  tb_exit_code='7'
  tb_start_command_temp="start-tor-browser --verbose ${link}"
}

function_rc=0
( tb_handle_exit_code ) 2>"${test_dir}/stderr" || function_rc=$?
check_eq "${function_rc}" '7' 'browser exit code is passed on'

message="$(cat -- "${test_dir}/message")"
case "${message}" in
  *'<img'*)
    fail 'link adds no markup to the message'
    ;;
  *)
    pass 'link adds no markup to the message'
    ;;
esac
case "${message}" in
  *'http://example.com/?a=1_b=2'*'<a href=https://www.example.com/wiki/Tor_Browser#Crash_Errors>'*)
    pass 'command and documentation link are shown'
    ;;
  *)
    fail 'command and documentation link are shown'
    ;;
esac
if grep --quiet --fixed-strings -- "${link}" "${test_dir}/stderr"; then
  pass 'unmodified command is printed on the terminal'
else
  fail 'unmodified command is printed on the terminal'
fi

harness_summary
exit "$(harness_rc)"
