#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Text from outside (captured logs, other programs' output, Tor stream targets) must not reach the terminal with control characters intact.
## Each case feeds a window-title escape sequence through the REAL library or
## script and checks that no control byte survives while the readable part does.
##
## Targets the installed package by default; HELPER_SCRIPTS_REPO points it at a
## checkout. No root, no network.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

## Settings of the subjects that must not leak in from the caller. pre.bsh would
## delete the file named by TEMP_FILE_PRE_BSH.
unset TEMP_FILE_PRE_BSH PRE_BSH_ECHO_DISABLED COLOR_FORCE_YES DEBDEBUG SKIP_SCRIPTS

[ -v HELPER_SCRIPTS_REPO ] || HELPER_SCRIPTS_REPO=""
libexec_dir="${HELPER_SCRIPTS_REPO}/usr/libexec/helper-scripts"

for subject in trace.bsh log_run_die.sh pre.bsh onion-time-pre-script tor_stream_success_check.py; do
  if [ ! -r "${libexec_dir}/${subject}" ]; then
    printf '%s\n' "FATAL: not readable: '${libexec_dir}/${subject}'" >&2
    exit 1
  fi
done

## The libraries resolve their siblings and the st* tools through these.
export HELPER_SCRIPTS_PATH="${HELPER_SCRIPTS_REPO}"
if [ -n "${HELPER_SCRIPTS_REPO}" ]; then
  export PATH="${HELPER_SCRIPTS_REPO}/usr/bin:${PATH}"
  export PYTHONPATH="${HELPER_SCRIPTS_REPO}/usr/lib/python3/dist-packages"
fi

work_dir="$(mktemp --directory)"
# shellcheck disable=SC2317
cleanup() {
  safe-rm --recursive --force -- "${work_dir}" || true
}
trap cleanup EXIT

pass_count=0
fail_count=0

## Passes when 'readable' is present and no control byte except newline and tab
## is left in the captured output.
check_printable() {
  local label output readable unprintable

  label="$1"
  output="$2"
  readable="$3"
  unprintable="${output//[[:print:]$'\n\t']/}"

  if [[ "${output}" != *"${readable}"* ]]; then
    fail_count=$(( fail_count + 1 ))
    printf '%s\n' "FAIL: ${label}: readable text missing: $(printf '%q' "${output}")"
  elif [ -n "${unprintable}" ]; then
    fail_count=$(( fail_count + 1 ))
    printf '%s\n' "FAIL: ${label}: control byte survived: $(printf '%q' "${output}")"
  else
    pass_count=$(( pass_count + 1 ))
    printf '%s\n' "PASS: ${label}"
  fi
}

hostile=$'before\e]0;title\aafter'
readable=']0;title'

## process_backtrace prints the arguments of the running script.
cat > "${work_dir}/trace.sh" <<'CASE'
#!/bin/bash
source "${HELPER_SCRIPTS_PATH}/usr/libexec/helper-scripts/trace.bsh"
process_backtrace
CASE
output="$(bash "${work_dir}/trace.sh" "${hostile}" 2>&1)"
check_printable 'process_backtrace: argument' "${output}" "${readable}"

## A failing command's captured output.
cat > "${work_dir}/log_run.sh" <<'CASE'
#!/bin/bash
source "${HELPER_SCRIPTS_PATH}/usr/libexec/helper-scripts/log_run_die.sh"
failing_command() {
  printf '%s\n' "${HOSTILE}"
  return 3
}
rc=0
log_level=error log_run_silent_if_success failing_command || rc="$?"
printf '%s\n' "rc=${rc}"
CASE
output="$(HOSTILE="${hostile}" NO_COLOR=1 bash "${work_dir}/log_run.sh" 2>&1)"
check_printable 'log_run_silent_if_success: output' "${output}" "${readable}"
check_printable 'log_run_silent_if_success: exit code kept' "${output}" 'rc=3'

## Black on black would hide the output on a color terminal.
output="$(HOSTILE=$'\e[30;40mhidden' NO_COLOR='' COLORTERM=truecolor \
  bash "${work_dir}/log_run.sh" 2>&1)"
check_printable 'log_run_silent_if_success: color code' "${output}" '[30;40mhidden'

## A sanitizer that fails must not take the diagnostic with it.
mkdir -- "${work_dir}/broken"
printf '%s\n' '#!/bin/bash' 'exit 1' > "${work_dir}/broken/stcat"
chmod +x -- "${work_dir}/broken/stcat"
output="$(HOSTILE="${hostile}" NO_COLOR=1 PATH="${work_dir}/broken:${PATH}" \
  bash "${work_dir}/log_run.sh" 2>&1)"
check_printable 'log_run_silent_if_success: stcat fails' "${output}" "${readable}"

## 'stcat | head' ends as quietly as 'cat | head'.
{ seq 100000 | stcat 2>"${work_dir}/stcat.err" | head --lines=1 >/dev/null; } || true
check_printable 'stcat: closed pipe is no error' "errors:$(<"${work_dir}/stcat.err"):end" 'errors::end'

## Bash starts background commands of a script with SIGINT ignored. Like 'cat',
## the tool must keep that, or its output ends early.
mkfifo -- "${work_dir}/stcat.fifo"
stcat < "${work_dir}/stcat.fifo" > "${work_dir}/stcat.out" &
stcat_pid="$!"
exec {fifo_fd}> "${work_dir}/stcat.fifo"
## In a subshell, because SIGPIPE ends the writer if the tool is gone.
( printf '%s\n' 'first' >&"${fifo_fd}" ) 2>/dev/null || true
for (( attempt = 0; attempt < 300; attempt++ )); do
  if [ -s "${work_dir}/stcat.out" ]; then
    break
  fi
  sleep 0.1
done
kill -s INT -- "${stcat_pid}" || true
sleep 0.5
( printf '%s\n' 'second' >&"${fifo_fd}" ) 2>/dev/null || true
exec {fifo_fd}>&-
wait "${stcat_pid}" || true
check_printable 'stcat: ignored SIGINT stays ignored' "$(<"${work_dir}/stcat.out")" $'first\nsecond'

## pre.bsh dumps the captured log of a failing maintainer script.
cat > "${work_dir}/maintainer.sh" <<'CASE'
#!/bin/bash
set -e
source "${HELPER_SCRIPTS_PATH}/usr/libexec/helper-scripts/pre.bsh"
disable_echo
printf '%s\n' "${HOSTILE}"
false
CASE
output="$(HOSTILE="${hostile}" NO_COLOR=1 TERM=dumb bash "${work_dir}/maintainer.sh" 2>&1)" || true
check_printable 'pre.bsh: captured log' "${output}" "${readable}"
check_printable 'pre.bsh: error report shown' "${output}" 'END ERROR in'

## onion-time-pre-script reports text read from other programs.
cat > "${work_dir}/onion_time.sh" <<'CASE'
#!/bin/bash
source "${HELPER_SCRIPTS_PATH}/usr/libexec/helper-scripts/onion-time-pre-script"
output_cmd "${HOSTILE}"
CASE
output="$(HOSTILE="${hostile}" bash "${work_dir}/onion_time.sh" 2>&1)"
check_printable 'onion-time-pre-script: output_cmd' "${output}" "${readable}"

## A Tor stream target, delivered by a stand-in for the stem library.
mkdir --parents -- "${work_dir}/python/stem"
cat > "${work_dir}/python/stem/__init__.py" <<'CASE'
class StreamStatus:
    SUCCEEDED = "SUCCEEDED"
CASE
cat > "${work_dir}/python/stem/control.py" <<'CASE'
class EventType:
    STREAM = "STREAM"
CASE
cat > "${work_dir}/python/stem/connection.py" <<'CASE'
import os


class _Event:
    status = "SUCCEEDED"
    target = os.environ["HOSTILE"]


class _Controller:
    def add_event_listener(self, listener, _event_type):
        listener(_Event())

    def remove_event_listener(self, _listener):
        pass

    def close(self):
        pass


def connect():
    return _Controller()
CASE
output="$(HOSTILE="${hostile}" PYTHONPATH="${work_dir}/python${PYTHONPATH:+:${PYTHONPATH}}" \
  "${libexec_dir}/tor_stream_success_check.py" 1 2>&1)" || true
check_printable 'tor_stream_success_check: target' "${output}" "${readable}"

## Command line tools that show file names, file content or website data.
bin_dir="${HELPER_SCRIPTS_REPO}/usr/bin"

printf '%s\n' "${hostile} vim:" > "${work_dir}/modeline"
output="$(NO_COLOR=1 "${bin_dir}/modeline-show" "${work_dir}/modeline" 2>&1)" || true
check_printable 'modeline-show: matching line' "${output}" "${readable}"

touch -- "${work_dir}/${hostile}"
output="$("${bin_dir}/chmod-calc" "${work_dir}/${hostile}" 2>&1)"
check_printable 'chmod-calc: file name' "${output}" "${readable}"

mkdir -- "${work_dir}/bin"
cat > "${work_dir}/bin/curl" <<'CASE'
#!/bin/bash
printf '%s\r\n' 'HTTP/2 302' "location: ${LOCATION}"
CASE
chmod +x -- "${work_dir}/bin/curl"
output="$(LOCATION="/web/1/${hostile}" PATH="${work_dir}/bin:${PATH}" \
  "${bin_dir}/ia-save" http://example.com 2>&1)" && ia_rc=0 || ia_rc="$?"
check_printable 'ia-save: hostile location' "${output}" "${readable}"
if [ "${ia_rc}" -eq 0 ]; then
  fail_count=$(( fail_count + 1 ))
  printf '%s\n' 'FAIL: ia-save: an altered or hostile URL is not a success'
fi
output="$(LOCATION='/web/1/http://example.com/?a=1&b=2' PATH="${work_dir}/bin:${PATH}" \
  "${bin_dir}/ia-save" http://example.com)"
check_printable 'ia-save: normal URL is unchanged' "${output}" \
  'https://web.archive.org/web/1/http://example.com/?a=1&b=2'

printf '%s\n' ""
printf '%s\n' "${pass_count} pass, ${fail_count} fail"
[ "${fail_count}" -eq 0 ]
