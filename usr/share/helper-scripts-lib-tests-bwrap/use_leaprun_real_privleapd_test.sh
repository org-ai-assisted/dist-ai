#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## use_leaprun.sh must complete the privleap handshake. A probe that connects and
## hangs up makes the REAL privleapd log 'get_client_initial_msg: ERROR: Could not
## get message from client', which systemcheck check_journal then reports. A fake
## listener cannot catch that.
##
## Runs the real privleapd, leaprun and shipped helper-scripts.conf as the mapped
## root of an unprivileged bwrap user namespace. No real root, no network.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

script_dir="$(dirname -- "$(readlink --canonicalize -- "$0")")"
# shellcheck source=./bwrap_capability.bash
source "${script_dir}/bwrap_capability.bash"
inner="${script_dir}/use_leaprun_real_privleapd_inner.bash"

[ -v HELPER_SCRIPTS_REPO ] || HELPER_SCRIPTS_REPO=""
[ -v PRIVLEAP_REPO ] || PRIVLEAP_REPO=""
if [ -z "${PRIVLEAP_REPO}" ] && [ -n "${HELPER_SCRIPTS_REPO}" ] \
  && [ -d "${HELPER_SCRIPTS_REPO}/../privleap" ]; then
  PRIVLEAP_REPO="$(readlink --canonicalize -- "${HELPER_SCRIPTS_REPO}/../privleap")"
fi

bwrap_require

for needed in "${inner}" \
  "${HELPER_SCRIPTS_REPO}/usr/libexec/helper-scripts/use_leaprun.sh" \
  "${HELPER_SCRIPTS_REPO}/usr/lib/privleap/conf.d/helper-scripts.conf" \
  "${PRIVLEAP_REPO}/usr/bin/privleapd" \
  "${PRIVLEAP_REPO}/usr/bin/leaprun"; do
  [ -r "${needed}" ] || { printf '%s\n' "FATAL: not readable: '${needed}'" >&2; exit 1; }
done

pass_count=0
fail_count=0
ok() { pass_count=$(( pass_count + 1 )); printf '%s\n' "  ok: $1"; }
notok() { fail_count=$(( fail_count + 1 )); printf '%s\n' "  NOT OK: $1" >&2; }

## privleapd reads this directory too. Usually absent, and then not mountable.
local_conf_args=()
if [ -d /usr/local/etc/privleap/conf.d ]; then
  local_conf_args=( --perms 0755 --tmpfs /usr/local/etc/privleap/conf.d )
fi

work_dir="$(mktemp --directory)"
cleanup() { safe-rm --recursive --force -- "${work_dir}"; }
trap cleanup EXIT

## Runs $1/usr/libexec/helper-scripts/use_leaprun.sh against the real privleapd.
## $1 is a path inside the namespace.
## Sets bwrap_rc, output (what the namespace printed) and probe_log (what
## privleapd logged for the probe).
run_probe() {
  local subject_repo="$1"
  local probe_log_file="${work_dir}/probe.log"
  printf '%s' '' > "${probe_log_file}"
  bwrap_rc=0
  ## Staged at /mnt: the tmpfs mounts below hide the installed copy of the config.
  ## So is work_dir, which they would hide too with TMPDIR in /run or /dev/shm.
  output="$(bwrap --unshare-user --uid 0 --gid 0 --bind / / --dev /dev --proc /proc \
    --tmpfs /mnt \
    --ro-bind "${HELPER_SCRIPTS_REPO}/usr/lib/privleap/conf.d/helper-scripts.conf" /mnt/helper-scripts.conf \
    --perms 0755 --tmpfs /run --perms 0755 --tmpfs /etc/privleap \
    --perms 0755 --tmpfs /usr/lib/privleap/conf.d \
    "${local_conf_args[@]}" \
    --dir /mnt/work --bind "${work_dir}" /mnt/work \
    env HELPER_SCRIPTS_REPO="${subject_repo}" PRIVLEAP_REPO="${PRIVLEAP_REPO}" \
    /usr/bin/bash "${inner}" /mnt/work/probe.log 2>&1)" || bwrap_rc="$?"
  probe_log="$(cat -- "${probe_log_file}")"
}

access_check="is authorized to run action 'leaprun-useable-test'"

## Searches only privleapd's log: use_leaprun.sh could print the same text itself.
## A use_leaprun.sh that tampers with that log is out of scope: this test catches
## mistakes in our own script, not an attack by it.
probe_reached_privleapd() {
  grep --quiet --fixed-strings -- "${access_check}" <<< "${probe_log}"
}

run_probe "${HELPER_SCRIPTS_REPO}"

if [ "${bwrap_rc}" -eq 0 ]; then
  ok "privleapd stayed up"
else
  notok "namespace run failed (exit code ${bwrap_rc}): ${output}"
fi

if grep --quiet --line-regexp --fixed-strings -- 'use_leaprun=yes' <<< "${output}"; then
  ok "use_leaprun='yes' against the real privleapd"
else
  notok "expected use_leaprun=yes; got: ${output}"
fi

## Positive control: without it, a daemon that logged nothing would pass below.
if probe_reached_privleapd; then
  ok "privleapd received and answered the probe"
else
  notok "privleapd did not log the probe's access check: ${probe_log}"
fi

if grep --quiet --extended-regexp -- '(ERROR|WARNING|CRITICAL):' <<< "${probe_log}"; then
  notok "the probe made privleapd log a problem: ${probe_log}"
else
  ok "privleapd logged no problem for the probe"
fi

## A use_leaprun.sh that never contacts privleapd must fail the positive control,
## even when it prints the text privleapd would log.
forged_dir="${work_dir}/forged/usr/libexec/helper-scripts"
mkdir --parents -- "${forged_dir}"
printf '%s\n' 'use_leaprun=yes' "printf '%s\n' \"${access_check}\"" > "${forged_dir}/use_leaprun.sh"
run_probe /mnt/work/forged
if [ "${bwrap_rc}" -ne 0 ] || ! grep --quiet --fixed-strings -- "${access_check}" <<< "${output}"; then
  notok "the forged use_leaprun.sh did not run (exit code ${bwrap_rc}): ${output}"
elif probe_reached_privleapd; then
  notok "a use_leaprun.sh that never contacted privleapd passed the positive control"
else
  ok "text printed by use_leaprun.sh does not count as a privleapd log entry"
fi

printf '%s\n' ""
printf '%s\n' "${pass_count} passed, ${fail_count} failed"
[ "${fail_count}" -eq 0 ]
