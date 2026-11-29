#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Regression: the msgcollector CLIENT must NOT launch the progress bar itself.
## The GUI progress bar is now rendered by the msgdispatcher session daemon (same
## path as popups/dialogs), so a confined caller (e.g. systemcheck under a
## systemd --user W^X sandbox) needs no DISPLAY/WAYLAND_DISPLAY/XAUTHORITY. The
## client only drops request files + a '<id>_<idx>_progressbarx_done' sentinel.
##
## Drives the REAL msgcollector end-to-end with a 'yad' stub on PATH. The OLD
## behavior ran 'msgprogressbar ... & disown' in the caller's process tree, which
## exec'd yad -- so on old code the stub fires (capture appears) and no sentinel
## is written. Both assertions below therefore FAIL on the pre-change tree and
## pass only once rendering moved to the daemon.
##
## Subject resolution follows the dist-ai convention: scripts under test live at
## ${MSGCOLLECTOR_REPO:-}/usr/libexec/msgcollector/... (unset -> /usr/libexec).

set -o errexit
set -o nounset
set -o errtrace
set -o pipefail
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

[ -v MSGCOLLECTOR_REPO ] || MSGCOLLECTOR_REPO=""
msgcollector_libexec="${MSGCOLLECTOR_REPO}/usr/libexec/msgcollector"
## Scripts resolve siblings (msgcollector_shared, check, msgfallbacks) via
## MSGCOLLECTOR_PATH; default it to the checkout for a direct run.
[ -v MSGCOLLECTOR_PATH ] || MSGCOLLECTOR_PATH="${MSGCOLLECTOR_REPO}"
export MSGCOLLECTOR_PATH

if [ ! -r "${msgcollector_libexec}/msgcollector" ]; then
  printf '%s\n' "$0: FATAL: msgcollector not found at '${msgcollector_libexec}/msgcollector'" >&2
  printf '%s\n' "$0: set MSGCOLLECTOR_REPO to a msgcollector checkout, or install the package" >&2
  exit 1
fi

PASS=0
FAIL=0

pass() {
  printf '%s\n' "$0: PASS: $1"
  PASS=$(( PASS + 1 ))
}

fail() {
  printf '%s\n' "$0: FAIL: $1" >&2
  FAIL=$(( FAIL + 1 ))
}

XDG_RUNTIME_DIR="$(mktemp --directory)"
export XDG_RUNTIME_DIR

stub_dir="$(mktemp --directory)"

test_cleanup_handler() {
  ## Invoked via trap, not called directly.
  # shellcheck disable=SC2317
  safe-rm --recursive --force -- "${XDG_RUNTIME_DIR}" "${stub_dir}"
}
trap test_cleanup_handler EXIT

## Resolve the run dir the same way msgcollector does.
# shellcheck disable=SC1091
source "${msgcollector_libexec}/msgcollector_shared"
folder_init
## msgcollector_run_dir (= ${XDG_RUNTIME_DIR}/msgcollector) is assigned by the
## sourced folder_init above; bind it to a locally-assigned name for clarity.
# shellcheck disable=SC2154
run_dir="${msgcollector_run_dir}"

## A 'yad' stub that records it was launched. Only the OLD client path (which
## spawned msgprogressbar -> yad) can trigger it. SC2016: the body is LITERAL;
## its $-expansions run when the stub is executed, not here.
# shellcheck disable=SC2016
{
  printf '%s\n' '#!/bin/bash'
  printf '%s\n' 'printf "yad-launched\n" > "${YAD_CAPTURE}"'
  printf '%s\n' 'exit 0'
} > "${stub_dir}/yad"
chmod u+rwx -- "${stub_dir}/yad"

identifier="pbclienttest"
progressbaridx="pbclientidx"
yad_capture="${stub_dir}/yad_launched"
sentinel="${run_dir}/${identifier}_${progressbaridx}_progressbarx_done"
body="${run_dir}/${identifier}_${progressbaridx}_progressbarx"
parentpid_file="${run_dir}/${identifier}_${progressbaridx}_parentpid"

## DISPLAY=:99 forces GUI mode (so the OLD code would have reached yad via the
## PATH stub); the new client never execs yad regardless. --done is what every
## real caller (systemcheck, check_tor_bootstrap, update-torbrowser) passes: it
## makes append_to_file write the _progressbarx_done sentinel that triggers the
## daemon. The client must NOT also touch that sentinel itself -- a second
## close_write dispatches the bar twice.
DISPLAY=:99 YAD_CAPTURE="${yad_capture}" PATH="${stub_dir}:${PATH}" \
  "${msgcollector_libexec}/msgcollector" \
    --progressbarx \
    --identifier "${identifier}" \
    --progressbaridx "${progressbaridx}" \
    --progressbartitlex "Client Title" \
    --message "client progress" \
    --parentpid "0000000000" \
    --done

## The client exits immediately; on OLD code the disowned msgprogressbar -> yad
## runs async. Give it a bounded window to fire so the canary (old code) is
## reliably caught, then assert it did not.
for _ in $(seq 1 60); do
  [ -f "${yad_capture}" ] && break
  sleep 0.1
done

if [ -f "${sentinel}" ]; then
  pass "client writes the _progressbarx_done dispatch sentinel"
else
  fail "client did NOT write the _progressbarx_done sentinel (daemon would never render)"
fi

if [ -f "${body}" ] && [ -f "${parentpid_file}" ]; then
  pass "client still drops the _progressbarx body and _parentpid for the daemon"
else
  fail "client did not drop _progressbarx body and/or _parentpid"
fi

if [ ! -f "${yad_capture}" ]; then
  pass "client execs no yad (no GUI env needed in the caller)"
else
  fail "client exec'd yad itself (progress bar not moved to the daemon)"
fi

## A progress bar created with an EMPTY (omitted) message must STILL create the
## body file: an empty progress message is valid (msgprogressbar renders its
## fallback and --progressx updates drive the bar), and the daemon keys rendering
## on a regular body file. If the client writes the body only for a non-empty
## message, an empty-message bar leaves no body and the daemon's [ -f body ] guard
## silently drops it.
empty_id="pbemptytest"
empty_idx="pbemptyidx"
empty_body="${run_dir}/${empty_id}_${empty_idx}_progressbarx"
DISPLAY=:99 YAD_CAPTURE="${stub_dir}/yad_empty" PATH="${stub_dir}:${PATH}" \
  "${msgcollector_libexec}/msgcollector" \
    --progressbarx \
    --identifier "${empty_id}" \
    --progressbaridx "${empty_idx}" \
    --progressbartitlex "Empty Message Bar" \
    --parentpid "0000000000" \
    --done
if [ -f "${empty_body}" ]; then
  pass "client creates the body file even for an empty message (daemon can render it)"
else
  fail "client wrote no body for an empty-message bar; daemon's [ -f body ] guard would drop it"
fi

## A fifo planted at the body path (by another same-uid process sharing the spool)
## must NOT hang the client: a bare '>' opening a readerless fifo blocks forever.
## The client unlinks first, so it writes a regular file and returns promptly. Assert
## rc 0 (prompt SUCCESS), not merely "not 124": --kill-after makes a SIGTERM-ignoring
## hang exit 137, so only rc 0 proves the client did not block. '! -L' so a symlink is
## not mistaken for the expected regular file ('-f'/'-p' both dereference).
fifo_id="pbfifotest"
fifo_idx="pbfifoidx"
fifo_body="${run_dir}/${fifo_id}_${fifo_idx}_progressbarx"
mkfifo -- "${fifo_body}"
fifo_rc=0
DISPLAY=:99 YAD_CAPTURE="${stub_dir}/yad_fifo" PATH="${stub_dir}:${PATH}" \
  timeout --kill-after=10 10 "${msgcollector_libexec}/msgcollector" \
    --progressbarx \
    --identifier "${fifo_id}" \
    --progressbaridx "${fifo_idx}" \
    --progressbartitlex "Fifo Body Bar" \
    --message "fifo progress" \
    --parentpid "0000000000" \
    --done || fifo_rc="$?"
if [ "${fifo_rc}" = "0" ] && [ -f "${fifo_body}" ] && [ ! -p "${fifo_body}" ] && [ ! -L "${fifo_body}" ]; then
  pass "client does not hang on a planted fifo body; replaces it with a regular file"
else
  fail "client hung on or kept a planted fifo body (rc=${fifo_rc})"
fi

## A symlink OR hard link planted at the body path must NOT be followed: a bare '>'
## through it truncates/creates the victim (a confined caller leveraging an unconfined
## one). The client unlinks the planted path first, so the victim stays byte-identical
## and the body becomes a FRESH regular file. Byte-identity is checked with cmp (not
## $(cat), which strips trailing newlines and would miss a newline-only change) plus a
## distinct-inode test ('! -ef'), which catches the hard-link case cmp alone could miss.
check_planted_body_not_followed() {
  ## $1 = label (symlink|hardlink); $2 = identifier.
  local label="$1" vid="$2"
  local vidx="${vid}idx"
  local vbody="${run_dir}/${vid}_${vidx}_progressbarx"
  ## Victim in run_dir so a hard link to it is always same-filesystem.
  local victim="${run_dir}/${vid}_victim"
  local victim_ref="${stub_dir}/${vid}_victim_ref"
  printf '%s\n' "SECRET-DO-NOT-TRUNCATE" > "${victim}"
  cp -- "${victim}" "${victim_ref}"
  if [ "${label}" = "symlink" ]; then
    ln -s -- "${victim}" "${vbody}"
  else
    ln -- "${victim}" "${vbody}"
  fi
  DISPLAY=:99 YAD_CAPTURE="${stub_dir}/yad_${vid}" PATH="${stub_dir}:${PATH}" \
    "${msgcollector_libexec}/msgcollector" \
      --progressbarx \
      --identifier "${vid}" \
      --progressbaridx "${vidx}" \
      --progressbartitlex "Victim Body Bar" \
      --message "victim progress" \
      --parentpid "0000000000" \
      --done
  if cmp -s -- "${victim}" "${victim_ref}" \
    && [ -f "${vbody}" ] && [ ! -L "${vbody}" ] && [ ! "${vbody}" -ef "${victim}" ]; then
    pass "client does not follow a planted ${label} body; victim untouched"
  else
    fail "client followed a planted ${label} body; victim modified or body not fresh"
  fi
}
check_planted_body_not_followed "symlink" "pbsymtest"
check_planted_body_not_followed "hardlink" "pbhltest"

printf '%s\n' "$0: Results: ${PASS} passed, ${FAIL} failed"
if [ "${FAIL}" -ne "0" ]; then
  exit 1
fi
exit 0
