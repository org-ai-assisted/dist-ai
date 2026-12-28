#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## helper-scripts mount-namespace.sh: a script must see what it mounts through
## sudo, although pam_namespace gives every sudo a mount namespace of its own. It
## restarts itself once for that, children never again, and behaves like a script
## that did not restart.
## Drives the real file in a mount namespace, with a sudo that does what
## pam_namespace does.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

subject="${HELPER_SCRIPTS_REPO:-}/usr/libexec/helper-scripts/mount-namespace.sh"
[ -r "${subject}" ] || { printf '%s\n' "FATAL: not found: ${subject}" >&2; exit 1; }
subject="$(realpath -- "${subject}")"

if [ "${1:-}" != "in-namespace" ]; then
  ## Root needs no user namespace, and a hardened kernel denies it one.
  flags=( --mount --propagation private )
  [ "${EUID}" = "0" ] || flags+=( --user --map-root-user )
  if ! unshare "${flags[@]}" -- true; then
    if [ "${DIST_AI_SKIP_AUTHORIZED:-}" = "1" ]; then
      printf '%s\n' "SKIP: mount namespaces unavailable (authorized)" >&2
      exit 78  ## style-ok: allow-skip: mount namespaces unavailable, orchestrator-authorized
    fi
    printf '%s\n' "FATAL: mount namespaces unavailable and the skip is not authorized (DIST_AI_SKIP_AUTHORIZED=1)" >&2
    exit 1
  fi
  rc=0
  ## Own session: finds every process left behind. Default signals: a caller
  ## that ignores them (nohup) must not decide the signal checks.
  ## Own time limit: the one of the suite does not reach another session.
  setsid --wait env --default-signal=TERM,HUP timeout --kill-after=5 120 unshare "${flags[@]}" -- bash -- "${BASH_SOURCE[0]}" in-namespace || rc="$?"
  exit "${rc}"
fi

## Shared like on a real host. Private first: a mount must not reach the host.
mount --make-rshared /

work="$(mktemp --directory)"
export PRIVATE_TMP="${work}/private-tmp"
# shellcheck disable=SC2317  ## runs via the EXIT trap
cleanup() {
  if mountpoint --quiet "${PRIVATE_TMP}"; then umount --lazy "${PRIVATE_TMP}"; fi
  safe-rm --recursive --force -- "${work}"
}
trap cleanup EXIT

export HOME="${work}/home" RECORD="${work}/record" SUBJECT="${subject}"
export USER=caller LOGNAME=caller TMPDIR="${PRIVATE_TMP}"
unset TMP TEMP TEMPDIR LC_ALL LD_PRELOAD LD_LIBRARY_PATH PYTHONPATH SUDO_USER MOUNT_NAMESPACE_REEXEC
mkdir --parents -- "${HOME}/image" "${work}/bin" "${PRIVATE_TMP}"

stub() {
  cat > "${work}/bin/$1"
  chmod +x -- "${work}/bin/$1"
}
stub sudo <<'EOS'
#!/bin/bash
## Counts only restarts, not the calls of the scripts below.
[[ " $* " != *' unshare '* ]] || printf '%s\n' restart >> "${RECORD}"
while [[ "$1" = --* ]]; do shift; done
propagation=unchanged
[[ "$(findmnt --noheadings --output PROPAGATION --mountpoint / | tail --lines=1)" = *shared* ]] && propagation=slave
export USER=sudo-user LOGNAME=sudo-user SUDO_USER=caller TMPDIR=/root-tmp TMP=/root-tmp
unset PYTHONPATH
umask 022
exec unshare --mount --propagation "${propagation}" -- unmount-private-tmp "$@"
EOS
stub unmount-private-tmp <<'EOS'
#!/bin/bash
if mountpoint --quiet "${PRIVATE_TMP}"; then umount --lazy "${PRIVATE_TMP}"; fi
exec "$@"
EOS
## One mapped user: nothing to switch to.
stub setpriv <<'EOS'
#!/bin/bash
while [[ "$1" = --* ]]; do shift; done
exec "$@"
EOS
stub plain-step <<'EOS'
#!/bin/bash
sudo -- mount --types tmpfs tmpfs "${HOME}/image"
seen=hidden
if mountpoint --quiet "${HOME}/image"; then seen=visible; fi
sudo -- umount "${HOME}/image" 2>/dev/null
printf '%s\n' "${seen} $*" >> "${RECORD}"
EOS
stub step <<'EOS'
#!/bin/bash
source "${SUBJECT}"
mount_namespace_reexec "${HOME}" -- "$0" "$@"
source plain-step
EOS
stub main-script <<'EOS'
#!/bin/bash
source "${SUBJECT}"
mount_namespace_reexec "${HOME}" -- "$0" "$@"
step first
step second
env -i HOME="${HOME}" PATH="${PATH}" RECORD="${RECORD}" SUBJECT="${SUBJECT}" PRIVATE_TMP="${PRIVATE_TMP}" "$(command -v step)" empty environment
EOS
stub run <<'EOS'
#!/bin/bash
source "${SUBJECT}"
mount_namespace_reexec "${HOME}" -- "$0" "$@"
"$@"
exit "$?"
EOS
stub wait-for-signal <<'EOS'
#!/bin/bash
source "${SUBJECT}"
mount_namespace_reexec "${HOME}" -- "$0" "$@"
printf '%s\n' "$$" > "${RECORD}.pid"
while true; do sleep 0.1; done
EOS
export PATH="${work}/bin:${PATH}"

fail=0
check() {
  if [ "$2" = "$3" ]; then
    printf '%s\n' "PASS: $1"
  else
    printf '%s\n' "FAIL: $1: got '$2', expected '$3'"
    fail=1
  fi
}
## check_record NAME EXPECTED COMMAND...: what COMMAND writes to the record.
check_record() {
  local name="$1" expected="$2"
  shift 2
  true > "${RECORD}"
  "$@" || true
  check "${name}" "$(cat -- "${RECORD}")" "${expected}"
}
## check_exit NAME EXPECTED COMMAND...
check_exit() {
  local name="$1" expected="$2" rc=0
  shift 2
  "$@" || rc="$?"
  check "${name}" "${rc}" "${expected}"
}

check_record "the stub hides a mount like pam_namespace does" "hidden plain" plain-step plain
check_record "a script sees its mounts and keeps its arguments" "restart"$'\n'"visible two words *" step "two words" '*'
mkdir -- "${work}/a=b"
cp -- "${work}/bin/step" "${work}/a=b/step"
check_record "a script in a folder with a '=' is found" "restart"$'\n'"visible x" "${work}/a=b/step" x
check_record "children do not restart, even with an empty environment" \
  "restart"$'\n'"visible first"$'\n'"visible second"$'\n'"visible empty environment" main-script

# shellcheck disable=SC2016  ## expands in the script
check_exit "a mount left behind is visible to the script" 0 run bash -c 'sudo -- mount --types tmpfs tmpfs "${HOME}/image" && mountpoint --quiet "${HOME}/image"'
host_rc=0
mountpoint --quiet -- "${HOME}/image" || host_rc="$?"
check "the host does not see the mounts" "${host_rc}" "32"

## A setup that has no effect must not loop.
stub mount <<'EOS'
#!/bin/bash
exit 0
EOS
true > "${RECORD}"
check_exit "a setup without effect fails" 1 run true
check "a setup without effect restarts once" "$(cat -- "${RECORD}")" "restart"
safe-rm --force -- "${work}/bin/mount"
hash -r

check_exit "the exit code is kept" 7 run bash -c 'exit 7'
check "stdin is kept" "$(printf '%s\n' input | run cat)" "input"
# shellcheck disable=SC2016  ## expands in the script
check "the environment is kept" \
  "$(EXTRA='a b' run bash -c 'printf "%s\n" "${USER} ${LOGNAME} ${SUDO_USER-none} ${TMP-none} ${EXTRA} ${MOUNT_NAMESPACE_REEXEC-none} ${TMPDIR}"')" \
  "caller caller none none a b none ${PRIVATE_TMP}"
# shellcheck disable=SC2016  ## expands in the script
check "a variable that sudo removes is kept, the locale of the setup is not" \
  "$(PYTHONPATH=/python run bash -c 'printf "%s\n" "${PYTHONPATH-none} ${LC_ALL-none}"')" "/python none"
stub run-with-unexported <<'EOS'
#!/bin/bash
source "${SUBJECT}"
PYTHONPATH=/not-exported
mount_namespace_reexec "${HOME}" -- "$0" "$@"
printenv PYTHONPATH || printf '%s\n' none
EOS
check "a variable that is not exported stays so" "$(run-with-unexported)" "none"
mkdir -- "${work}/shadow"
printf '%s\n' '#!/bin/bash' 'exit 9' > "${work}/shadow/nice"
chmod +x -- "${work}/shadow/nice"
check_exit "a 'nice' in the PATH of the caller is not used" 0 env PATH="${work}/shadow:${PATH}" "${work}/bin/run" true
check "the umask is kept" "$(umask 027; run bash -c umask)" "0027"
check "the folder is kept" "$(cd -- "${HOME}/image" && run pwd)" "${HOME}/image"
check "a tool found in PATH is kept" "$(run bash -c 'command -v step')" "${work}/bin/step"

mount --types tmpfs tmpfs "${PRIVATE_TMP}"
true > "${PRIVATE_TMP}/file"
check_exit "the stub hides the private folder like pam_namespace does" 1 sudo -- test -e "${PRIVATE_TMP}/file"
check_exit "the private folder is kept" 0 run test -e "${PRIVATE_TMP}/file"
umount --lazy "${PRIVATE_TMP}"

for signal in TERM HUP; do
  safe-rm --force -- "${RECORD}.pid"
  wait-for-signal &
  script_pid="$!"
  for (( i = 0; i < 100; i++ )); do
    [ ! -s "${RECORD}.pid" ] || break
    sleep 0.1
  done
  ## No shell in between that could swallow a signal: the stubs replace themselves,
  ## so the script still has the process id it was started with.
  check "SIG${signal}: the restarted script keeps its process id" "$(cat -- "${RECORD}.pid")" "${script_pid}"
  kill "-${signal}" "${script_pid}"
  rc=0
  wait "${script_pid}" || rc="$?"
  check "SIG${signal} ends the script" "${rc}" "$(( 128 + $(kill -l "${signal}") ))"
done

check "no helper process is left" "$(pgrep --session 0 --full '^sleep 60$' || true)" ""

exit "${fail}"
