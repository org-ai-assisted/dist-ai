#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Regression: helper-scripts lockfile.sh is the per-user single-instance lock
## (flock(1) FLOCKER re-exec) that dist-installer-cli now sources instead of an
## inline holder subshell. Drives the REAL lockfile.sh in its documented execute
## mode -- 'lockfile.sh <key> -- <command>' -- under a private FLOCKER_RUN_DIR_BASE
## (a test tmpdir), so the lock lives there, not under the real /run/flocker. No
## root, no network.
##
## Assertions (each a canary -- a missing subject is FATAL, never a skip):
##   1. a FREE lock is acquired and the command runs;
##   2. a second acquirer is REFUSED while the lock is held (confirmed by a DIRECT
##      flock probe, not by message text) -- the no-double-start guarantee;
##   3. after the holder exits the lock is re-acquirable;
##   4. flock --close: a backgrounded grandchild that OUTLIVES the locked command
##      (the real dist-installer-cli case: a detached VirtualBox GUI) does NOT pin
##      the lock. Without --close the grandchild inherits the lock fd and this
##      FAILS -- the canary that keeps --close load-bearing.
##   5. SOURCED self-lock under strict mode (errexit/errtrace + an ERR trap) refuses
##      a held lock CLEANLY: exit 75 (EX_TEMPFAIL), NO ERR-trap abort, body not run.
##      This is the systemcheck regression -- a bare pre-check 'flock' fired the
##      sourcing script's ERR trap (a spurious error dialog), so the lock was
##      disabled. FAILS on the old code (ERR trap fires, exit != 75).
##   6. The xtrace re-exec must PRESERVE errexit. Run under SHELLOPTS=errexit:xtrace
##      wrapping 'false; <sentinel>': the sentinel must NOT be created and exit must
##      be non-zero. The old code captured SHELLOPTS via $(shellopts_with_xtrace) --
##      a command-substitution subshell that, without inherit_errexit (this no-strict
##      helper sets none), UNSETS errexit, so the re-exec'd command ran FAIL-OPEN and
##      'false' did NOT abort it. FAILS on the old code (sentinel created, exit 0).
##
## Exit: 0 pass | 1 fail.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

## Execute mode needs these unset so lockfile.sh treats "${1}" as the lock key and
## performs the FLOCKER re-exec.
unset LOCK_NAME FLOCKER 2>/dev/null || true

test_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
## usr/share/helper-scripts-lib-tests -> repo root is three levels up (installed: '/').
repo="${DIST_AI_REPO:-${test_dir}/../../..}"
proc_lib="${repo}/usr/share/dist-ai-tests-common/proc-lib.bash"
[ -r "${proc_lib}" ] || { printf '%s\n' "FATAL: proc-lib.bash not found: ${proc_lib}" >&2; exit 1; }
# shellcheck source=../dist-ai-tests-common/proc-lib.bash
. "${proc_lib}"

## Subject: the shipped lockfile.sh. HELPER_SCRIPTS_REPO (empty when testing the
## installed package) prefixes the path -- empty -> '/usr/libexec/...', a checkout
## -> '<repo>/usr/libexec/...'.
hs_root="${HELPER_SCRIPTS_REPO:-}"
subject="${hs_root}/usr/libexec/helper-scripts/lockfile.sh"
if [ ! -r "${subject}" ]; then
   printf '%s\n' "FATAL: lockfile.sh not readable: '${subject}'" >&2
   printf '%s\n' "set HELPER_SCRIPTS_REPO to a helper-scripts checkout." >&2
   exit 1
fi

work="$(mktemp --directory)"
## Private lock base so the lock lives here, not under the real /run/flocker.
## lockfile.sh only self-creates the per-uid dir when run as root; as a non-root
## test we pre-create it (test-user-owned, 0700) so the '-O' ownership gate passes
## -- the same shape the per-uid-runtime-mount primitive yields in production.
euid="$(id --user)"
export FLOCKER_RUN_DIR_BASE="${work}/flockerbase"
mkdir --mode=0711 -- "${FLOCKER_RUN_DIR_BASE}"
mkdir --mode=0700 -- "${FLOCKER_RUN_DIR_BASE}/${euid}"

holder_pid=""
gchild_pid=""
# shellcheck disable=SC2317  # reached only via the EXIT trap
cleanup() {
   ## End every process we started; each guard tolerates an already-gone target so
   ## errexit cannot abort the trap before the work dir is removed. The holder holds
   ## the lock fd directly (no child), so SIGKILL releases it with nothing orphaned.
   if [ -n "${holder_pid}" ]; then kill -s KILL -- "${holder_pid}" 2>/dev/null || true; fi
   if [ -n "${gchild_pid}" ]; then kill -s KILL -- "${gchild_pid}" 2>/dev/null || true; fi
   safe-rm --recursive --force -- "${work}" || true
}
trap cleanup EXIT

## Keys with no '_' '/' '.' so lockfile.sh's path substitution is an identity and
## the lock file path is predictable for a direct flock probe.
key_one="guardkeyone"
key_two="guardkeytwo"
lockfile_one="${FLOCKER_RUN_DIR_BASE}/${euid}/${key_one}"

pass_count=0
fail_count=0
ok() {
   printf '%s\n' "PASS: ${1}"
   pass_count=$(( pass_count + 1 ))
}
notok() {
   printf '%s\n' "FAIL: ${1}" >&2
   [ -n "${2:-}" ] && printf '%s\n' "      ${2}" >&2
   fail_count=$(( fail_count + 1 ))
}

## Does a DIRECT, independent flock probe find the lock held? (true = held.)
lock_held() {
   [ -e "${lockfile_one}" ] && ! flock --exclusive --nonblock "${lockfile_one}" true 2>/dev/null
}

## Wait until a backgrounded holder has ACTUALLY acquired its lock: its ready file
## (written only AFTER the flock) exists AND a direct probe confirms the lock held.
## Bounded by the holder's liveness (a dead holder = setup failure, return 1) and a
## generous safety cap. A fixed short spin flaked under CPU saturation: the holder
## subshell was scheduled late, the spin fell through with the lock NOT yet held, and
## the contender then acquired the free lock -- misreported as a subject regression.
wait_holder_ready() {
   local ready="${1}" lockpath="${2}" pid="${3}"
   for _ in $(seq 1 600); do
      if [ -e "${ready}" ] && [ -e "${lockpath}" ] \
         && ! flock --exclusive --nonblock "${lockpath}" true 2>/dev/null; then
         return 0
      fi
      if proc_dead "${pid}"; then
         return 1
      fi
      sleep 0.05
   done
   return 1
}

## --- Assertion 1: lockfile.sh acquires a free lock and runs the command -------
## This also creates the key_one lock file (inside the pre-created per-uid dir)
## that the holder below opens directly.
if bash "${subject}" "${key_one}" -- true >/dev/null 2>&1; then
   ok "free lock acquired and command ran"
else
   notok "lockfile.sh failed to acquire a free lock"
fi

## --- Assertion 2: a second acquirer is refused while the lock is held ---------
## The holder holds the lock DIRECTLY on its own fd, then execs 'sleep' so it keeps
## that fd open with no child -- SIGKILL releases the lock immediately and orphans
## nothing. The fd is opened INSIDE the subshell, so neither this shell nor the
## acquirers under test inherit it.
ready_one="${work}/holder_one.ready"
## style-ok: allow-exec -- the holder execs 'sleep' so the lock-holder is a single
## killable PID holding the fd, leaving no orphaned child to pin the lock.
( exec {hf}>"${lockfile_one}"; flock --exclusive --nonblock "${hf}" || exit 1; touch -- "${ready_one}"; exec sleep 3600 ) &
holder_pid="$!"
## Drop it from the job table so bash does not print an async "Killed" notice when
## we SIGKILL it below; liveness is polled via proc_dead (/proc), not wait.
disown "${holder_pid}" 2>/dev/null || true

if wait_holder_ready "${ready_one}" "${lockfile_one}" "${holder_pid}"; then
   contend_rc=0
   bash "${subject}" "${key_one}" -- true >/dev/null 2>&1 || contend_rc=$?
   ## Exit MUST be 75 (EX_TEMPFAIL -- the conventional 'resource busy, retry later'
   ## code), not merely non-zero, so a regression to flock's generic default (1) or a
   ## dropped --conflict-exit-code is caught.
   if [ "${contend_rc}" -eq 75 ] && lock_held; then
      ok "second acquirer refused while the lock is held (exit 75 EX_TEMPFAIL)"
   else
      notok "second acquirer not refused with exit 75 while the lock is held" "contend_rc=${contend_rc}"
   fi
else
   notok "assertion 2 setup: holder never established the lock (inconclusive)" "holder_pid=${holder_pid}"
fi

## --- Assertion 3: re-acquirable after the holder exits ------------------------
if [ -n "${holder_pid}" ]; then kill -s KILL -- "${holder_pid}" 2>/dev/null || true; fi
for _ in $(seq 1 200); do
   proc_dead "${holder_pid}" && break
   sleep 0.05
done
holder_pid=""

reacq_rc=0
bash "${subject}" "${key_one}" -- true >/dev/null 2>&1 || reacq_rc=$?
if [ "${reacq_rc}" -eq 0 ]; then
   ok "lock re-acquirable after the holder exits"
else
   notok "lock not re-acquirable after the holder exits"
fi

## --- Assertion 4: flock --close -- a detached grandchild must not pin the lock
## The locked command spawns a background grandchild that outlives it, then exits.
## With flock --close the grandchild never inherits the lock fd, so the lock frees
## the moment the command exits; without --close the grandchild pins it.
pidfile="${work}/gchild.pid"
bash "${subject}" "${key_two}" -- bash -c "sleep 3600 & printf '%s' \"\${!}\" > '${pidfile}'; exit 0"
gchild_pid="$(cat -- "${pidfile}" 2>/dev/null || true)"

if [ -z "${gchild_pid}" ] || proc_dead "${gchild_pid}"; then
   ## The grandchild must be alive, or the canary proves nothing.
   notok "detached grandchild not alive after command exit -- canary vacuous" "pid='${gchild_pid}'"
else
   free_rc=0
   bash "${subject}" "${key_two}" -- true >/dev/null 2>&1 || free_rc=$?
   if [ "${free_rc}" -eq 0 ]; then
      ok "lock free after command exit though detached grandchild (pid ${gchild_pid}) lives -- flock --close verified"
   else
      proc_diag "detached-grandchild" "${gchild_pid}"
      notok "detached grandchild pinned the lock -- flock --close missing or ineffective"
   fi
fi

## --- Assertion 5: SOURCED self-lock under strict mode refuses cleanly ----------
## The systemcheck regression. A script that SOURCES lockfile.sh under
## errexit/errtrace with an ERR trap must, when the lock is held, exit 75 via the
## authoritative exec'd flock -- NOT abort through its ERR trap. The old bare
## pre-check 'flock' failed under errexit and fired the trap (a spurious error
## dialog), which is why the lock was disabled in systemcheck.
key_src="guardkeysource"
lockfile_src="${FLOCKER_RUN_DIR_BASE}/${euid}/${key_src}"

## Hold the key_src lock directly (same fd-holder pattern as assertion 2); the '>'
## redirect creates the lock file, so no prior lockfile.sh run is needed. The ready
## file is written AFTER the flock so the contender runs only once the lock is truly
## held (a fixed spin flaked under CPU saturation -- see wait_holder_ready).
ready_src="${work}/holder_src.ready"
( exec {hf}>"${lockfile_src}"; flock --exclusive --nonblock "${hf}" || exit 1; touch -- "${ready_src}"; exec sleep 3600 ) &
holder_pid="$!"
disown "${holder_pid}" 2>/dev/null || true
holder_src_ready=0
if wait_holder_ready "${ready_src}" "${lockfile_src}" "${holder_pid}"; then
   holder_src_ready=1
fi

## Contender: a strict-mode script that SOURCES the real lockfile.sh with
## LOCK_NAME=key_src (locking the held key). Its ERR trap prints a marker and exits
## 42; a clean refusal instead exits 75 with neither the trap marker nor the
## post-source body ('PROCEEDED') having run.
src_caller="${work}/selflock_caller.sh"
cat > "${src_caller}" <<EOF
#!/bin/bash
set -o errexit -o nounset -o pipefail -o errtrace
shopt -s inherit_errexit
trap 'printf "ERRTRAP\n" >&2; exit 42' ERR
export LOCK_NAME='${key_src}'
source '${subject}'
printf 'PROCEEDED\n'
EOF
chmod +x -- "${src_caller}"

if [ "${holder_src_ready}" -eq 1 ]; then
   src_out="${work}/selflock.out"
   src_rc=0
   "${src_caller}" >"${src_out}" 2>&1 || src_rc=$?

   if [ "${src_rc}" -eq 75 ] \
      && ! grep --quiet 'ERRTRAP' -- "${src_out}" \
      && ! grep --quiet 'PROCEEDED' -- "${src_out}"; then
      ok "sourced self-lock under strict mode refused cleanly (exit 75, no ERR-trap abort)"
   else
      notok "sourced self-lock mishandled a held lock -- bug #1 regression" \
         "src_rc=${src_rc} out=[$(tr '\n' '|' < "${src_out}" 2>/dev/null || true)]"
   fi
else
   notok "assertion 5 setup: holder never established the lock (inconclusive)" "holder_pid=${holder_pid}"
fi

if [ -n "${holder_pid}" ]; then kill -s KILL -- "${holder_pid}" 2>/dev/null || true; fi
holder_pid=""

## --- Assertion 6: the xtrace re-exec preserves errexit (no fail-open) ----------
## Drive lockfile.sh in execute/wrap mode under SHELLOPTS=errexit:xtrace (set via
## 'env' so bash applies it at startup, sidestepping the readonly-SHELLOPTS pitfall
## of a bare prefix assignment). The wrapped command runs 'false' then touches a
## sentinel; with errexit preserved through the re-exec, 'false' aborts and the
## sentinel is never created. On the old $(...)-capture code errexit was stripped in
## the comsub subshell, so the command ran fail-open and created the sentinel.
key_errexit="guardkeyerrexit"
sentinel="${work}/errexit_reached"
safe-rm --force -- "${sentinel}" 2>/dev/null || true
errexit_rc=0
env SHELLOPTS=errexit:xtrace bash "${subject}" "${key_errexit}" -- \
   bash -c "false; touch -- '${sentinel}'" >/dev/null 2>&1 || errexit_rc=$?
sentinel_state="absent"
[ -e "${sentinel}" ] && sentinel_state="created"
if [ "${sentinel_state}" = "absent" ] && [ "${errexit_rc}" -ne 0 ]; then
   ok "xtrace re-exec preserves errexit (command fail-closed, exit ${errexit_rc})"
else
   notok "xtrace re-exec ran fail-open -- SHELLOPTS lost errexit" \
      "errexit_rc=${errexit_rc} sentinel=${sentinel_state}"
fi

printf '%s\n' ""
printf '%s\n' "===== lockfile.sh: ${pass_count} pass, ${fail_count} fail ====="
[ "${fail_count}" -eq 0 ]
