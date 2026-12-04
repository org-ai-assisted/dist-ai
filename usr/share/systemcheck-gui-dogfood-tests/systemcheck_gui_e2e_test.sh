#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Hostless unit guards for systemcheck-gui-e2e.sh's two false-green defenses:
##   N1 verify_display_tall -- a silently-unapplied tall wlr-randr mode must FAIL, so a
##      clipped popup (still > the h>300 gate) is never published as a real capture.
##   N3 cleanup -- a failed user-manager env teardown must be surfaced (WARN), not
##      swallowed by `|| true`, so a capture is never reported over a broken GUI service.
## Sources the REAL script (no synthetic copy) and drives the two functions with stubs.
## Each assertion carries a CANARY (the inverse input must pass) so it cannot go insensitive.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

## Resolve the subject (checkout sibling, else installed). A missing subject is a packaging
## bug in this own-component run, not an optional target -> FATAL.
subject="$(dirname -- "$(readlink --canonicalize -- "$0")")/../systemcheck-gui-dogfood/systemcheck-gui-e2e.sh"
if [ ! -r "${subject}" ]; then
  subject='/usr/share/systemcheck-gui-dogfood/systemcheck-gui-e2e.sh'
fi
if [ ! -r "${subject}" ]; then
  printf '%s\n' "FATAL: systemcheck-gui-e2e.sh not found (looked beside the test and in /usr/share)" >&2
  exit 1
fi

test_failures=0
pass_count=0
pass() {
  pass_count=$(( pass_count + 1 ))
  printf '%s\n' "PASS: $*"
}
fail() {
  test_failures=$(( test_failures + 1 ))
  printf '%s\n' "FAIL: $*" >&2
}

workdir="$(mktemp --directory)"
stubdir="${workdir}/stubs"
mkdir --parents -- "${stubdir}"
## Named distinctly: the sourced subject defines its OWN cleanup(), which would shadow a
## test cleanup() of the same name.
test_cleanup() { safe-rm --recursive --force -- "${workdir}"; }
trap test_cleanup EXIT

## Stubs on PATH: wlr-randr/grim succeed; identify reports the height we dictate via env;
## sleep is instant so the settle wait does not slow the test. systemctl's unset-environment
## fails only when told to.
cat > "${stubdir}/wlr-randr" <<'EOF'
#!/bin/bash
exit 0
EOF
cat > "${stubdir}/grim" <<'EOF'
#!/bin/bash
[ "${STUB_GRIM_FAIL:-no}" = 'yes' ] && exit 1
## create the probe file grim is told to write (its last arg), so the subject's rm-then-capture
## leaves a real file for identify.
printf '' > "${!#}" 2>/dev/null || true
exit 0
EOF
cat > "${stubdir}/identify" <<'EOF'
#!/bin/bash
printf '%s\n' "${STUB_PROBE_H:-0}"
EOF
cat > "${stubdir}/sleep" <<'EOF'
#!/bin/bash
exit 0
EOF
cat > "${stubdir}/systemctl" <<'EOF'
#!/bin/bash
for arg in "$@"; do
  case "${arg}" in
    unset-environment)
      [ "${STUB_SYSTEMCTL_FAIL_UNSET:-no}" = 'yes' ] && exit 1
      ;;
  esac
done
## Record the full argv when a test asks (default off), so a test can assert whether a
## given systemctl call (e.g. a daemon restart) was issued.
if [ -n "${STUB_SYSTEMCTL_RECORD:-}" ]; then
  printf '%s\n' "$*" >> "${STUB_SYSTEMCTL_RECORD}"
fi
exit 0
EOF
## mktemp: delegates to the real tool, EXCEPT when armed (STUB_MKTEMP_FAIL_STASH=yes) it fails
## ONLY the stash-dir creation, to force stash_gui_spool's fail-closed branch in S2 Gf.
cat > "${stubdir}/mktemp" <<'EOF'
#!/bin/bash
if [ "${STUB_MKTEMP_FAIL_STASH:-no}" = 'yes' ]; then
  case "$*" in *dogfood-stash*) exit 1 ;; esac
fi
exec /usr/bin/mktemp "$@"
EOF
chmod u+rwx -- "${stubdir}"/*
PATH="${stubdir}:${PATH}"

# shellcheck source=../systemcheck-gui-dogfood/systemcheck-gui-e2e.sh
source "${subject}"

## --- N1: verify_display_tall --------------------------------------------------
## A short live-display height (mode did NOT apply) must fail the check, so the clipped
## popup that would still clear the h>300 gate is never captured.
export STUB_PROBE_H=720
n1_rc=0
verify_display_tall "${workdir}" 2600 >/dev/null 2>&1 || n1_rc="$?"
if [ "${n1_rc}" -ne 0 ]; then
  pass "N1: a short display height (unapplied tall mode) fails verify_display_tall"
else
  fail "N1: verify_display_tall passed a 720 display for a 2600 request (clipped-capture false green)"
fi
## CANARY: the real tall height passes -- proves the check is not simply always-fail.
export STUB_PROBE_H=2600
n1c_rc=0
verify_display_tall "${workdir}" 2600 >/dev/null 2>&1 || n1c_rc="$?"
if [ "${n1c_rc}" -eq 0 ]; then
  pass "canary: verify_display_tall passes when the tall mode did apply"
else
  fail "canary: verify_display_tall rejected a correct 2600 display (rc=${n1c_rc})"
fi
## A height BELOW the requested mode fails even if it clears the OLD 3/4 floor (2048 >= 1950 for
## a 2600 request) -- a clipped-but-tall display must not pass as the full tall mode.
export STUB_PROBE_H=2048
n1t_rc=0
verify_display_tall "${workdir}" 2600 >/dev/null 2>&1 || n1t_rc="$?"
if [ "${n1t_rc}" -ne 0 ]; then
  pass "N1: a 2048 display for a 2600 request fails (threshold is >=want_h, not a lax 3/4 floor)"
else
  fail "N1: verify_display_tall passed a 2048 display for 2600 (lax 3/4 threshold still live)"
fi
## A non-numeric identify result must fail closed -- a bare `[ ${ph} -lt N ]` exits 2 on
## non-numeric input, which an `if` reads as false, i.e. "tall enough" (fail-open).
export STUB_PROBE_H="not-a-number"
n1n_rc=0
verify_display_tall "${workdir}" 2600 >/dev/null 2>&1 || n1n_rc="$?"
if [ "${n1n_rc}" -ne 0 ]; then
  pass "N1: a non-numeric probe height fails closed (not read as tall)"
else
  fail "N1: verify_display_tall passed a non-numeric height (fail-open numeric test still live)"
fi
## A failed grim capture must fail closed, not read a stale/absent probe as the live height.
export STUB_PROBE_H=2600
export STUB_GRIM_FAIL=yes
n1g_rc=0
verify_display_tall "${workdir}" 2600 >/dev/null 2>&1 || n1g_rc="$?"
if [ "${n1g_rc}" -ne 0 ]; then
  pass "N1: a failed grim capture fails closed (capture failure not ignored)"
else
  fail "N1: verify_display_tall passed despite grim failing (ignored-capture-failure still live)"
fi
unset STUB_GRIM_FAIL
## An over-wide all-digit height (corrupted/concatenated identify output) overflows bash's
## 64-bit `[ -lt ]` (exits 2 -> fail-open). It is all-digits so the numeric case accepts it;
## the digit-length guard must still reject it.
export STUB_PROBE_H=99999999999999999999
n1w_rc=0
verify_display_tall "${workdir}" 2600 >/dev/null 2>&1 || n1w_rc="$?"
if [ "${n1w_rc}" -ne 0 ]; then
  pass "N1: an over-wide numeric height fails closed (no [ -lt ] overflow fail-open)"
else
  fail "N1: verify_display_tall passed a >64-bit height (overflow fail-open still live)"
fi

## --- N3: a failed env teardown is surfaced via the ${out}/teardown-failed marker ----------
## The payload must still exit 0 so `sandbox run --sync-pull` brings ./out back (10-F5); cleanup
## surfaces a broken teardown by dropping ${out}/teardown-failed (the wrapper turns that into a
## run failure) AND a WARN -- never a swallowed WARN that reads as a clean capture. saved_show
## empty -> the restore loop takes the unset-environment branch; make that fail. labwc_pid empty
## -> kill block skipped. `out` is the subject's module global; point it at a writable scratch.
out="${workdir}/n3out"
mkdir --parents -- "${out}"
env_wired="yes"
saved_show=""
labwc_pid=""
export STUB_SYSTEMCTL_FAIL_UNSET=yes
n3_warn="$(cleanup 2>&1 >/dev/null || true)"
if [ -f "${out}/teardown-failed" ] && grep --quiet 'WARN' <<< "${n3_warn}"; then
  pass "N3: a failed env teardown drops the teardown-failed marker and WARNs (surfaced, not swallowed)"
else
  fail "N3: cleanup did not surface a failed unset-environment (marker=$([ -f "${out}/teardown-failed" ] && printf '%s' yes || printf '%s' no); no false green allowed)"
fi
## The failure path must NOT drop the positive teardown-ok confirmation: its absence is exactly
## what lets the wrapper fail closed when the negative marker cannot be written.
if [ ! -e "${out}/teardown-ok" ]; then
  pass "N3: a failed teardown writes no teardown-ok confirmation"
else
  fail "N3: a failed teardown wrongly dropped teardown-ok (would mask the failure as clean)"
fi
## CANARY: a clean teardown drops NO failure marker, emits no WARN, AND drops the positive
## teardown-ok confirmation the wrapper requires -- proves both are condition-driven.
safe-rm --force -- "${out}/teardown-failed"
export STUB_SYSTEMCTL_FAIL_UNSET=no
n3c_warn="$(cleanup 2>&1 >/dev/null || true)"
if [ ! -f "${out}/teardown-failed" ] && ! grep --quiet 'WARN' <<< "${n3c_warn}"; then
  pass "canary: a clean env teardown drops no failure marker and no WARN"
else
  fail "canary: a clean teardown dropped a failure marker or WARNed (not condition-driven)"
fi
if [ -f "${out}/teardown-ok" ]; then
  pass "N3: a clean teardown drops the positive teardown-ok confirmation"
else
  fail "N3: a clean teardown left no teardown-ok marker (wrapper would fail-close a good run, or a lost negative marker would read clean)"
fi

## --- N3b: cleanup issues NO daemon restart when the env was never wired (env_wired=no) --------
## The data-loss half of S2 Ge: a stash-fail abort leaves env_wired=no, and cleanup must then NOT
## `systemctl restart msgcollector-gui.service`. If it did, msgdispatcher's startup
## parse_existing_files would dispatch AND unlink the user's still-queued spool pair (drawn onto the
## about-to-be-killed headless display, then deleted) -- silent popup loss. Guards cleanup's
## env_wired gate so the restart can never fire on a run that did not wire the env.
n3b_rec="${workdir}/n3b-systemctl-calls"
printf '%s' '' > "${n3b_rec}"
export STUB_SYSTEMCTL_RECORD="${n3b_rec}"
out="${workdir}/n3bout"
mkdir --parents -- "${out}"
env_wired="no"; saved_show=""; labwc_pid=""; teardown_failed="no"; gui_spool_stash=""
cleanup >/dev/null 2>&1 || true
unset STUB_SYSTEMCTL_RECORD
if grep --quiet 'restart msgcollector-gui.service' -- "${n3b_rec}"; then
  fail "N3b: cleanup restarted the daemon though env_wired=no -- a stash-fail abort would make the restart consume+delete the user's queued popups"
else
  pass "N3b: cleanup issues no daemon restart when env_wired=no (a stash-fail abort cannot consume the user's queue)"
fi

## --- S1: socket_live (a stale wayland socket must not count as our display) ---
## A stale leftover socket still passes -S, so the pre-run snapshot and the discovery
## loop gate on socket_live: a HELD companion `<name>.lock` means a real compositor is
## behind it. flock here is the REAL flock (not stubbed).
s_sock="${workdir}/wayland-9"
s_lock="${s_sock}.lock"

## stale: a lock file no one holds -> NOT live.
touch -- "${s_lock}"
s_stale_rc=0
socket_live "${s_sock}" || s_stale_rc="$?"
if [ "${s_stale_rc}" -ne 0 ]; then
  pass "S1: an unheld (stale) wayland lock is not live"
else
  fail "S1: socket_live called a stale (unheld-lock) socket live -- labwc reusing a freed name would be missed, or a stale socket captured"
fi

## live CANARY: hold the lock on a fd in THIS shell; socket_live's own fresh flock -n is a
## separate open description and must be denied. Proves the check is not simply always-stale.
exec {s_fd}>"${s_lock}"
flock "${s_fd}"
s_live_rc=0
socket_live "${s_sock}" || s_live_rc="$?"
if [ "${s_live_rc}" -eq 0 ]; then
  pass "canary: a held wayland lock is live"
else
  fail "canary: socket_live rejected a HELD-lock socket (rc=${s_live_rc}) -- it would never detect our own labwc"
fi
flock -u "${s_fd}"
exec {s_fd}>&-

## no companion lock at all -> not live (junk socket, never a real session).
s_nl_rc=0
socket_live "${workdir}/wayland-8" || s_nl_rc="$?"
if [ "${s_nl_rc}" -ne 0 ]; then
  pass "S1: a socket with no companion lock is not live"
else
  fail "S1: socket_live treated a lock-less socket as live"
fi

## An UNTESTABLE lock (open fails) must read as NOT live, not as held: flock on a chmod-000
## lock exits nonzero (e.g. 66) exactly as a held lock does, and the old bare `flock -n <path>`
## conflated them, so a stale/unrelated socket whose lock cannot be tested was taken for the
## live display. Reproducible only as non-root (root's CAP_DAC_OVERRIDE opens a 000 file anyway).
if [ "$(id -u)" -ne 0 ]; then
  s_perm="${workdir}/wayland-7"
  touch -- "${s_perm}.lock"
  chmod 000 -- "${s_perm}.lock"
  s_perm_rc=0
  socket_live "${s_perm}" || s_perm_rc="$?"
  if [ "${s_perm_rc}" -ne 0 ]; then
    pass "S1: an untestable (chmod-000) lock is not live (not conflated with held)"
  else
    fail "S1: socket_live called an untestable lock live -- a stale/unrelated socket could be taken for the live display"
  fi
else
  ## style-ok: allow-skip: root bypasses DAC (CAP_DAC_OVERRIDE), so the open-failure path cannot be exercised as root
  printf '%s\n' "SKIP: S1 untestable-lock canary needs non-root (root opens a chmod-000 lock regardless)"
fi

## socket_live runs in a CHILD shell for the two canaries below, so a broken-flock PATH and a
## potential hang are isolated from THIS test shell. Export the already-sourced subject function.
export -f socket_live

## S1 F2 CANARY: a broken flock (missing/usage/OS error -> any non-conflict exit) must read as
## NOT live. socket_live's `flock -n -E 42` makes a CONFLICT exit 42; any other non-zero is an
## flock error, not a held lock. The old `if flock ...; then` branched only on success, so EVERY
## error (e.g. flock missing -> 127) wrongly read as held/live -- a stale socket plus a broken
## flock taken for the live display. Reproduce with an erroring flock stub FIRST on PATH (the real
## flock used by the held-lock canary above is untouched -- a child shell sees only the stub).
s_err="${workdir}/wayland-6"
touch -- "${s_err}.lock"
s_stub="${workdir}/flock-stub"
mkdir --parents -- "${s_stub}"
printf '%s\n' '#!/bin/sh' 'exit 127' > "${s_stub}/flock"
chmod +x -- "${s_stub}/flock"
s_err_rc=0
## $1 is the CHILD shell's positional parameter -- single-quoted so it expands there, not here.
# shellcheck disable=SC2016
env PATH="${s_stub}:${PATH}" bash -c 'socket_live "$1"' _ "${s_err}" || s_err_rc="$?"
if [ "${s_err_rc}" -ne 0 ]; then
  pass "S1: an flock error (untestable) is not live (not conflated with held)"
else
  fail "S1: socket_live called a socket live when flock errored -- a stale socket plus a broken flock would be taken for the live display"
fi

## S1 F3 CANARY: a FIFO at the lock path must not hang. The old `[ -e ]` accepted a FIFO, then the
## blocking `exec {fd}<` waited forever for a writer -> socket_live and the whole e2e hang (never
## reach cleanup). Run under `timeout` in a child shell so the OLD hang is caught as rc 124 instead
## of wedging THIS test. The fix requires a regular file (`-f`), so a FIFO returns not-live at once.
f3_sock="${workdir}/wayland-5"
mkfifo -- "${f3_sock}.lock"
f3_rc=0
## $1 is the CHILD shell's positional parameter -- single-quoted so it expands there, not here.
# shellcheck disable=SC2016
timeout --kill-after=5 5 bash -c 'socket_live "$1"' _ "${f3_sock}" || f3_rc="$?"
if [ "${f3_rc}" -eq 124 ]; then
  fail "S1: socket_live HANGS on a FIFO lock (blocking open never returns) -- the whole e2e would hang"
elif [ "${f3_rc}" -eq 1 ]; then
  pass "S1: a FIFO at the lock path is rejected (not-live) without hanging"
else
  fail "S1: socket_live on a FIFO lock returned rc=${f3_rc} (expected 1, not-live)"
fi

## S1 F1 CANARY: a DIRECT socket_live call must not abort (or leak its fd) under errexit on a HELD
## lock. The conflict path exits 42; without `|| rc=...` errexit aborts before the fd is closed and
## 0 returned. In-script callers use `if`, which suppresses errexit, so this only bites a direct
## call -- exercise exactly that: hold the lock here, call socket_live in a child `bash -e`.
f1_sock="${workdir}/wayland-2"
touch -- "${f1_sock}.lock"
exec {f1_fd}>"${f1_sock}.lock"
flock "${f1_fd}"
export -f socket_live
f1_rc=0
## single statement so the inline-shell gate is satisfied; -e enables errexit so the unguarded-flock
## abort reproduces on old code. $1 expands in the CHILD shell, hence the single quotes.
# shellcheck disable=SC2016
bash -ec 'socket_live "$1"' _ "${f1_sock}" || f1_rc="$?"
flock -u "${f1_fd}" 2>/dev/null || true
exec {f1_fd}>&-
if [ "${f1_rc}" -eq 0 ]; then
  pass "S1 F1: socket_live returns cleanly on a held lock under errexit (no 42 abort / fd leak)"
else
  fail "S1 F1: socket_live aborted rc=${f1_rc} under errexit on a held lock -- a direct call crashes / leaks its fd"
fi

## S1 G1 CANARY: a SYMLINKED lock must read as NOT live. libwayland's `<name>.lock` is a regular
## file IT creates; a planted `wayland-N.lock` symlinked onto OUR labwc's real (flock-held) lock
## would make `-f` (which dereferences) pass AND flock see the real conflict -> the decoy socket,
## sorting ahead by glob, gets captured (codex/grok F1). socket_live must reject the symlink itself.
## RED on old code (follows the symlink, sees the conflict -> live, rc=0), GREEN now (`-L` -> not-live).
g1_real="${workdir}/wayland-10.lock"
g1_sock="${workdir}/wayland-11"
touch -- "${g1_real}"
ln -s -- "${g1_real}" "${g1_sock}.lock"
exec {g1_fd}>"${g1_real}"
flock "${g1_fd}"
g1_rc=0
socket_live "${g1_sock}" || g1_rc="$?"
flock -u "${g1_fd}"
exec {g1_fd}>&-
if [ "${g1_rc}" -ne 0 ]; then
  pass "S1 G1: a symlinked lock (decoy onto our real lock) is not live"
else
  fail "S1 G1: socket_live followed a symlinked lock to a held real lock and called it live -- a decoy socket would be captured"
fi

## --- S2 F4: holder_is_labwc (the chosen socket must be OUR labwc's, not a foreign one) -------
## The discovery loop binds "new + live" only; a concurrent foreign compositor can win the sorted
## glob. holder_is_labwc ties the socket to our labwc_pid via /proc/<pid>/fd AND an actual flock.
## Prove it discriminates: a process that HOLDS the lock's flock is recognized; one that does
## not is rejected. Hold one lock's flock in THIS shell (so $$ is a real holder via /proc/$$/fd
## + fdinfo) and leave a second lock un-opened. No background process -- the suite stubs `sleep`,
## so a sleeping holder would die at once. The subject reads /proc/<pid>/fd, which works for our
## own readable process.
h_lock="${workdir}/wayland-3.lock"
h_other="${workdir}/wayland-4.lock"
touch -- "${h_lock}" "${h_other}"
exec {h_myfd}<"${h_lock}"
flock "${h_myfd}"
f4_hold_rc=0
holder_is_labwc "${h_lock}" "$$" || f4_hold_rc="$?"
f4_non_rc=0
holder_is_labwc "${h_other}" "$$" || f4_non_rc="$?"
flock -u "${h_myfd}"
exec {h_myfd}<&-
if [ "${f4_hold_rc}" -eq 0 ] && [ "${f4_non_rc}" -ne 0 ]; then
  pass "S2 F4: holder_is_labwc binds only the holder (recognizes a held lock, rejects an un-held one)"
else
  fail "S2 F4: holder_is_labwc hold_rc=${f4_hold_rc} non_rc=${f4_non_rc} (want 0 and non-0) -- a foreign compositor's socket could be captured"
fi

## S2 F-own CANARY: OWNERSHIP, not mere fd resolution. A fd merely OPEN to the lock path (no
## flock) must be REJECTED -- codex/grok: holder_is_labwc that only checked readlink-resolves
## would accept an inherited/duplicated open-but-unlocked fd, binding a foreign display. Hold
## the path OPEN in $$ WITHOUT flocking it; the subject must return non-0 (it holds no lock).
## RED on the old resolution-only code (returns 0, a match), GREEN now (fdinfo has no `lock:`).
fo_lock="${workdir}/wayland-12.lock"
touch -- "${fo_lock}"
exec {fo_fd}<"${fo_lock}"
fo_rc=0
holder_is_labwc "${fo_lock}" "$$" || fo_rc="$?"
exec {fo_fd}<&-
if [ "${fo_rc}" -ne 0 ]; then
  pass "S2 F-own: holder_is_labwc rejects an OPEN-but-unlocked fd (ownership, not fd resolution)"
else
  fail "S2 F-own: holder_is_labwc accepted a fd that resolves to the path but holds no flock -- a foreign/inherited fd would bind a foreign display"
fi

## S2 F-canon CANARY: holder_is_labwc must match a NON-canonical path spelling. The fd readlink is
## always kernel-canonical; a trailing/double slash (or symlinked prefix) in XDG_RUNTIME_DIR would
## otherwise never string-equal it, rejecting our own labwc. Hold a lock, query via a `//` spelling.
fc_lock="${workdir}/wayland-1.lock"
touch -- "${fc_lock}"
exec {fc_fd}<"${fc_lock}"
flock "${fc_fd}"
fc_rc=0
holder_is_labwc "${workdir}//wayland-1.lock" "$$" || fc_rc="$?"
flock -u "${fc_fd}"
exec {fc_fd}<&-
if [ "${fc_rc}" -eq 0 ]; then
  pass "S2 F-canon: holder_is_labwc matches a non-canonical path spelling (double slash) to the canonical fd"
else
  fail "S2 F-canon: holder_is_labwc rejected our own held lock via a non-canonical path -- discovery would time out"
fi

## --- S2 F5: stash_gui_spool + restore_gui_spool (OWN popup satisfies the capture WITHOUT
## destroying a real user's queued popups) -----------------------------------------------------
## The capture gate is height-only; a stale/queued popup redrawn by the restarted daemon would
## false-green it. stash_gui_spool MOVES the popup-DRAWING spool files aside before the run (spool
## empty of drawers during capture); a progressbar fifo and unrelated files stay. restore_gui_spool
## (run in cleanup) MUST bring the user's drawers BACK -- a dogfood run on a real system must not
## permanently destroy genuine queued popups. apt-updates_messagex stands in for such a popup.
f5_spool="${workdir}/spool"
mkdir --parents -- "${f5_spool}"
touch -- "${f5_spool}/apt-updates_messagex" "${f5_spool}/foo_passivepopupqueuex" "${f5_spool}/bar_other"
mkfifo -- "${f5_spool}/baz_0_fifo"
stash_gui_spool "${f5_spool}"
f5_ok=yes
if [ -e "${f5_spool}/apt-updates_messagex" ]; then f5_ok=no; fi
if [ -e "${f5_spool}/foo_passivepopupqueuex" ]; then f5_ok=no; fi
if [ ! -e "${f5_spool}/bar_other" ]; then f5_ok=no; fi
if [ ! -p "${f5_spool}/baz_0_fifo" ]; then f5_ok=no; fi
if [ "${f5_ok}" = yes ]; then
  pass "S2 F5: stash empties the spool of popup drawers, keeps fifos and unrelated files"
else
  fail "S2 F5: stash_gui_spool did not move exactly the popup drawers aside -- a stale popup could false-green the capture, or an unrelated file was disturbed"
fi

## F5b (data-loss canary): restore brings the user's genuine popups BACK. gui_spool_stash is the
## global stash_gui_spool set; cleanup passes it to restore_gui_spool exactly this way. RED on the
## old preclear (which safe-rm'd the drawers with no restore -> permanent loss).
restore_gui_spool "${gui_spool_stash}"
f5b_ok=yes
if [ ! -e "${f5_spool}/apt-updates_messagex" ]; then f5b_ok=no; fi
if [ ! -e "${f5_spool}/foo_passivepopupqueuex" ]; then f5b_ok=no; fi
## per-run mktemp stash dir is rmdir'd after a clean restore (nothing left behind)
if [ -d "${gui_spool_stash}" ]; then f5b_ok=no; fi
if [ "${f5b_ok}" = yes ]; then
  pass "S2 F5b: restore brings the user's queued popups back (no data loss on a real spool)"
else
  fail "S2 F5b: restore_gui_spool did not restore the stashed popups -- a dogfood run would destroy a user's genuine queued popups"
fi

## --- S2 Gf: stash_gui_spool FAILS CLOSED when it cannot clear the spool (finding 1, MAJOR) -----
## A popup it cannot move OUT of the spool would be redrawn and grim-captured as a false success,
## so a stash failure MUST return non-zero (the caller aborts), never 0 with a dirty spool. The
## armed mktemp stub forces failure at the stash-dir creation; the popup is left in the spool.
## RED on the old `mkdir ... || return 0` / `mv ... || true` (returned 0 -> stale popup = false green).
gf_spool="${workdir}/spool_failclosed"
mkdir --parents -- "${gf_spool}"
touch -- "${gf_spool}/apt-updates_messagex"
export STUB_MKTEMP_FAIL_STASH=yes
if stash_gui_spool "${gf_spool}"; then gf_rc=0; else gf_rc=1; fi
unset STUB_MKTEMP_FAIL_STASH
if [ "${gf_rc}" -ne 0 ] && [ -e "${gf_spool}/apt-updates_messagex" ]; then
  pass "S2 Gf: stash_gui_spool fails closed (non-zero) when it cannot clear a popup from the spool"
else
  fail "S2 Gf: stash_gui_spool returned success despite a popup left in the spool -- a stale popup would false-green the capture"
fi

## --- S2 Gu: per-run UNIQUE stash dir, no cross-run clobber (finding 2) -------------------------
## A prior run that did not restore leaves its popup in its OWN stash dir; a later run must NOT
## clobber it. RED on the old fixed `${spool}/.dogfood-stash` (the second run overwrote the first).
gu_spool="${workdir}/spool_unique"
mkdir --parents -- "${gu_spool}"
printf '%s\n' 'RUN1' > "${gu_spool}/apt-updates_messagex"
stash_gui_spool "${gu_spool}"; gu_stash1="${gui_spool_stash}"
printf '%s\n' 'RUN2' > "${gu_spool}/apt-updates_messagex"
stash_gui_spool "${gu_spool}"; gu_stash2="${gui_spool_stash}"
gu_ok=yes
[ -n "${gu_stash1}" ] && [ -n "${gu_stash2}" ] && [ "${gu_stash1}" != "${gu_stash2}" ] || gu_ok=no
[ "$(cat -- "${gu_stash1}/apt-updates_messagex" 2>/dev/null)" = 'RUN1' ] || gu_ok=no
[ "$(cat -- "${gu_stash2}/apt-updates_messagex" 2>/dev/null)" = 'RUN2' ] || gu_ok=no
if [ "${gu_ok}" = yes ]; then
  pass "S2 Gu: each run stashes to a unique dir -- a prior run's un-restored popup is not clobbered"
else
  fail "S2 Gu: a second stash reused/clobbered the first run's stash -- a prior run's queued popup would be lost"
fi

## --- S2 Gn: restore uses --no-clobber -- a newer popup written during capture WINS (finding 3) -
## Between stash (pre-run) and restore (post-capture) the user's session can queue a NEWER popup of
## the same id; restore must NOT overwrite it with the older stashed copy, and must leave that copy
## recoverable. RED on the old bare `mv` (overwrote the newer popup, consumed the stashed copy).
gn_spool="${workdir}/spool_noclobber"
mkdir --parents -- "${gn_spool}"
printf '%s\n' 'OLD' > "${gn_spool}/apt-updates_messagex"
stash_gui_spool "${gn_spool}"; gn_stash="${gui_spool_stash}"
printf '%s\n' 'NEW' > "${gn_spool}/apt-updates_messagex"
restore_gui_spool "${gn_stash}"
gn_ok=yes
[ "$(cat -- "${gn_spool}/apt-updates_messagex")" = 'NEW' ] || gn_ok=no
[ -e "${gn_stash}/apt-updates_messagex" ] || gn_ok=no
if [ "${gn_ok}" = yes ]; then
  pass "S2 Gn: restore keeps a newer spool popup (--no-clobber) and leaves the stashed copy recoverable"
else
  fail "S2 Gn: restore overwrote a newer spool popup with the older stashed copy -- data loss in the capture window"
fi

## --- S2 Gd: restore REFUSES a directory target (--no-target-directory), no silent loss ---------
## If a DIRECTORY whose name matches a stashed popup sits at the restore destination, a plain
## `mv --no-clobber` would move the file INTO it (${base}/${base}) -- source gone, so the `[ -e ]`
## recoverability WARN never fires, the stash is rmdir'd, the popup is silently lost. -T refuses a
## directory target: the source stays recoverable and the WARN fires. RED on a restore lacking
## --no-target-directory (file moved into the dir, no WARN, stash removed).
gd_spool="${workdir}/spool_dirtarget"
mkdir --parents -- "${gd_spool}"
printf '%s\n' 'STASHED' > "${gd_spool}/apt-updates_messagex"
stash_gui_spool "${gd_spool}"; gd_stash="${gui_spool_stash}"
## A directory now occupies the restore destination (same name as the stashed popup).
mkdir --parents -- "${gd_spool}/apt-updates_messagex"
gd_warn="$(restore_gui_spool "${gd_stash}" 2>&1 >/dev/null || true)"
gd_ok=yes
## source stays recoverable in the stash (NOT moved into the dir)
[ "$(cat -- "${gd_stash}/apt-updates_messagex" 2>/dev/null)" = 'STASHED' ] || gd_ok=no
## nothing was moved INTO the directory
[ ! -e "${gd_spool}/apt-updates_messagex/apt-updates_messagex" ] || gd_ok=no
## the recoverability WARN fired
grep --quiet 'did not restore' <<< "${gd_warn}" || gd_ok=no
if [ "${gd_ok}" = yes ]; then
  pass "S2 Gd: restore refuses a directory target, leaves the popup recoverable + WARNs (no silent loss)"
else
  fail "S2 Gd: restore moved the popup into a same-named directory -- silent data loss, no WARN (needs --no-target-directory)"
fi

## --- S2 Ge: env_wired is marked only AFTER the stash, not before (abort ordering) --------------
## cleanup restores the saved env + restarts the daemon IFF env_wired=yes. If main set
## env_wired=yes BEFORE stash_gui_spool, a stash-FAIL abort (return) would run cleanup with
## env_wired=yes and clobber a (possibly concurrently-changed) user-manager env back to the stale
## pre-run snapshot, though this run never wired it. So the env_wired="yes" assignment MUST come
## AFTER the stash call. Structural, like S3/S4 -- RED on the old order (env_wired set right after
## show-environment, before the stash).
wired_after_stash() {  ## $1 = file; 0 = env_wired="yes" line is after the stash call, 1 = before/absent
  local f="${1}" sl wl
  sl="$(grep -nE 'stash_gui_spool[[:space:]]+"/run/msgcollector' -- "${f}" | head -n1 | cut -d: -f1)"
  wl="$(grep -nE '^[[:space:]]+env_wired="yes"' -- "${f}" | head -n1 | cut -d: -f1)"
  [ -n "${sl}" ] && [ -n "${wl}" ] || return 1
  [ "${wl}" -gt "${sl}" ] || return 1
  return 0
}
if wired_after_stash "${subject}"; then
  pass "S2 Ge: env_wired=\"yes\" is set AFTER the stash call -- a stash-fail abort restores no untouched env"
else
  fail "S2 Ge: env_wired=\"yes\" precedes the stash call -- a stash-fail abort would clobber an untouched user-manager env"
fi

## S2 Ge teeth: the detector MUST flag the old ordering (env_wired before the stash), else Ge is vacuous.
ge_bad="${workdir}/order_sample.sh"
cat > "${ge_bad}" <<'SAMPLE'
main() {
  env_wired="yes"
  if ! stash_gui_spool "/run/msgcollector/$(id -u)"; then
    return 0
  fi
}
SAMPLE
if wired_after_stash "${ge_bad}"; then
  fail "S2 Ge teeth: the ordering detector passed a sample with env_wired BEFORE the stash -- Ge is vacuous"
else
  pass "S2 Ge teeth: the ordering detector flags env_wired set before the stash"
fi

## --- S3: the payload must carry NO bare `exec {fd}<redir> 2>/dev/null` persist-trap ----------
## `exec` with redirections and NO command applies them to the shell PERMANENTLY; a trailing
## 2>/dev/null there does not just hush the fd-open, it points fd 2 at /dev/null for the REST of
## the run -- silently swallowing every later diagnostic (in the dogfood payload: its own stderr;
## in a sourcing test: every fail()). The safe form group-scopes it: `{ exec {fd}<redir>; }
## 2>/dev/null`. This guards the fix against regression, mirroring the identical persist-trap
## guard on dist-ai-tests-common/wl-headless-lib.bash (the sibling headless-capture harness).
persist_traps() {  ## $1 = file; prints offending (non-comment) lines, empty when clean
  grep -vE '^[[:space:]]*#' -- "${1}" \
    | grep -nE 'exec[[:space:]]+\{[A-Za-z_]+\}[^;]*2>/dev/null' \
    || true
}
s3_found="$(persist_traps "${subject}")"
if [ -z "${s3_found}" ]; then
  pass "S3: the payload has no bare exec-with-2>/dev/null stderr persist-trap"
else
  printf '%s\n' "persist-trap line(s) in the payload:" "${s3_found}" >&2
  fail "S3: a bare exec-with-2>/dev/null persist-trap re-appeared -- fd 2 silently lost for the run"
fi

## S3 teeth: the detector MUST flag a known-bad sample, else S3 is vacuous (a detector matching
## nothing passes on any file). The bare form must be caught; the group-wrapped safe form (a `;`
## before the group-close keeps 2>/dev/null outside the [^;]* reach) must NOT be.
s3_bad="${workdir}/persist_sample.bash"
cat > "${s3_bad}" <<'SAMPLE'
if exec {barefd}<>"${x}" 2>/dev/null; then :; fi
{ exec {safefd}<>"${x}"; } 2>/dev/null
SAMPLE
s3_hits="$(persist_traps "${s3_bad}")"
if grep --quiet 'barefd' <<< "${s3_hits}" \
   && ! grep --quiet 'safefd' <<< "${s3_hits}"; then
  pass "S3 teeth: detector flags the bare persist-trap and spares the group-wrapped form"
else
  fail "S3 teeth: detector mis-classified (hits=[${s3_hits}]) -- S3 would be vacuous"
fi

## --- S4: the payload aborts via `return`, NEVER a non-zero `exit` ------------------------------
## The whole payload runs under `sandbox run --sync-pull`, which retrieves the ./out diagnostics
## ONLY on rc 0. So every abort in main MUST `return 0` (capture stays blocked -> the missing
## popup.png reports the failure), never `exit` non-zero -- an `exit 1` short-circuits --sync-pull
## and LOSES the diagnostics. Mirrors S3: a grep guard over the non-comment payload, with teeth.
nonzero_exits() {  ## $1 = file; prints offending (non-comment) `exit` OCCURRENCES that are not `exit 0`
  ## Match PER OCCURRENCE (grep -oE), not per line: a line carrying BOTH a forbidden exit and an
  ## `exit 0` (e.g. `if ...; then exit 1; else exit 0; fi`) must still be flagged -- a per-line
  ## `grep -v exit.0` would drop the whole line and miss the reachable exit 1. A bare `exit` or
  ## `exit $var` yields a non-`exit 0` token (flagged); we do not parse the arg (NOTIFY, not parse).
  ## Capture the arg as the WHOLE shell word (up to whitespace / ; & | )), then spare ONLY a literal
  ## `0` (optionally quoted): a leading-[0-9] match truncates `exit 0x0` / `exit 08` to a clean
  ## `exit 0` and wrongly spares it, yet bash runs those as a NON-zero status (rc 2 / rc 8) that
  ## kills --sync-pull -- the exact silent ./out loss this guard exists to catch.
  ## The \b RIGHT AFTER the verb (NOT after the optional arg) anchors it on a word boundary two
  ## ways: `exits 2` / `exit_code=1` do not match the bare `exit` prefix (FALSE POSITIVE); and --
  ## unlike a TRAILING \b -- a non-word-ending arg (`exit 0.`, `exit "0!"`) is not backtracked down
  ## to a spared `exit 0` (FALSE NEGATIVE). Same boundary root as the exit-0x0 truncation above.
  grep -vE '^[[:space:]]*#' -- "${1}" \
    | grep -oE '\bexit\b([[:space:]]+[^[:space:];&|)]+)?' \
    | grep -vE "^exit[[:space:]]+[\"']?0[\"']?\$" \
    || true
}
s4_found="$(nonzero_exits "${subject}")"
if [ -z "${s4_found}" ]; then
  pass "S4: the payload has no non-zero exit (all aborts return 0 so --sync-pull keeps diagnostics)"
else
  printf '%s\n' "non-zero exit line(s) in the payload:" "${s4_found}" >&2
  fail "S4: a non-zero exit re-appeared in the payload -- it short-circuits --sync-pull, losing ./out diagnostics"
fi

## S4 teeth: the detector MUST flag a forbidden exit PER OCCURRENCE and spare `exit 0` / `return`.
## The ONLY forbidden `exit 1` here shares its line with an `exit 0`, so a per-LINE filter drops the
## whole line and flags nothing (the bug this fixture pins); a per-occurrence scan still catches it.
s4_bad="${workdir}/exit_sample.bash"
cat > "${s4_bad}" <<'SAMPLE'
bar || exit 0
baz && return 0
if true; then exit 1; else exit 0; fi
qux || exit 0x0
corge || exit 0.
exits 2
exit_code=1
SAMPLE
s4_hits="$(nonzero_exits "${s4_bad}")"
## -x (whole-line) match: `exit 0x0` CONTAINS the substring `exit 0`, so a substring test would
## mis-assert. `exit 0x0` canaries the truncation bug (leading-[0-9] match spared it); `exit 0.`
## (non-word-ending arg) canaries the MIS-PLACED \b -- a \b AFTER the optional arg backtracks it to
## a spared `exit 0`; `exits 2` / `exit_code=1` canary the FALSE POSITIVE (the bare-`exit` token
## must NOT survive -- no whole-line `exit` may appear). `-F` on `exit 0.`: `.` is a regex metachar.
if grep --line-regexp --quiet 'exit 1' <<< "${s4_hits}" \
   && grep --line-regexp --quiet 'exit 0x0' <<< "${s4_hits}" \
   && grep --line-regexp --fixed-strings --quiet 'exit 0.' <<< "${s4_hits}" \
   && ! grep --line-regexp --quiet 'exit 0' <<< "${s4_hits}" \
   && ! grep --line-regexp --quiet 'exit' <<< "${s4_hits}" \
   && ! grep --quiet 'return' <<< "${s4_hits}"; then
  pass "S4 teeth: flags exit 1 (shares a line with exit 0), exit 0x0 (rc 2), exit 0. (non-word-ending arg); spares exit 0 / return / exits 2 / exit_code=1"
else
  fail "S4 teeth: detector mis-classified (hits=[${s4_hits}]) -- S4 per-line-blind / truncation-blind / boundary-blind / vacuous"
fi

## S5: main's TOP-LEVEL aborts must `return 0`, never a nonzero `return`. main runs as `main "$@"`
## under errexit, so a nonzero return from main becomes the SCRIPT exit and short-circuits the
## rc-0-only --sync-pull exactly like `exit 1` (the #976 fix converted aborts to `return 0` -- this
## keeps them that way). Scoped to MAIN's body ONLY: the helpers legitimately `return 1` to their
## callers, so a whole-file return scan would false-flag every one of them. main is extracted by the
## COLUMN-0 `}` that closes it (every inner block closes indented), a simple range -- not a parser.
## (The S4 exit check stays whole-file: an `exit` anywhere kills the script, whatever function.)
nonzero_returns_in_main() {  ## $1 = file; prints nonzero `return` occurrences inside main()'s body
  ## Same whole-word capture as nonzero_exits: spare ONLY a literal `0` (optionally quoted), so a
  ## malformed `return 0x0` / `return 08` (bash numeric-arg -> rc 2 / rc 8) is not truncated to a
  ## clean `return 0` and wrongly spared -- under errexit that nonzero return from main kills --sync-pull.
  ## The \b RIGHT AFTER the verb (NOT after the optional arg) likewise anchors it: `returns 2` /
  ## `return_code=1` do not match the bare `return` prefix (FALSE POSITIVE), and a non-word-ending
  ## arg (`return 0.`) is not backtracked down to a spared `return 0` (FALSE NEGATIVE).
  sed -n '/^main() {/,/^}/p' -- "${1}" \
    | grep -vE '^[[:space:]]*#' \
    | grep -oE '\breturn\b([[:space:]]+[^[:space:];&|)]+)?' \
    | grep -vE "^return[[:space:]]+[\"']?0[\"']?\$" \
    || true
}
s5_found="$(nonzero_returns_in_main "${subject}")"
if [ -z "${s5_found}" ]; then
  pass "S5: main has no nonzero top-level return (every abort returns 0 -> --sync-pull keeps diagnostics)"
else
  printf '%s\n' "nonzero return(s) in main: ${s5_found}" >&2
  fail "S5: a nonzero return in main short-circuits --sync-pull (abort via return 0 like the others)"
fi

## S5 teeth: the detector MUST flag a nonzero return INSIDE main and spare both a helper's return 1
## (defined before main, outside the extracted body) and main's own `return 0`.
s5_bad="${workdir}/return_sample.bash"
cat > "${s5_bad}" <<'SAMPLE'
helper() { foo || return 1; }
main() {
  bar || return 0
  if baz; then return 1; fi
  if quux; then return 0x0; fi
  if grault; then return 0.; fi
  returns 2
  return_code=1
}
main "$@"
SAMPLE
s5_hits="$(nonzero_returns_in_main "${s5_bad}")"
## helper's `return 1` must NOT appear (outside main's sed range); main's `return 1` and the malformed
## `return 0x0` must; main's `return 0` must not. -x (whole-line): `return 0x0` CONTAINS `return 0`,
## and `return 0x0` canaries the truncation bug (old leading-[0-9] match spared it). `returns 2` /
## `return_code=1` canary the FALSE POSITIVE: the bare-`return` token must NOT survive -- no whole-line
## `return` may appear. `return 0.` (non-word-ending arg) canaries the MIS-PLACED \b -- a \b AFTER the
## optional arg backtracks it to a spared `return 0`. `-F` on `return 0.`: `.` is a regex metachar.
if [ "$(grep -xc 'return 1' <<< "${s5_hits}")" -eq 1 ] \
   && grep --line-regexp --quiet 'return 0x0' <<< "${s5_hits}" \
   && grep --line-regexp --fixed-strings --quiet 'return 0.' <<< "${s5_hits}" \
   && ! grep --line-regexp --quiet 'return 0' <<< "${s5_hits}" \
   && ! grep --line-regexp --quiet 'return' <<< "${s5_hits}"; then
  pass "S5 teeth: flags main's return 1, return 0x0 (rc 2), return 0. (non-word-ending arg); spares the helper's return 1, main's return 0, returns 2 and return_code=1"
else
  fail "S5 teeth: detector mis-classified (hits=[${s5_hits}]) -- S5 vacuous / helper-blind / truncation-blind / boundary-blind"
fi

## --- W1: the wrapper (systemcheck-gui-dogfood) judges a run by MARKERS, fail CLOSED --------
## Drive the REAL wrapper with the external `sandbox` transport stubbed to fabricate ./out:
## success needs popup.png AND the positive teardown-ok, with NO teardown-failed of any type.
## A teardown-failed DIRECTORY (an old `-f` missed it) and a MISSING teardown-ok (a negative
## marker lost to ENOSPC/RO-fs) must both fail -- the two false-greens this closes.
wrapper="$(dirname -- "$(readlink --canonicalize -- "$0")")/../../bin/systemcheck-gui-dogfood"
if [ ! -x "${wrapper}" ]; then
  wrapper='/usr/bin/systemcheck-gui-dogfood'
fi
cat > "${stubdir}/sandbox" <<'EOF'
#!/bin/bash
## Stub the external sandbox transport: fabricate <--sync-pull dir>/out per STUB_SC_SCENARIO,
## exit 0 (as the real payload does even on failure, so --sync-pull always brings ./out back).
syncdir=""
prev=""
for a in "$@"; do
  [ "${prev}" = "--sync-pull" ] && syncdir="${a}"
  prev="${a}"
done
[ -n "${syncdir}" ] || exit 0
od="${syncdir}/out"
mkdir --parents -- "${od}"
case "${STUB_SC_SCENARIO:-ok}" in
  ok)          printf '' > "${od}/popup.png"; printf 'ok\n' > "${od}/teardown-ok" ;;
  failed-file) printf '' > "${od}/popup.png"; printf 'ok\n' > "${od}/teardown-ok"; printf 'x\n' > "${od}/teardown-failed" ;;
  failed-dir)  printf '' > "${od}/popup.png"; printf 'ok\n' > "${od}/teardown-ok"; mkdir --parents -- "${od}/teardown-failed" ;;
  no-ok)       printf '' > "${od}/popup.png" ;;
  no-popup)    printf 'ok\n' > "${od}/teardown-ok" ;;
esac
exit 0
EOF
chmod u+rwx -- "${stubdir}/sandbox"
## Contain the wrapper's $HOME/.cache staging in the test workdir so test_cleanup removes it.
wrh="${workdir}/wrapper-home"
mkdir --parents -- "${wrh}"

run_wrapper() {  ## $1 scenario -> sets w_rc, w_out
  w_out="$(STUB_SC_SCENARIO="$1" HOME="${wrh}" "${wrapper}" --target dummy 2>/dev/null)" \
    && w_rc=0 || w_rc="$?"
}

run_wrapper ok
if [ "${w_rc}" -eq 0 ] && [[ "${w_out}" == PNG=* ]]; then
  pass "W1: popup + teardown-ok, no teardown-failed -> success with PNG="
else
  fail "W1: a clean run did not succeed (rc=${w_rc}, out='${w_out}')"
fi
run_wrapper failed-file
if [ "${w_rc}" -ne 0 ]; then
  pass "W1: a teardown-failed marker fails the run even with a popup"
else
  fail "W1: wrapper reported success over a teardown-failed marker (false green)"
fi
run_wrapper failed-dir
if [ "${w_rc}" -ne 0 ]; then
  pass "W1: a teardown-failed DIRECTORY fails the run (-e, not -f)"
else
  fail "W1: wrapper missed a directory teardown-failed marker (old -f false green)"
fi
run_wrapper no-ok
if [ "${w_rc}" -ne 0 ]; then
  pass "W1: a missing teardown-ok fails the run (unconfirmed teardown, fail closed)"
else
  fail "W1: wrapper reported success with no teardown-ok confirmation (lost-marker false green)"
fi
run_wrapper no-popup
if [ "${w_rc}" -ne 0 ]; then
  pass "W1: a missing popup.png fails the run"
else
  fail "W1: wrapper reported success with no popup captured"
fi

if [ "${test_failures}" -ne 0 ]; then
  printf '%s\n' "FAILED: ${test_failures} assertion(s) (${pass_count} passed)." >&2
  exit 1
fi
printf '%s\n' "OK: systemcheck-gui-e2e false-green guards (${pass_count} assertions)."
