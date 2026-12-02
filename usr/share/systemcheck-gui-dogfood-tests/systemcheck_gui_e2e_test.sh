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
exit 0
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
## CANARY: a clean teardown drops NO marker and emits no WARN -- proves it is condition-driven.
safe-rm --force -- "${out}/teardown-failed"
export STUB_SYSTEMCTL_FAIL_UNSET=no
n3c_warn="$(cleanup 2>&1 >/dev/null || true)"
if [ ! -f "${out}/teardown-failed" ] && ! grep --quiet 'WARN' <<< "${n3c_warn}"; then
  pass "canary: a clean env teardown drops no marker and no WARN"
else
  fail "canary: a clean teardown dropped a marker or WARNed (not condition-driven)"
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

if [ "${test_failures}" -ne 0 ]; then
  printf '%s\n' "FAILED: ${test_failures} assertion(s) (${pass_count} passed)." >&2
  exit 1
fi
printf '%s\n' "OK: systemcheck-gui-e2e false-green guards (${pass_count} assertions)."
