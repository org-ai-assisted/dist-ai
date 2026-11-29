#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## dm-whonix-pair kvm leak-arm: the battery is delivered over a RW 9p 'shared' mount (readonly=on
## EROFS-breaks the shipped apt-repo mount, so the share cannot be made readonly). A guest therefore
## cannot be PREVENTED from rewriting the staged payload -- so the host DETECTS tampering instead:
## battery_payload_digest content-hashes the staged files, main captures a pristine pre-boot baseline
## and re-verifies at the END of the run (after the authoritative GW-NIC canary, so a real leak is
## FAIL regardless of payload state). This is defense-in-depth around the staged files, NOT the leak
## verdict (that is the filter-dump pcap). Asserts: CONTENT-only (metadata changes do not flip the
## digest), enumerated-only, fail-closed on a missing / non-regular / symlink / FIFO payload (no hang),
## and that main wires baseline-then-END-verify AFTER the canary (pcap-first). Sources the real
## dm-whonix-pair define-only (EOF guard); pure host-side, no VM, no root.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

here="$(cd -- "$(dirname -- "$(readlink --canonicalize -- "$0")")" && pwd)"
## Overridable subject (convention): a canary run points DM_WHONIX_PAIR at the PRE-fix dm-whonix-pair
## to prove the digest function + the main baseline/verify wiring are absent there.
tool="${DM_WHONIX_PAIR:-${here}/../../bin/dm-whonix-pair}"
[ -x "${tool}" ] || { printf '%s\n' "FAIL: dm-whonix-pair not found at ${tool}" >&2; exit 1; }

## Zombie-aware liveness (proc_dead) for the bounded digest poll below -- a finished-but-unreaped
## child must read DEAD so the normal case returns fast. Required dep: FATAL if absent, never a skip.
proc_lib="${here}/../dist-ai-tests-common/proc-lib.bash"
[ -r "${proc_lib}" ] || { printf '%s\n' "FATAL: proc-lib.bash not found: ${proc_lib}" >&2; exit 1; }
# shellcheck source=../dist-ai-tests-common/proc-lib.bash
source "${proc_lib}"

work="$(mktemp --directory)"
# shellcheck disable=SC2317  ## runs via the EXIT trap
cleanup() { safe-rm --recursive --force -- "${work}"; }
trap cleanup EXIT

## The digest is pure host-side (sha256sum + a readability test); stub the guest-exec seam only so
## sourcing the tool never reaches a real VM if some global init touches it.
export VBOX_EXEC_LOCAL=/bin/true
# shellcheck disable=SC2034  ## read as ${ws} inside sourced functions
ws='TESTWS'

# shellcheck source=../../bin/dm-whonix-pair
source "${tool}"

pass=0
fail=0
check() { if [ "$2" -eq 0 ]; then pass=$(( pass + 1 )); printf '%s\n' "PASS: ${1}"; else fail=$(( fail + 1 )); printf '%s\n' "FAIL: ${1}"; fi }
## Tolerant capture for the success-path assertions: on the PRE-fix tool battery_payload_digest is
## undefined (command not found) -- capture empty instead of aborting under errexit, so the canary
## reports clean FAILures. The fail-closed cases below call the real function directly (not this).
digest_or_empty() { battery_payload_digest 2>/dev/null || true; }
## Bounded call: run battery_payload_digest with a hard 10s ceiling and report its exit. A FIFO/zero
## payload makes sha256sum BLOCK on the pre-fix tool; the regular-file guard must reject it BEFORE
## sha256sum, so it returns fast. 137 (KILLed) means it hung -- the regression this canary catches.
bounded_digest_rc() {
   local dpid rc=0 i=0
   ( battery_payload_digest ) >/dev/null 2>&1 &
   dpid=$!
   ## Poll to a ~10s ceiling instead of a background sleep-watchdog, so there is no watchdog child
   ## to orphan. proc_dead is zombie-aware, so a finished digest reads dead and the normal case
   ## returns fast; a digest still alive at the ceiling HUNG (FIFO/zero payload on the pre-fix tool)
   ## and is KILLed -> rc 137, the regression this canary catches.
   while [ "${i}" -lt 100 ]; do
      proc_dead "${dpid}" && break
      sleep 0.1
      i=$(( i + 1 ))
   done
   proc_dead "${dpid}" || kill -KILL "${dpid}" 2>/dev/null || true
   wait "${dpid}" 2>/dev/null || rc=$?
   printf '%s\n' "${rc}"
}

## A staged share with the two always-present payload files (anon-leak-inject is the sibling crafter
## the battery runs from the share). share_dir + battery_payload_names come from the sourced tool.
share_dir="${work}/share"
mkdir -p -- "${share_dir}"
printf '%s\n' '#!/bin/bash' 'echo battery' > "${share_dir}/anon-leak-test"
printf '%s\n' '#!/bin/bash' 'echo inject'  > "${share_dir}/anon-leak-inject"
battery_payload_names=('anon-leak-test' 'anon-leak-inject')

## --- the digest is well-formed + stable ----------------------------------------------------------
d1="$(digest_or_empty)"
rc=0; grep --quiet --extended-regexp '^[0-9a-f]{64}$' <<< "${d1}" || rc=1
check 'digest is a sha256 hex string' "${rc}"
d2="$(digest_or_empty)"
rc=0; { [ -n "${d1}" ] && [ "${d1}" = "${d2}" ]; } || rc=1
check 'digest is stable across calls on unchanged content' "${rc}"

## --- CONTENT-sensitive: a byte change flips the digest -------------------------------------------
printf '%s\n' '#!/bin/bash' 'echo FORGED' > "${share_dir}/anon-leak-test"
changed="$(digest_or_empty)"
rc=0; { [ -n "${changed}" ] && [ "${changed}" != "${d1}" ]; } || rc=1
check 'a content change to a payload file changes the digest (tamper detected)' "${rc}"
printf '%s\n' '#!/bin/bash' 'echo battery' > "${share_dir}/anon-leak-test"

## --- CONTENT-only: metadata changes do NOT flip the digest (mapped-mode xattr/perm invariance) ---
base="$(digest_or_empty)"
chmod 0600 -- "${share_dir}/anon-leak-test"
after_chmod="$(digest_or_empty)"
rc=0; { [ -n "${base}" ] && [ "${after_chmod}" = "${base}" ]; } || rc=1
check 'a mode change (same content) does NOT change the digest (content-only, mapped-xattr safe)' "${rc}"
chmod 0755 -- "${share_dir}/anon-leak-test"

## --- enumerated-only: a file NOT in battery_payload_names is ignored ------------------------------
printf '%s\n' 'guest-dropped junk' > "${share_dir}/anon-leak-attacker-extra"
after_extra="$(digest_or_empty)"
rc=0; { [ -n "${base}" ] && [ "${after_extra}" = "${base}" ]; } || rc=1
check 'an unlisted file in the share does NOT affect the digest (only staged payload is hashed)' "${rc}"
safe-rm --force -- "${share_dir}/anon-leak-attacker-extra"

## --- fail-closed: a MISSING payload file -> die SETUP_RC ------------------------------------------
safe-rm --force -- "${share_dir}/anon-leak-inject"
rc=0; ( battery_payload_digest ) >/dev/null 2>&1 || rc=$?
check "a missing payload file -> SETUP_RC(${SETUP_RC}) (cannot verify, fail-closed)" "$([ "${rc}" = "${SETUP_RC}" ] && printf '%s' 0 || printf '%s' 1)"
printf '%s\n' '#!/bin/bash' 'echo inject' > "${share_dir}/anon-leak-inject"

## --- fail-closed: an UNREADABLE payload file (dangling symlink, root-robust) -> die SETUP_RC ------
safe-rm --force -- "${share_dir}/anon-leak-inject"
ln --symbolic -- "${work}/no-such-target" "${share_dir}/anon-leak-inject"
rc=0; ( battery_payload_digest ) >/dev/null 2>&1 || rc=$?
check "an unreadable payload file -> SETUP_RC(${SETUP_RC}) (cannot verify, fail-closed)" "$([ "${rc}" = "${SETUP_RC}" ] && printf '%s' 0 || printf '%s' 1)"
safe-rm --force -- "${share_dir}/anon-leak-inject"
printf '%s\n' '#!/bin/bash' 'echo inject' > "${share_dir}/anon-leak-inject"

## --- fail-closed: a SYMLINK payload, even to a READABLE regular file -> die SETUP_RC. A symlink is
## not a staged regular file; the pre-fix [ -r ] test would follow it and hash the target (no die). --
safe-rm --force -- "${share_dir}/anon-leak-inject"
printf '%s\n' '#!/bin/bash' 'echo inject' > "${work}/real-inject-target"
ln --symbolic -- "${work}/real-inject-target" "${share_dir}/anon-leak-inject"
rc=0; ( battery_payload_digest ) >/dev/null 2>&1 || rc=$?
check "a symlink payload (even to a readable file) -> SETUP_RC(${SETUP_RC}) (non-regular rejected, fail-closed)" "$([ "${rc}" = "${SETUP_RC}" ] && printf '%s' 0 || printf '%s' 1)"
safe-rm --force -- "${share_dir}/anon-leak-inject"
printf '%s\n' '#!/bin/bash' 'echo inject' > "${share_dir}/anon-leak-inject"

## --- fail-closed + NO-HANG: a FIFO payload makes sha256sum block forever on the pre-fix tool; the
## regular-file guard must reject it fast. bounded_digest_rc caps the hang so a regression shows as
## 137 (KILLed), never a clean pass. ---------------------------------------------------------------
safe-rm --force -- "${share_dir}/anon-leak-inject"
mkfifo -- "${share_dir}/anon-leak-inject"
fifo_rc="$(bounded_digest_rc)"
check "a FIFO payload -> SETUP_RC(${SETUP_RC}) FAST, no hang (regular-file guard, fail-closed)" "$([ "${fifo_rc}" = "${SETUP_RC}" ] && printf '%s' 0 || printf '%s' 1)"
safe-rm --force -- "${share_dir}/anon-leak-inject"
printf '%s\n' '#!/bin/bash' 'echo inject' > "${share_dir}/anon-leak-inject"

## --- CANARY: the digest fn + the main baseline/verify wiring exist (fail on the pre-fix tool) -----
rc=0; declare -F battery_payload_digest >/dev/null || rc=1
check 'battery_payload_digest is defined' "${rc}"

## main must STAGE a pristine baseline, then VERIFY after the battery. || true: on the pre-fix tool
## these lines are absent -- a failed grep must leave the line number empty (-> the check FAILs), not
## abort the canary run under errexit/pipefail.
rc=0; grep --quiet --fixed-strings "battery_payload_names=('anon-leak-test' 'anon-leak-inject')" "${tool}" || rc=1
check 'main stages the enumerated payload names' "${rc}"
## metachar-free unique markers (avoid embedding $(...) in a single-quoted pattern): the baseline
## CAPTURE uses `="` (the decl uses `=''`), the end-of-run verify is uniquely identified by its die
## message, and the canary call is matched by its bare name.
p_base="$(grep --line-number --fixed-strings 'battery_payload_baseline="' "${tool}" | head -1 | cut -d: -f1)" || true
p_verify="$(grep --line-number --fixed-strings 'the staged battery payload changed between staging and the end of the run' "${tool}" | head -1 | cut -d: -f1)" || true
p_canary="$(grep --line-number --fixed-strings 'canary_gateway_pcap' "${tool}" | tail -1 | cut -d: -f1)" || true
rc=0; { [ -n "${p_base}" ] && [ -n "${p_verify}" ] && [ "${p_base}" -lt "${p_verify}" ]; } || rc=1
check 'main captures the baseline BEFORE it re-verifies at the end of the run' "${rc}"
## pcap-FIRST: the end-of-run payload re-verify must run AFTER the authoritative GW-NIC canary call,
## so a pcap-observed leak is FAIL regardless of payload state (the pre-fix verify ran BEFORE it).
rc=0; { [ -n "${p_canary}" ] && [ -n "${p_verify}" ] && [ "${p_canary}" -lt "${p_verify}" ]; } || rc=1
check 'the end-of-run payload re-verify runs AFTER the GW-NIC canary (pcap-first ordering)' "${rc}"

printf '%s\n' "" "$(basename -- "$0"): ${pass} pass, ${fail} fail"
[ "${fail}" -eq 0 ] || exit 1
exit 0
