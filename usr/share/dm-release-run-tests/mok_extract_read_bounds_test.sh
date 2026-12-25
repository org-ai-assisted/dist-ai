#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003  ## 3-space indent to match the dm-release-run-tests siblings

## Pins vbox-mok-extract's request-read bounds (read_req_as_caller), the root privleap action's reads
## of CALLER-OWNED request files:
##   * FINDING 1 (killable) -- the read must not block the root worker forever. A request file swapped
##     for an unopened FIFO blocks head's open(); the ROOT-side timeout (outside setpriv, so a
##     caller-UID peer cannot SIGSTOP the timer) must kill it. RED pre-fix: no timeout -> the open
##     hangs and only the test's OUTER timeout fires (slow).
##   * FINDING 2 (root-side cap) -- the 1 MiB cap must hold on the ROOT end of the pipe, not only in
##     the caller-side head. On yama.ptrace_scope=0 a caller-UID peer can pidfd_getfd the setpriv
##     child's fd 1 and write PAST the caller-side head; the root-side head still bounds it. Simulated
##     here by overriding read_req_caller_side to over-produce. RED pre-fix: a single caller-side head
##     caps nothing on the root side -> the full 2 MiB reaches the destination.
##   * FINDING 5 (run_as_caller killable) -- EVERY caller-privileged probe (test/realpath/stat), not
##     only the reads, is root-side timeout'd: a SIGSTOP'd (here: slow) caller child cannot pin the
##     root worker in wait(). RED pre-fix: run_as_caller has no timeout -> the frozen child hangs root.
##   * FINDING 6 (root head killable) -- the ROOT-side head in read_req_as_caller is timeout'd too: a
##     holder keeping the pipe's write end open after the left read returns (a pidfd peer) cannot pin
##     the root head waiting for EOF. RED pre-fix: the unbounded root head blocks until the holder exits.
##
## Drives the REAL functions (sourced define-only). No VM, no root, no privleap.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

test_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
subject=""
for candidate in "${VBOX_MOK_EXTRACT_BIN:-}" \
   "${test_dir}/../../libexec/image-test/vbox-mok-extract" \
   "/usr/libexec/image-test/vbox-mok-extract"; do
   [ -n "${candidate}" ] || continue
   if [ -x "${candidate}" ]; then
      subject="$(readlink --canonicalize -- "${candidate}")"
      break
   fi
done
[ -n "${subject}" ] || { printf '%s\n' "FATAL: vbox-mok-extract not found" >&2; exit 1; }

work="$(mktemp --directory --tmpdir mok-extract-bounds-test.XXXXXX)"
# shellcheck disable=SC2317  ## runs via the EXIT trap
## Distinct name: `source "${subject}"` below defines the subject's OWN cleanup() (which clears the
## subject's work_dir, empty in this sourced-define-only context); a shared name would override this
## trap target and leak ${work}.
bounds_cleanup() { safe-rm --recursive --force -- "${work}"; }
trap bounds_cleanup EXIT

# shellcheck disable=SC1090
source "${subject}"

failures=0
passes=0
check() {
   if [ "$2" = 'true' ]; then
      printf '%s\n' "ok: $1"
      passes=$((passes + 1))
   else
      printf '%s\n' "FAIL: $1" >&2
      failures=$((failures + 1))
   fi
}

## --- FINDING 2: the root-side head caps an over-producing caller-side read to 1 MiB ---
## Override read_req_caller_side (in a subshell, so the real one is untouched) to emit 2 MiB UNCAPPED,
## standing in for a pidfd peer writing past the caller-side head. read_req_as_caller must still cap.
## The over-producer gets SIGPIPE once the root-side head has taken its 1 MiB and closed the pipe --
## that SIGPIPE IS the cap firing, so the nonzero pipeline rc is expected; wc still captured the count.
out_bytes="$(
   # shellcheck disable=SC2317  ## invoked indirectly by read_req_as_caller
   read_req_caller_side() { head --bytes=2097152 -- /dev/zero; }
   read_req_as_caller unused | wc -c
)" || true
check "root-side cap bounds an over-producing caller-side read to 1 MiB (got ${out_bytes})" \
   "$([ "${out_bytes}" = '1048576' ] && printf '%s' true || printf '%s' false)"

## --- FINDING 1: a FIFO request read is killed by the internal timeout, not left to hang ---
## An unopened FIFO blocks head's open(). Wrap the read in an OUTER timeout far larger than the
## internal one (10s + 5s kill), so a fast return means the INTERNAL timeout fired; a pre-fix hang
## only ends when the OUTER timeout trips. PASS = the read returned WELL under the outer window.
fifo="${work}/req-fifo"
mkfifo -- "${fifo}"
start="$(date +%s)"
rc=0
# shellcheck disable=SC2016  ## $1/$2 are the CHILD bash's positional params, expanded there
timeout --kill-after=5 40 "${BASH:-bash}" -c \
   'source -- "$1"; read_req_as_caller "$2" >/dev/null 2>&1' \
   bounds-canary "${subject}" "${fifo}" || rc=$?
elapsed=$(( $(date +%s) - start ))
## The internal timeout kills head, so read_req_as_caller exits NONZERO (pipefail). The assertion is
## about LIVENESS: it returned quickly (internal timeout), not after the 40s outer backstop.
## rc 124 confirms the INTERNAL timeout actually fired; a missing `timeout` (127) or an unsourced
## subject would also return fast, passing an elapsed-only check without exercising the read.
check "a FIFO request read is bounded by the internal timeout, not hung (rc ${rc}, elapsed ${elapsed}s)" \
   "$([ "${elapsed}" -lt 25 ] && [ "${rc}" -eq 124 ] && printf '%s' true || printf '%s' false)"

## --- FINDING 5: run_as_caller is root-side timeout'd -- a frozen caller probe cannot pin the root
## worker. caller_prefix is overridden to a sleep, standing in for a SIGSTOP'd setpriv child. The
## root-side timeout (fast via VBOX_MOK_PROBE_TIMEOUT) must kill it; RED pre-fix: no timeout -> hangs.
start="$(date +%s)"
rc=0
# shellcheck disable=SC2016  ## $1 is the CHILD bash's positional param, expanded there
VBOX_MOK_PROBE_TIMEOUT=2 timeout --kill-after=5 40 "${BASH:-bash}" -c \
   'source -- "$1"; caller_prefix=(sleep); run_as_caller 30 >/dev/null 2>&1' \
   probe-canary "${subject}" || rc=$?
elapsed=$(( $(date +%s) - start ))
check "run_as_caller is bounded by the root-side timeout, not hung (rc ${rc}, elapsed ${elapsed}s)" \
   "$([ "${elapsed}" -lt 15 ] && [ "${rc}" -eq 124 ] && printf '%s' true || printf '%s' false)"

## --- FINDING 6: the ROOT-side head in read_req_as_caller is timeout'd too. The left read is
## overridden to return at once but leave a BACKGROUNDED child holding the pipe's write end open (a
## pidfd peer); the root head must not block on EOF. RED pre-fix: the unbounded head waits for the
## holder to exit (~20s), only the outer timeout saving it.
start="$(date +%s)"
rc=0
# shellcheck disable=SC2016  ## $1 is the CHILD bash's positional param, expanded there
VBOX_MOK_PROBE_TIMEOUT=2 timeout --kill-after=5 40 "${BASH:-bash}" -c \
   'source -- "$1"; read_req_caller_side() { printf "%s" short; sleep 20 & }; read_req_as_caller unused >/dev/null 2>&1' \
   roothead-canary "${subject}" || rc=$?
elapsed=$(( $(date +%s) - start ))
check "the root-side head is bounded by the timeout, not hung on a held-open pipe (rc ${rc}, elapsed ${elapsed}s)" \
   "$([ "${elapsed}" -lt 15 ] && [ "${rc}" -eq 124 ] && printf '%s' true || printf '%s' false)"

## --- FINDING (agy #2 cap): run_as_caller_capped ROOT-side bounds a `$(...)` probe capture to 1 MiB.
## The realpath probe (the one remaining captured command substitution; the ownership check is now an
## exit-code 'test -O', not a captured stat) is bounded; on yama.ptrace_scope=0 a
## caller-UID peer pidfd_getfd'ing the setpriv child's fd 1 could stream past the caller side into
## root's `$()` buffer. Override run_as_caller (subshell) to over-produce 2 MiB uncapped, standing in
## for that peer; run_as_caller_capped must still cap. RED pre-fix: the captures used BARE
## `$(run_as_caller ...)` with no root-side cap (and no such function), so nothing bounded root's side.
cap_out="$(
   # shellcheck disable=SC2317  ## invoked indirectly by run_as_caller_capped
   run_as_caller() { head --bytes=2097152 -- /dev/zero; }
   run_as_caller_capped probe | wc -c
)" || true
check "run_as_caller_capped bounds an over-producing probe capture to 1 MiB (got ${cap_out})" \
   "$([ "${cap_out}" = '1048576' ] && printf '%s' true || printf '%s' false)"

## --- FINDING (agy #2 liveness): the ROOT-side head in run_as_caller_capped is timeout'd, so a peer
## holding the pipe's write end open after the probe returns (pidfd) cannot pin bash's `$()` on EOF.
## Override run_as_caller to return at once but leave a BACKGROUNDED child holding the write end.
start="$(date +%s)"
rc=0
# shellcheck disable=SC2016  ## $1 is the CHILD bash's positional param, expanded there
VBOX_MOK_PROBE_TIMEOUT=2 timeout --kill-after=5 40 "${BASH:-bash}" -c \
   'source -- "$1"; run_as_caller() { printf "%s" short; sleep 20 & }; run_as_caller_capped probe >/dev/null 2>&1' \
   capcap-canary "${subject}" || rc=$?
elapsed=$(( $(date +%s) - start ))
check "run_as_caller_capped is not pinned by a held-open pipe write end (rc ${rc}, elapsed ${elapsed}s)" \
   "$([ "${elapsed}" -lt 15 ] && [ "${rc}" -eq 124 ] && printf '%s' true || printf '%s' false)"

## --- FINDING (agy #3): the symlink refusal FAILS CLOSED on a timed-out caller `test -L`. A same-UID
## peer SIGSTOPs the setpriv test child (kill checks only UID, so this works under ANY
## yama.ptrace_scope); the root-side timeout kills it (124/137). A bare `test -L ... && die` skips die
## on 124 -> fail OPEN; the fix dies with a "could not be checked" refusal. Drive the REAL main()
## (sourced), pointing caller_prefix at a stub that ignores its args and sleeps (a hung probe), with a
## fast VBOX_MOK_PROBE_TIMEOUT. RED pre-fix: main falls through the symlink checks and dies later at
## `test -f` with "missing or not a regular file" -- NOT the "could not be checked" fail-closed message.
hang="${work}/hang-probe"
printf '%s\n' '#!/bin/bash' 'exec sleep 30' > "${hang}"
chmod +x -- "${hang}"
fc_rc=0
fc_err="${work}/failclosed.err"
# shellcheck disable=SC2016  ## $1 subject $2 hang-stub $3 uid expand in the CHILD bash
VBOX_MOK_PROBE_TIMEOUT=2 timeout --kill-after=5 40 "${BASH:-bash}" -c \
   'source -- "$1"; caller_prefix=("$2"); PRIVLEAP_CALLER_UID="$3"; main' \
   failclosed-canary "${subject}" "${hang}" "$(id -u)" >/dev/null 2>"${fc_err}" || fc_rc=$?
check "symlink refusal fails CLOSED on a timed-out test -L (main refuses with the fail-closed message, rc ${fc_rc})" \
   "$([ "${fc_rc}" -ne 0 ] && grep --quiet -- 'could not be checked' "${fc_err}" && printf '%s' true || printf '%s' false)"

if [ "${failures}" -ne 0 ]; then
   printf '%s\n' "${failures} mok-extract-bounds assertion(s) failed" >&2
   printf '%s\n' "${passes} pass, ${failures} fail, 0 skip" >&2
   exit 1
fi
printf '%s\n' "$(basename -- "$0"): all mok-extract-bounds assertions passed"
printf '%s\n' "${passes} pass, 0 fail, 0 skip"
exit 0
