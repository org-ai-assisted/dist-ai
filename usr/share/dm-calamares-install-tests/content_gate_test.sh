#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Unit-tests the sourceable content gate (content-gate.bsh content_gate_run), the DISPLAY/publish
## half of screenshot-validity. Drives the REAL function (sourced define-only) over a temp shot_dir
## with image-text-assert + image-ocr-sidecar STUBBED (a unit-isolation stub -- the real tools are
## OCR, covered by their own suites). Asserts the graduated policy maps each image-text-assert exit
## to the right per-shot .status token (validated/mismatch/unvalidated/ocr-error), that a broken
## golden (exit 2) counts as a failing content check, that a no-golden stage is UNVALIDATED (never a
## pass, never a fail), that the OCR text sidecars are published, and that content_gate_run RETURNS
## the content-mismatch count so the lane flips the run rc.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

test_dir="$(dirname -- "$(readlink --canonicalize -- "$0")")"

lib="${CONTENT_GATE_LIB:-}"
if [ -z "${lib}" ]; then
   if [ -f "${test_dir}/../../libexec/image-test/content-gate.bsh" ]; then
      lib="${test_dir}/../../libexec/image-test/content-gate.bsh"
   else
      lib='/usr/libexec/image-test/content-gate.bsh'
   fi
fi
[ -r "${lib}" ] || { printf '%s\n' "FATAL: content-gate.bsh not found at ${lib}" >&2; exit 1; }
# shellcheck disable=SC1090
source "${lib}"

work="$(mktemp --directory --tmpdir content-gate-test.XXXXXX)"
## realpath away a symlinked TMPDIR (e.g. /tmp/link -> /tmp/real): this suite drives the REAL
## image-sidecar-stamp, whose per-component O_NOFOLLOW walk (open_checked_write_fd) rejects a
## symlinked ANCESTOR, so a symlinked work root would FALSE-FAIL every .status write. Same guard
## as the sibling OCR suites and image_gate_hardening_canaries.py:main.
work="$(realpath -- "${work}")"
# shellcheck disable=SC2317  ## runs via the EXIT trap
cleanup() { safe-rm --recursive --force -- "${work}"; }
trap cleanup EXIT

pass=0
fail=0
check() {
   local label="$1" got="$2" want="$3"
   if [ "${got}" = "${want}" ]; then
      printf '%s\n' "ok: ${label}"
      pass=$((pass + 1))
   else
      printf '%s\n' "FAIL: ${label} (got '${got}', want '${want}')" >&2
      fail=$((fail + 1))
   fi
}

## Stub image-text-assert: map the LAST arg (the image) to an exit code so every graduated branch
## is exercised deterministically -- 0 validated, 1 mismatch, 2 broken golden, 3 OCR read error.
assert_stub="${work}/image-text-assert"
cat > "${assert_stub}" <<'STUB'
#!/bin/bash
img="${*: -1}"
case "${img}" in
   *-good.png) exit 0 ;;
   *-bad.png) exit 1 ;;
   *-broken.png) exit 2 ;;
   *-ocrerr.png) exit 3 ;;
   *) exit 0 ;;
esac
STUB

## Stub image-ocr-sidecar: write a .ocr.txt beside every png in the dir it is handed.
ocr_stub="${work}/image-ocr-sidecar"
cat > "${ocr_stub}" <<'STUB'
#!/bin/bash
d="${*: -1}"
for f in "${d}"/*.png; do
   [ -f "${f}" ] && printf '%s\n' 'stub ocr text' > "${f}.ocr.txt"
done
STUB
chmod +x "${assert_stub}" "${ocr_stub}"
export IMAGE_TEXT_ASSERT="${assert_stub}"
export IMAGE_OCR_SIDECAR="${ocr_stub}"

## The .status writer is NOT stubbed: the hardening cases below exercise its REAL per-component
## O_NOFOLLOW openat walk (image-sidecar-stamp -> image_gate.open_checked_write_fd). Resolve it from
## the checkout, else the installed path.
stamp_bin="${IMAGE_SIDECAR_STAMP:-}"
if [ -z "${stamp_bin}" ]; then
   if [ -x "${test_dir}/../../bin/image-sidecar-stamp" ]; then
      stamp_bin="${test_dir}/../../bin/image-sidecar-stamp"
   else
      stamp_bin='/usr/bin/image-sidecar-stamp'
   fi
fi
[ -x "${stamp_bin}" ] || { printf '%s\n' "FATAL: image-sidecar-stamp not found at ${stamp_bin}" >&2; exit 1; }
export IMAGE_SIDECAR_STAMP="${stamp_bin}"

## shot_dir: one shot per branch. Golden present for good/bad/broken/ocrerr; ABSENT for nogold.
shot_dir="${work}/shots"
golden_dir="${work}/golden"
mkdir --parents -- "${shot_dir}" "${golden_dir}"
for s in 10-good 20-bad 30-ocrerr 40-broken 50-nogold; do
   printf '%s' 'PNG' > "${shot_dir}/${s}.png"
done
for g in good bad ocrerr broken; do
   printf '%s\n' 'token' > "${golden_dir}/${g}.tokens"
done

## A non-png sibling (a card or a status file) must be IGNORED by the gate loop (globs *.png only).
printf '%s\n' 'card text' > "${shot_dir}/15-vm-defined.card.txt"

## content_gate_run echoes the mismatch count on stdout (a count via exit status would wrap at
## 256 -> a false pass); capture it.
mismatch="$(content_gate_run "${golden_dir}" "${shot_dir}")"

## Per-shot .status token for each graduated branch.
check "validated shot -> status validated" "$(cat -- "${shot_dir}/10-good.png.status")" 'validated'
check "mismatch shot -> status mismatch" "$(cat -- "${shot_dir}/20-bad.png.status")" 'mismatch'
check "ocr-error shot -> status ocr-error" "$(cat -- "${shot_dir}/30-ocrerr.png.status")" 'ocr-error'
check "broken-golden shot -> status mismatch (fails the check)" \
   "$(cat -- "${shot_dir}/40-broken.png.status")" 'mismatch'
check "no-golden shot -> status unvalidated" "$(cat -- "${shot_dir}/50-nogold.png.status")" 'unvalidated'

## content_gate_run RETURNS the content-mismatch count (bad + broken = 2) so the lane flips rc.
check "returns the mismatch count (bad + broken)" "${mismatch}" '2'

## OCR sidecars published beside every shot (evidence).
check "OCR sidecar written for a shot" \
   "$([ -s "${shot_dir}/10-good.png.ocr.txt" ] && printf '%s' yes || printf '%s' no)" 'yes'

## The card .txt must get NO .status (the gate globs *.png only -- a card is never a shot).
check "card .card.txt gets no .status" \
   "$([ -e "${shot_dir}/15-vm-defined.card.txt.status" ] && printf '%s' bad || printf '%s' no)" 'no'

## Canary for the 8-bit exit-status wrap: 300 mismatching shots must report 300, not 300&255=44
## or (at 256) a false 0. The count is echoed on stdout precisely so it cannot wrap.
wrap_dir="${work}/wrapshots"
mkdir --parents -- "${wrap_dir}"
printf '%s\n' 'token' > "${golden_dir}/bad.tokens"
i=100
while [ "${i}" -lt 400 ]; do
   printf '%s' 'PNG' > "${wrap_dir}/${i}-bad.png"
   i=$((i + 1))
done
wrap_mismatch="$(content_gate_run "${golden_dir}" "${wrap_dir}")"
check "300 mismatches report 300 (no 8-bit wrap)" "${wrap_mismatch}" '300'

## --- hardening: the shot dir is chowned to TEST_USER, so content_gate_run (run as root) must not let
## --- TEST_USER turn its writes/reads into an LPE. A DEDICATED dir so the planted symlinks below cannot
## --- taint the branch/wrap assertions above.
harden_dir="${work}/harden"
mkdir --parents -- "${harden_dir}"

## (a) WRITE primitive: a pre-planted SYMLINK at <shot>.status must NOT be followed -- root's write
## would otherwise clobber the symlink's target (a root-owned file). The O_NOFOLLOW walk fails the
## write (ELOOP on the leaf); the stale/hostile sidecar is then CLEARED through the same walk --
## os.unlink removes the symlink AS THE LINK, never touching its target -- so no forged/stale token
## survives (absence == unvalidated), and the root victim is intact.
victim="${work}/victim-root-file"
printf '%s\n' 'ORIGINAL-ROOT-CONTENT' > "${victim}"
printf '%s' 'PNG' > "${harden_dir}/10-good.png"
ln --symbolic -- "${victim}" "${harden_dir}/10-good.png.status"
content_gate_run "${golden_dir}" "${harden_dir}" >/dev/null
check "a symlinked .status leaf is NOT followed -- the root-owned symlink target is not clobbered" \
   "$(cat -- "${victim}")" 'ORIGINAL-ROOT-CONTENT'
if [ -e "${harden_dir}/10-good.png.status" ] || [ -L "${harden_dir}/10-good.png.status" ]; then
   a_leaf_state='present'
else
   a_leaf_state='cleared'
fi
check "a hostile symlink .status leaf is cleared (removed), not left as a stale/forged verdict" \
   "${a_leaf_state}" 'cleared'

## (b) READ primitive: a SYMLINK shot is skipped entirely (not OCR-read, not stamped) -- so TEST_USER
## cannot aim root's OCR read at a file it cannot itself open.
ln --symbolic -- "${victim}" "${harden_dir}/20-symlinkshot.png"
content_gate_run "${golden_dir}" "${harden_dir}" >/dev/null
check "a symlinked shot is skipped -- no .status stamped for it" \
   "$([ -e "${harden_dir}/20-symlinkshot.png.status" ] && printf '%s' bad || printf '%s' no)" 'no'

## (c) WRITE no-hang: a pre-planted FIFO at <shot>.status (not a symlink, so the old `[ -L ]` guard
## missed it) must NOT block root's `>` forever on open(). noclobber's O_EXCL refuses any pre-existing
## path. Driven in a child under an OUTER timeout far larger than the run needs; RED pre-fix: root's
## write into the unopened FIFO hangs and only the 40s outer timeout ends it.
fifo_dir="${work}/fifohang"
mkdir --parents -- "${fifo_dir}"
printf '%s' 'PNG' > "${fifo_dir}/10-good.png"
mkfifo -- "${fifo_dir}/10-good.png.status"
fifo_start="$(date +%s)"
fifo_rc=0
# shellcheck disable=SC2016  ## $1..$5 are the CHILD bash's positional params, expanded there
timeout --kill-after=5 40 "${BASH:-bash}" -c \
   'source -- "$1"; IMAGE_TEXT_ASSERT="$2" IMAGE_OCR_SIDECAR="$3" content_gate_run "$4" "$5" >/dev/null 2>&1' \
   fifo-canary "${lib}" "${assert_stub}" "${ocr_stub}" "${golden_dir}" "${fifo_dir}" || fifo_rc=$?
fifo_elapsed=$(( $(date +%s) - fifo_start ))
## rc 127 means `timeout` (or the sourced lib) never ran -- a fast non-hang for the WRONG reason;
## require the child to have actually run content_gate_run, so elapsed alone cannot read green.
check "a FIFO .status does not hang root's write (rc ${fifo_rc}, elapsed ${fifo_elapsed}s)" \
   "$([ "${fifo_elapsed}" -lt 25 ] && [ "${fifo_rc}" -ne 127 ] && printf '%s' fast || printf '%s' hung)" 'fast'

## (d) WRITE no-ancestor-follow: a symlinked ANCESTOR of the shot dir must NOT be followed on the
## .status write. The per-component O_NOFOLLOW walk (image-sidecar-stamp) refuses it, so root does
## not clobber a sentinel in the REAL tree THROUGH the link. RED pre-fix (`dd oflag=nofollow` guards
## only the LEAF, so the ancestor is still resolved): root follows the link and overwrites the
## sentinel. Mirrors the ancestor case in image_ocr_sidecar_security_test.sh.
anc_base="${work}/ancbase"
mkdir --parents -- "${anc_base}/shots"
printf '%s' 'PNG' > "${anc_base}/shots/10-good.png"
printf '%s\n' 'ANCESTOR_STATUS_SENTINEL_DO_NOT_CLOBBER' > "${anc_base}/shots/10-good.png.status"
ln --symbolic -- "${anc_base}" "${work}/anclink"
content_gate_run "${golden_dir}" "${work}/anclink/shots" >/dev/null
check "a symlinked ANCESTOR of the shot dir is refused -- the .status sentinel is NOT clobbered through it" \
   "$(cat -- "${anc_base}/shots/10-good.png.status")" 'ANCESTOR_STATUS_SENTINEL_DO_NOT_CLOBBER'

## (e) STALE-GREEN fail-closed (codex repro): a prior-run 'validated' .status on a now-UNVALIDATED
## (no-golden) shot, reached through a symlinked ANCESTOR so BOTH the stamp write AND the safe clear
## are refused (O_NOFOLLOW walk). The gate must NOT let the stale green read through silently: it
## fails the shot CLOSED, so content_gate_run echoes a NON-ZERO count (-> the lane sets rc=1). RED
## pre-fix: the bare `|| true` swallowed the failed stamp, the stale 'validated' persisted, and the
## echoed count stayed 0 (a FALSE PASS). The real-tree sentinel must stay intact -- clearing it would
## mean following the ancestor link, the very LPE this gate refuses (see case (d)).
stale_base="${work}/stalegreen"
mkdir --parents -- "${stale_base}/real/shots"
printf '%s' 'PNG' > "${stale_base}/real/shots/10-nogold.png"
printf '%s\n' 'validated' > "${stale_base}/real/shots/10-nogold.png.status"
ln --symbolic -- "${stale_base}/real" "${stale_base}/link"
stale_count="$(content_gate_run "${golden_dir}" "${stale_base}/link/shots")"
check "stale 'validated' + a refused stamp (symlinked ancestor) fails CLOSED (echoed count > 0)" \
   "$([ "${stale_count}" -gt 0 ] && printf '%s' failclosed || printf '%s' falsegreen)" 'failclosed'
check "stale-green fail-closed does NOT clobber the real-tree sentinel through the ancestor link" \
   "$(cat -- "${stale_base}/real/shots/10-nogold.png.status")" 'validated'

## (f) FAIL-CLOSED on an UNEXPECTED stamp exit (agy+grok): the gate trusts ONLY exit 0 (wrote) and 4
## (write failed but stale sidecar VERIFIED cleared). Any other code -- Python's generic rc 1 from an
## uncaught exception, an ImportError on a version-skewed deploy, a stdin/stderr OSError -- must fail
## the shot CLOSED, never be misread as a safe clear. A stub stamp that exits 1 stands in for that
## crash (forcing content_gate_run's stamp-failure branch deterministically); with a stale 'validated'
## present the run must fail closed. RED on a mapping that treated rc 1 as "cleared" (the shot would
## read green despite the crashed stamp). Isolated dir so the stub cannot taint the real-tool cases.
crash_stub="${work}/image-sidecar-stamp-crash"
printf '%s\n' '#!/bin/bash' 'exit 1' > "${crash_stub}"
chmod +x "${crash_stub}"
crash_dir="${work}/crashstamp"
mkdir --parents -- "${crash_dir}"
printf '%s' 'PNG' > "${crash_dir}/10-nogold.png"
printf '%s\n' 'validated' > "${crash_dir}/10-nogold.png.status"
crash_count="$(IMAGE_SIDECAR_STAMP="${crash_stub}" content_gate_run "${golden_dir}" "${crash_dir}")"
check "an unexpected stamp exit (rc 1 -- a crash/skew stand-in) fails the shot CLOSED, not misread as cleared" \
   "$([ "${crash_count}" -gt 0 ] && printf '%s' failclosed || printf '%s' falsegreen)" 'failclosed'

## (g) the gate trusts ONLY the FRESH cleared code 4 -- NOT a foreign/legacy "cleared" code (codex+agy:
## a version-skewed stamp, or an intermediate build that used 3 for a DIFFERENT meaning, must not be
## read as a safe clear). A stub exiting 3 stands in for such a stamp; with a stale 'validated' the run
## must fail CLOSED. RED if the gate trusts 3 (e.g. a `-ne 3` regression) -- the stale green would pass.
legacy_stub="${work}/image-sidecar-stamp-legacy3"
printf '%s\n' '#!/bin/bash' 'exit 3' > "${legacy_stub}"
chmod +x "${legacy_stub}"
legacy_dir="${work}/legacystamp"
mkdir --parents -- "${legacy_dir}"
printf '%s' 'PNG' > "${legacy_dir}/10-nogold.png"
printf '%s\n' 'validated' > "${legacy_dir}/10-nogold.png.status"
legacy_count="$(IMAGE_SIDECAR_STAMP="${legacy_stub}" content_gate_run "${golden_dir}" "${legacy_dir}")"
check "a foreign/legacy stamp 'cleared' code (3) is NOT trusted -- the shot fails CLOSED" \
   "$([ "${legacy_count}" -gt 0 ] && printf '%s' failclosed || printf '%s' falsegreen)" 'failclosed'

## (h) image-sidecar-stamp's diagnostic is TRULY best-effort (codex+agy): a CLOSED stderr (`2>&-`)
## makes sys.stderr None so sys.stderr.write raises AttributeError (NOT OSError). On a CLEARABLE leaf
## symlink the clear succeeds, so the honest code is 4 -- the diagnostic failure must NOT flip it to a
## fail-closed code. RED pre-fix (the `except OSError` let AttributeError escape -> exit 1), which
## would spuriously fail a genuinely-cleared shot closed. Drive the REAL stamp directly with fd 2 shut.
diag_base="${work}/diagstderr"
mkdir --parents -- "${diag_base}"
printf '%s\n' 'ROOT-VICTIM' > "${diag_base}/victim"
ln --symbolic -- "${diag_base}/victim" "${diag_base}/10-x.png.status"
diag_rc=0
printf '%s\n' 'unvalidated' | "${stamp_bin}" -- "${diag_base}/10-x.png.status" 2>&- || diag_rc=$?
check "a clearable leaf with CLOSED stderr still exits the verified-cleared code 4 (diag cannot flip it)" \
   "${diag_rc}" '4'
## Verify the clear ACTUALLY happened (not merely that the tool exited 4): a code-4 that skipped
## remove_checked would leave the hostile symlink. Mirror case (a)'s absence check.
if [ -e "${diag_base}/10-x.png.status" ] || [ -L "${diag_base}/10-x.png.status" ]; then
   h_leaf_state='present'
else
   h_leaf_state='cleared'
fi
check "...and the closed-stderr clear actually REMOVED the hostile symlink leaf" \
   "${h_leaf_state}" 'cleared'
check "...and the closed-stderr clear did not touch the symlink's root victim" \
   "$(cat -- "${diag_base}/victim")" 'ROOT-VICTIM'

printf '%s\n' "" "${pass} pass, ${fail} fail, 0 skip"
[ "${fail}" -eq 0 ] || { printf '%s\n' "FAILED" >&2; exit 1; }
printf '%s\n' "OK"
