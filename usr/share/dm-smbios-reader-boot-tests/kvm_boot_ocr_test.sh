#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Pins the native-KVM boot OCR driver (kvm-boot-ocr + gui-drive.bsh gui_ocr/gui_wait_for):
##   - the SAVED milestone frame is the EXACT frame that MATCHED (via GUI_LAST_SHOT), not a fresh
##     post-match re-capture -- which a DPMS/console blank in the gap can turn black (a fast-idling
##     lxqt desktop published an all-black 'desktop' frame that way). Canary: the GUESTCTL `shot`
##     verb is called EXACTLY ONCE (the matching poll) and the saved png is the matched (text)
##     content, never the later black one.
##   - an empty --expect REGEX is refused (it would match any frame, even black, vacuously).
## Drives the REAL kvm-boot-ocr with DM_KVM_CTL_LOCAL (kvm-ctl-local stub) + TESSERACT stub; no VM.

## style-ok: R-003 -- 3-space indent to match the dm-smbios-reader-boot-tests siblings.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

here="$(cd -- "$(dirname -- "$(readlink --canonicalize -- "$0")")" && pwd)"
driver="${here}/kvm-boot-ocr"
[ -x "${driver}" ] || { printf '%s\n' "FAIL: kvm-boot-ocr not found at ${driver}" >&2; exit 1; }

pass=0
fail=0
## negate a command for an assert (a bare leading `!` cannot be passed as assert's $1).
refute() { ! "$@"; }
assert() {
   local label="$1"
   shift
   if "$@"; then
      pass=$(( pass + 1 ))
      printf '%s\n' "PASS: ${label}"
   else
      fail=$(( fail + 1 ))
      printf '%s\n' "FAIL: ${label}"
   fi
}

work="$(mktemp --directory --tmpdir dmrt-kvmocr.XXXXXX)"
# shellcheck disable=SC2317  ## runs via the EXIT trap
cleanup() { safe-rm --recursive --force -- "${work}"; }
trap cleanup EXIT

stub_dir="${work}/bin"
install -d -- "${stub_dir}"
export SHOT_COUNT="${work}/shot.count"
printf '%s\n' 0 > "${SHOT_COUNT}"

## kvm-ctl-local stub: `DOMAIN shot FILE` writes the FIRST (matching) frame as text, every LATER
## shot as a black frame, and counts shot calls; `DOMAIN chord ...` is the DPMS wake (no-op, not
## counted). So a correct driver that saves the MATCHED frame shots exactly once and keeps the text.
cat > "${stub_dir}/kvm-ctl-local" <<'EOF'
#!/bin/bash
verb="$2"
## Record EVERY verb in order so a canary can assert a DPMS wake (chord) precedes the stuck capture.
printf '%s\n' "${verb}" >> "${CALL_LOG:-/dev/null}"
case "${verb}" in
   shot)
      file="$3"
      ## STUCK_SHOT_FAIL: simulate a failed RECAPTURE of the stuck frame (target ends -stuck.png) so the
      ## gui_save_stuck fallback is exercised; ordinary poll shots (NN-<label>.png) still succeed.
      if [ -n "${STUCK_SHOT_FAIL:-}" ]; then
         case "${file}" in
            *-stuck.png)
               exit 1
               ;;
         esac
      fi
      ## STUCK_RECAPTURE_TEXT: give a fresh -stuck.png RECAPTURE DIFFERENT text than the poll frames, so
      ## a canary can tell a preferred polled frame (the one that matched) from a racy recapture that
      ## caught a later, misleading screen (codex finding). A correct gui_save_stuck prefers the polled
      ## frame and never calls this recapture at all.
      if [ -n "${STUCK_RECAPTURE_TEXT:-}" ]; then
         case "${file}" in
            *-stuck.png)
               printf '%s\n' "${STUCK_RECAPTURE_TEXT}" > "${file}"
               exit 0
               ;;
         esac
      fi
      n="$(cat "${SHOT_COUNT}")"
      n=$(( n + 1 ))
      printf '%s\n' "${n}" > "${SHOT_COUNT}"
      ## OCR_TEXT (when set) is the frame's OCR text verbatim -- used by the abort/timeout canaries.
      ## Unset = the near-black counter behavior: frame 1 carries the matching text, every later frame
      ## is black (so a correct driver that saves the MATCHED frame keeps the text).
      if [ -n "${OCR_TEXT:-}" ]; then
         printf '%s\n' "${OCR_TEXT}" > "${file}"
      elif [ "${n}" -eq 1 ]; then
         printf '%s\n' 'TEXTREADY' > "${file}"
      else
         printf '%s\n' 'BLACKFRAME' > "${file}"
      fi
      ;;
   chord)
      ## DPMS wake -- no frame, not counted.
      ;;
   type-stdin)
      ## run_check pipes the check command into type-stdin. DRAIN it: an unread pipe would EPIPE the
      ## upstream printf, which under the driver's pipefail would abort run_check. The typed text does
      ## not drive OCR here (OCR_TEXT does), so discarding it is faithful to this stub's model.
      cat >/dev/null 2>&1 || true
      ;;
esac
exit 0
EOF

## tesseract stub: a frame holding TEXTREADY OCRs to the login banner; anything else (a black frame)
## OCRs to nothing. Mirrors `tesseract IMG stdout`.
cat > "${stub_dir}/tesseract" <<'EOF'
#!/bin/bash
img="$1"
if grep --quiet --fixed-strings -- 'TEXTREADY' "${img}" 2>/dev/null; then
   printf '%s\n' 'login:'
elif grep --quiet --fixed-strings -- 'BLACKFRAME' "${img}" 2>/dev/null; then
   : ## a black frame OCRs to nothing
else
   ## an OCR_TEXT frame: its content IS the OCR text.
   cat -- "${img}" 2>/dev/null || true
fi
exit 0
EOF
chmod +x "${stub_dir}/kvm-ctl-local" "${stub_dir}/tesseract"

shot_dir="${work}/shots"
install -d -- "${shot_dir}"

## -- the save-matched-frame canary --------------------------------------------------------------
ocr_rc=0
DM_KVM_CTL_LOCAL="${stub_dir}/kvm-ctl-local" TESSERACT="${stub_dir}/tesseract" \
   "${driver}" --domain d --shot-dir "${shot_dir}" --expect 'login=login:' >/dev/null 2>&1 || ocr_rc=$?
assert "driver reached the milestone (rc 0)" test "${ocr_rc}" -eq 0
assert "saved milestone frame is the MATCHED (text) frame, NOT a later black re-capture" \
   grep --quiet --fixed-strings -- 'TEXTREADY' "${shot_dir}/01-login.png"
assert "saved milestone frame is NOT the black re-capture frame" \
   refute grep --quiet --fixed-strings -- 'BLACKFRAME' "${shot_dir}/01-login.png"
## The matched frame was captured ONCE (the matching poll) -- no separate post-match re-shot that a
## blank could poison. On the pre-fix driver this was >=2 (poll shot + a re-capture shot).
assert "GUESTCTL shot was called exactly once (no post-match re-capture)" \
   test "$(cat "${SHOT_COUNT}")" -eq 1

## -- the empty-regex guard -----------------------------------------------------------------------
er_rc=0
DM_KVM_CTL_LOCAL="${stub_dir}/kvm-ctl-local" TESSERACT="${stub_dir}/tesseract" \
   "${driver}" --domain d --shot-dir "${shot_dir}" --expect 'login=' >/dev/null 2>&1 || er_rc=$?
assert "driver refuses an empty --expect REGEX (would match any frame, SETUP_RC)" test "${er_rc}" -eq 2

## -- the --domain safe-name guard (finding 4) --------------------------------------------------
## --domain is interpolated into the stuck-frame path (${vm}-stuck.png + .ocr.txt) that gui_save_stuck
## WRITES and safe-rm's. A traversing name must be REJECTED (SETUP_RC) BEFORE any run, so it can never
## escape --shot-dir. --timeout 0 would make the pre-fix driver time out and write the stuck frame to
## the traversed path (${work}/victim-stuck.png, OUTSIDE --shot-dir); the fix rejects it first.
install -d -- "${work}/dom-shots"
dv_rc=0
OCR_TEXT='nothing matches here' \
   DM_KVM_CTL_LOCAL="${stub_dir}/kvm-ctl-local" TESSERACT="${stub_dir}/tesseract" \
   "${driver}" --domain '../victim' --shot-dir "${work}/dom-shots" --timeout 0 --expect 'login=login:' >/dev/null 2>&1 || dv_rc=$?
assert "driver rejects a traversing --domain before any run ('../victim', SETUP_RC)" test "${dv_rc}" -eq 2
assert "rejected --domain wrote no stuck frame outside --shot-dir" refute test -e "${work}/victim-stuck.png"
## A git-describe '+' domain name is a SAFE component (validate_safe_filename allows '+'); it must NOT
## be rejected on the name check (the inline label charset would wrongly reject '+'). OCR_TEXT carries
## the login text so it matches on the first poll regardless of the shared shot counter (rc 0).
install -d -- "${work}/plus-shots"
pv_rc=0
OCR_TEXT='kicksecure gnu/linux, login:' \
   DM_KVM_CTL_LOCAL="${stub_dir}/kvm-ctl-local" TESSERACT="${stub_dir}/tesseract" \
   "${driver}" --domain 'dist-ai-kvm-kicksecure-cli-17-3-0-1+g7911fc2-bios' --shot-dir "${work}/plus-shots" --expect 'login=login:' >/dev/null 2>&1 || pv_rc=$?
assert "driver ACCEPTS a git-describe '+' --domain (not over-rejected)" test "${pv_rc}" -eq 0

## -- the maintenance-abort canary (MOi) --------------------------------------------------------
## A terminal FAILURE screen ("Give root password for maintenance") must ABORT (FAIL_RC), even when
## its text also satisfies the broad success regex (a bare `password` alternative). The driver's
## built-in abort regex is checked BEFORE the success regex, so a failed boot never reads as PASS.
install -d -- "${work}/maint-shots"
ab_rc=0
OCR_TEXT='give root password for maintenance (or press control-d to continue):' \
   DM_KVM_CTL_LOCAL="${stub_dir}/kvm-ctl-local" TESSERACT="${stub_dir}/tesseract" \
   "${driver}" --domain d --shot-dir "${work}/maint-shots" --expect 'desktop=password|lxqt' >/dev/null 2>&1 || ab_rc=$?
assert "driver ABORTS a maintenance screen that matches the success regex (FAIL_RC, not PASS)" \
   test "${ab_rc}" -eq 5
## finding 5: gui_ocr KEEPS the current milestone frame while polling (GUI_LAST_SHOT=01-desktop.png
## was written on the aborting poll). That milestone was NEVER reached, so gui_save_stuck must DROP it
## -- else the publisher (which names every NN-<label>.png a REACHED milestone) shows 'desktop' as
## reached beside the stuck shot. Pre-fix the leftover 01-desktop.png remains and is mispublished.
assert "aborted un-reached milestone frame is removed (not published as reached)" \
   refute test -e "${work}/maint-shots/01-desktop.png"
assert "abort still published the stuck frame into the shot dir" \
   test -s "${work}/maint-shots/d-stuck.png"

## recapture-failure fallback: if the fresh stuck RECAPTURE fails (STUCK_SHOT_FAIL), gui_save_stuck must
## REPURPOSE the last polled frame (GUI_LAST_SHOT) as the stuck evidence -- never both drop it AND
## capture nothing, which would leave the failed boot with ZERO frames. The last polled frame IS the
## stuck screen. So d-stuck.png must still hold a frame and the un-reached 01-desktop.png must be gone.
install -d -- "${work}/rescue-shots"
rescue_rc=0
OCR_TEXT='give root password for maintenance (or press control-d to continue):' \
   STUCK_SHOT_FAIL=1 \
   DM_KVM_CTL_LOCAL="${stub_dir}/kvm-ctl-local" TESSERACT="${stub_dir}/tesseract" \
   "${driver}" --domain d --shot-dir "${work}/rescue-shots" --expect 'desktop=password|lxqt' >/dev/null 2>&1 || rescue_rc=$?
assert "recapture-failed abort still FAILs (FAIL_RC)" test "${rescue_rc}" -eq 5
assert "recapture-failed abort preserved SOME failure frame (not lost to a failed re-shot)" \
   test -s "${work}/rescue-shots/d-stuck.png"
assert "recapture-failed abort did NOT leave the un-reached milestone frame" \
   refute test -e "${work}/rescue-shots/01-desktop.png"

## codex finding: the stuck evidence must be the EXACT frame that matched abort_regex (the maintenance
## screen the poll loop OCR'd), NOT a fresh recapture that can RACE the screen and catch a later,
## misleading frame. STUCK_RECAPTURE_TEXT makes any recapture OCR to a normal login banner; the fix
## prefers the polled frame (GUI_LAST_SHOT) and never recaptures, so d-stuck.png must carry the
## maintenance text, never the login banner. Pre-fix the recapture overwrote d-stuck.png with the
## misleading login frame and deleted the real maintenance frame.
install -d -- "${work}/race-shots"
race_rc=0
OCR_TEXT='give root password for maintenance (or press control-d to continue):' \
   STUCK_RECAPTURE_TEXT='kicksecure gnu/linux - stable login:' \
   DM_KVM_CTL_LOCAL="${stub_dir}/kvm-ctl-local" TESSERACT="${stub_dir}/tesseract" \
   "${driver}" --domain d --shot-dir "${work}/race-shots" --expect 'desktop=password|lxqt' >/dev/null 2>&1 || race_rc=$?
assert "racy-recapture abort FAILs (FAIL_RC)" test "${race_rc}" -eq 5
assert "stuck evidence is the MATCHED maintenance frame, not a racy recapture" \
   grep --quiet --fixed-strings -- 'give root password for maintenance' "${work}/race-shots/d-stuck.png"
assert "stuck evidence is NOT the misleading login recapture" \
   refute grep --quiet --fixed-strings -- 'stable login:' "${work}/race-shots/d-stuck.png"
assert "racy-recapture abort did NOT leave the un-reached milestone frame" \
   refute test -e "${work}/race-shots/01-desktop.png"

## agy/codex finding: a STALE or partial pre-existing ${path} must not defeat preferring the polled
## frame. Pre-populate d-stuck.png with stale prior-run bytes AND fail the recapture (STUCK_SHOT_FAIL):
## the fix MOVES the current polled frame over the stale file (mv overwrites), so d-stuck.png carries
## the current maintenance frame, never the stale one. Pre-fix (recapture-first, failure inferred from
## a NON-empty ${path}) kept the stale file, OCR'd it, and deleted the current frame.
install -d -- "${work}/stale-shots"
printf '%s\n' 'STALE_PRIOR_RUN_FRAME' > "${work}/stale-shots/d-stuck.png"
stale_rc=0
OCR_TEXT='give root password for maintenance (or press control-d to continue):' \
   STUCK_SHOT_FAIL=1 \
   DM_KVM_CTL_LOCAL="${stub_dir}/kvm-ctl-local" TESSERACT="${stub_dir}/tesseract" \
   "${driver}" --domain d --shot-dir "${work}/stale-shots" --expect 'desktop=password|lxqt' >/dev/null 2>&1 || stale_rc=$?
assert "stale-target abort FAILs (FAIL_RC)" test "${stale_rc}" -eq 5
assert "stale pre-existing stuck file is OVERWRITTEN by the current polled frame" \
   grep --quiet --fixed-strings -- 'give root password for maintenance' "${work}/stale-shots/d-stuck.png"
assert "stale-target abort did NOT keep the stale prior-run frame" \
   refute grep --quiet --fixed-strings -- 'STALE_PRIOR_RUN_FRAME' "${work}/stale-shots/d-stuck.png"
assert "stale-target abort did NOT leave the un-reached milestone frame" \
   refute test -e "${work}/stale-shots/01-desktop.png"

## agy/grok/codex finding: on TIMEOUT (no abort match) gui_save_stuck takes a FRESH capture of the
## current stuck screen, after DROPPING any stale pre-existing ${path}. A persistent $HOME (the VBox
## callers: dm-whonix-pair, dm-upgrade-regression) retains a prior run's ${vm}-stuck.png, which the
## pre-fix bare `[ -s ${path} ]` recapture guard mistook for a fresh grab -- it skipped the recapture
## and OCR'd the STALE prior-run frame as this run's evidence. --timeout 0 times out before any poll,
## so there is no polled frame to prefer and the ONLY correct evidence is a fresh recapture. Pre-fix
## the stale d-stuck.png survives; the fix clears it and captures the current screen.
## A DEDICATED dir (not the timeout-frame-in-shot-dir canary's below) so this stale pre-population
## cannot pre-satisfy that one.
install -d -- "${work}/timeout-stale-shots"
printf '%s\n' 'STALE_PRIOR_RUN_FRAME' > "${work}/timeout-stale-shots/d-stuck.png"
to_rc=0
STUCK_RECAPTURE_TEXT='fresh timeout capture of the stuck screen' \
   DM_KVM_CTL_LOCAL="${stub_dir}/kvm-ctl-local" TESSERACT="${stub_dir}/tesseract" \
   "${driver}" --domain d --shot-dir "${work}/timeout-stale-shots" --timeout 0 --expect 'login=login:' >/dev/null 2>&1 || to_rc=$?
assert "driver times out with no milestone reached (FAIL_RC)" test "${to_rc}" -eq 5
assert "timeout REPLACED the stale stuck frame with a fresh capture" \
   grep --quiet --fixed-strings -- 'fresh timeout capture' "${work}/timeout-stale-shots/d-stuck.png"
assert "timeout did NOT keep the stale prior-run frame" \
   refute grep --quiet --fixed-strings -- 'STALE_PRIOR_RUN_FRAME' "${work}/timeout-stale-shots/d-stuck.png"

## agy finding: when the stale ${path} is dropped and the fresh recapture FAILS (STUCK_SHOT_FAIL, as
## for a VBox caller whose GUI_LAST_SHOT is unset or --timeout 0), the stale ${path}.ocr.txt sidecar
## must ALSO be gone -- else it survives and pairs with whatever frame a later on_exit captures. Pre-
## fix only ${path} was removed; the fix drops ${path}.ocr.txt alongside it.
install -d -- "${work}/timeout-ocr-shots"
printf '%s\n' 'STALE_PRIOR_RUN_FRAME' > "${work}/timeout-ocr-shots/d-stuck.png"
printf '%s\n' 'STALE_PRIOR_RUN_OCR' > "${work}/timeout-ocr-shots/d-stuck.png.ocr.txt"
tocr_rc=0
STUCK_SHOT_FAIL=1 \
   DM_KVM_CTL_LOCAL="${stub_dir}/kvm-ctl-local" TESSERACT="${stub_dir}/tesseract" \
   "${driver}" --domain d --shot-dir "${work}/timeout-ocr-shots" --timeout 0 --expect 'login=login:' >/dev/null 2>&1 || tocr_rc=$?
assert "recapture-failed timeout times out (FAIL_RC)" test "${tocr_rc}" -eq 5
assert "recapture-failed timeout dropped the stale frame" \
   refute test -e "${work}/timeout-ocr-shots/d-stuck.png"
assert "recapture-failed timeout dropped the stale OCR sidecar (no mismatched pairing)" \
   refute test -e "${work}/timeout-ocr-shots/d-stuck.png.ocr.txt"

## ...but a BENIGN frame merely mentioning "maintenance" (e.g. a boot-time service description) must
## NOT abort a healthy boot: the abort token is the FULL sulogin prompt, not a bare `maintenance`.
install -d -- "${work}/benign-shots"
bn_rc=0
OCR_TEXT='system is running daily maintenance tasks; kicksecure login:' \
   DM_KVM_CTL_LOCAL="${stub_dir}/kvm-ctl-local" TESSERACT="${stub_dir}/tesseract" \
   "${driver}" --domain d --shot-dir "${work}/benign-shots" --expect 'login=login:' >/dev/null 2>&1 || bn_rc=$?
assert "driver does NOT abort a benign frame that merely contains the word 'maintenance'" \
   test "${bn_rc}" -eq 0

## -- the timeout-frame-in-shot-dir canary (MPD) ------------------------------------------------
## On a TIMEOUT the stuck frame + its OCR must land in the PUBLISHED shot dir (GUI_STUCK_DIR), not
## under $HOME -- otherwise a failed boot's cell has no screenshot. --timeout 0 times out at once.
install -d -- "${work}/timeout-shots"
to_rc=0
OCR_TEXT='still booting, nothing matches here' \
   DM_KVM_CTL_LOCAL="${stub_dir}/kvm-ctl-local" TESSERACT="${stub_dir}/tesseract" \
   "${driver}" --domain d --shot-dir "${work}/timeout-shots" --timeout 0 --expect 'login=login:' >/dev/null 2>&1 || to_rc=$?
assert "driver times out to FAIL_RC when no milestone is reached" test "${to_rc}" -eq 5
## Per-domain filename (--domain d) so a shared shot dir cannot overwrite another member's evidence.
assert "timeout stuck frame is published INTO the shot dir (not \$HOME), per-domain name" \
   test -s "${work}/timeout-shots/d-stuck.png"

## -- the stuck-frame DPMS-wake canary ----------------------------------------------------------
## The terminal stuck capture happens AFTER the poll loop's 10s sleep, long enough for a DPMS blank
## to re-arm, so it must WAKE the display before shooting -- else the failure evidence is black. The
## wake is a `chord`; assert the stuck capture is immediately preceded by one (last two calls:
## chord, shot). --timeout 0 skips the poll body, so the only calls are the stuck wake + shot.
install -d -- "${work}/wake-shots"
export CALL_LOG="${work}/calls.log"
true >| "${CALL_LOG}"
wk_rc=0
OCR_TEXT='nothing matches here' \
   DM_KVM_CTL_LOCAL="${stub_dir}/kvm-ctl-local" TESSERACT="${stub_dir}/tesseract" \
   "${driver}" --domain d --shot-dir "${work}/wake-shots" --timeout 0 --expect 'login=login:' >/dev/null 2>&1 || wk_rc=$?
assert "wake-canary run times out to FAIL_RC" test "${wk_rc}" -eq 5
assert "stuck capture is preceded by a DPMS wake (last two calls: chord then shot)" \
   test "$(tail -2 "${CALL_LOG}" | tr '\n' ',')" = 'chord,shot,'
unset CALL_LOG

## -- the in-guest release-check battery (--battery) ---------------------------------------------
## Drives the REAL driver end-to-end through run_battery -> console_login -> run_release_check_battery
## -> run_check, with NO in-guest exec channel: RELEASE_CHECK_NO_GUEST_EXEC=1 is set by run_battery,
## so run_check NEVER calls gc_run (undefined here -- vbox-session.bsh is NOT sourced) and reaches its
## verdict from the DMCHK*MARK OCR markers alone. The universal OCR_TEXT carries the getty prompt (for
## console_login) AND a check marker; all checks but 10 are routed so exactly check 10 runs (fast).
## Canary: pre-fix the driver has NO --battery flag -> it dies SETUP_RC on the unknown option, and
## gc_run would be required -> this whole path is new.
battery_skip_all_but_10=(
   --battery-skip '1:smoke' --battery-skip '5:smoke' --battery-skip '6:smoke'
   --battery-skip '4:smoke' --battery-skip '8:smoke' --battery-skip '2:smoke' --battery-skip '3:smoke'
)

## Universal OCR_TEXT carries, case-insensitively: the getty `login:`, console_login's success marker
## DMLOGINREADYMARK (so console_login confirms a shell -- NEVER a hostname/prompt substring), the check
## verdict DMCHK*MARK, and the frame-render-done DMDIAGDONEMARK (so kvm_battery_frame's bounded render
## wait returns at once). All checks but 10 are routed, so exactly check 10 runs (fast).

## PASS: check 10's frame OCRs to a PASS marker -> the battery passes, the driver returns 0, and the
## check-10 DIAGNOSTIC evidence frame (210-check10.png) is captured into the shot dir.
install -d -- "${work}/batt-pass"
bp_rc=0
OCR_TEXT='kicksecure gnu/linux login: DMLOGINREADYMARK DMCHKPASSMARK DMDIAGDONEMARK' \
   DM_KVM_CTL_LOCAL="${stub_dir}/kvm-ctl-local" TESSERACT="${stub_dir}/tesseract" \
   "${driver}" --domain d --shot-dir "${work}/batt-pass" --expect 'login=login:' \
   --battery --battery-shell cli "${battery_skip_all_but_10[@]}" >/dev/null 2>&1 || bp_rc=$?
assert "battery smoke: driver runs the battery via OCR markers and PASSES (rc 0, no gc_run)" \
   test "${bp_rc}" -eq 0
assert "battery smoke: captured the check-10 evidence frame into the shot dir" \
   test -s "${work}/batt-pass/210-check10.png"

## FRAME PREFIX: --battery-frame-prefix gateway role-prefixes the check-10 frame so a Whonix pair's
## two domains do not overwrite each other in a shared shot dir. Asserts the prefixed name exists AND
## the unprefixed name does NOT (pins F4 at the engine: the prefix actually reaches the filename).
install -d -- "${work}/batt-prefix"
bpp_rc=0
OCR_TEXT='kicksecure gnu/linux login: DMLOGINREADYMARK DMCHKPASSMARK DMDIAGDONEMARK' \
   DM_KVM_CTL_LOCAL="${stub_dir}/kvm-ctl-local" TESSERACT="${stub_dir}/tesseract" \
   "${driver}" --domain d --shot-dir "${work}/batt-prefix" --expect 'login=login:' \
   --battery --battery-shell cli --battery-frame-prefix gateway "${battery_skip_all_but_10[@]}" >/dev/null 2>&1 || bpp_rc=$?
assert "battery frame prefix: prefixed run still PASSES (rc 0)" test "${bpp_rc}" -eq 0
assert "battery frame prefix: role-prefixed check-10 frame is written" \
   test -s "${work}/batt-prefix/210-gateway-check10.png"
assert "battery frame prefix: the UNprefixed name is NOT written (prefix reached the filename)" \
   refute test -e "${work}/batt-prefix/210-check10.png"

## FAIL: the same frame OCRs to a FAIL marker -> check 10 fails -> the driver returns FAIL_RC.
install -d -- "${work}/batt-fail"
bf_rc=0
OCR_TEXT='kicksecure gnu/linux login: DMLOGINREADYMARK DMCHKFAILMARK DMDIAGDONEMARK' \
   DM_KVM_CTL_LOCAL="${stub_dir}/kvm-ctl-local" TESSERACT="${stub_dir}/tesseract" \
   "${driver}" --domain d --shot-dir "${work}/batt-fail" --expect 'login=login:' \
   --battery --battery-shell cli "${battery_skip_all_but_10[@]}" >/dev/null 2>&1 || bf_rc=$?
assert "battery smoke: a failing check marker FAILs the battery (FAIL_RC)" test "${bf_rc}" -eq 5

## ZERO-PADDED --battery-skip NUM: run_release_check_battery looks up RELEASE_CHECK_SKIP_REASON by the
## canonical RELEASE_CHECK_ORDER index (10), so the skip-registration loop MUST canonicalize '010' to
## the integer 10 (10# base-10). Skip EVERY check incl. 10 via the padded form and OCR a FAIL marker:
## with the canonicalization, check 10 is ROUTED (not run) and the battery PASSES (rc 0, no check ran,
## no 210-check10.png). Canary: pre-fix '010' keys under '010' != '10', so check 10 RUNS, OCRs the FAIL
## marker, and the battery returns FAIL_RC with a check-10 frame -- so this asserts BOTH the pass AND the
## absent frame, each of which flips on the old code.
install -d -- "${work}/batt-padskip"
bz_rc=0
OCR_TEXT='kicksecure gnu/linux login: DMLOGINREADYMARK DMCHKFAILMARK DMDIAGDONEMARK' \
   DM_KVM_CTL_LOCAL="${stub_dir}/kvm-ctl-local" TESSERACT="${stub_dir}/tesseract" \
   "${driver}" --domain d --shot-dir "${work}/batt-padskip" --expect 'login=login:' \
   --battery --battery-shell cli "${battery_skip_all_but_10[@]}" --battery-skip '010:padded-ten' \
   >/dev/null 2>&1 || bz_rc=$?
assert "zero-padded --battery-skip routes the check (rc 0: '010' canonicalized to 10, nothing ran)" \
   test "${bz_rc}" -eq 0
assert "zero-padded skip actually routed check 10 (no check-10 frame -- it never ran)" \
   refute test -e "${work}/batt-padskip/210-check10.png"

## OVERFLOW --battery-skip NUM: an absurd all-digit NUM that passes arg-parse must NOT alias onto a real
## check index. RELEASE_CHECK_SKIP_REASON is associative (string keys), so the TEXTUAL leading-zero strip
## keeps 18446744073709551626 a distinct key that matches no index; the pre-fix '$(( 10#.. ))' OVERFLOWED
## int64 to 10 and would have skipped check 10. Skip all-but-10 + the overflow NUM, OCR a FAIL marker:
## check 10 still RUNS (the overflow key is not 10) -> FAIL_RC + a check-10 frame. Canary: pre-fix the
## overflow aliases to 10 -> check 10 routed -> rc 0, no frame; both asserts flip.
install -d -- "${work}/batt-overflow"
bo_rc=0
OCR_TEXT='kicksecure gnu/linux login: DMLOGINREADYMARK DMCHKFAILMARK DMDIAGDONEMARK' \
   DM_KVM_CTL_LOCAL="${stub_dir}/kvm-ctl-local" TESSERACT="${stub_dir}/tesseract" \
   "${driver}" --domain d --shot-dir "${work}/batt-overflow" --expect 'login=login:' \
   --battery --battery-shell cli "${battery_skip_all_but_10[@]}" --battery-skip '18446744073709551626:overflow' \
   >/dev/null 2>&1 || bo_rc=$?
assert "overflow --battery-skip NUM does NOT alias onto check 10 (it still runs -> FAIL_RC)" \
   test "${bo_rc}" -eq 5
assert "overflow skip did not route check 10 (its FAIL frame IS present -- it ran)" \
   test -s "${work}/batt-overflow/210-check10.png"

## --battery requires --battery-shell gui|cli (a bare --battery is a SETUP error, not a silent no-op).
install -d -- "${work}/batt-noshell"
bn2_rc=0
OCR_TEXT='login: user@localhost:~$ DMCHKPASSMARK' \
   DM_KVM_CTL_LOCAL="${stub_dir}/kvm-ctl-local" TESSERACT="${stub_dir}/tesseract" \
   "${driver}" --domain d --shot-dir "${work}/batt-noshell" --expect 'login=login:' \
   --battery >/dev/null 2>&1 || bn2_rc=$?
assert "battery smoke: --battery without --battery-shell is refused (SETUP_RC)" test "${bn2_rc}" -eq 2

printf '%s\n' "" "${pass} pass, ${fail} fail, 0 skip"
[ "${fail}" -eq 0 ] || exit 1
