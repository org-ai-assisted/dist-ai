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
case "${verb}" in
   shot)
      file="$3"
      n="$(cat "${SHOT_COUNT}")"
      n=$(( n + 1 ))
      printf '%s\n' "${n}" > "${SHOT_COUNT}"
      if [ "${n}" -eq 1 ]; then
         printf '%s\n' 'TEXTREADY' > "${file}"
      else
         printf '%s\n' 'BLACKFRAME' > "${file}"
      fi
      ;;
   chord)
      ## DPMS wake -- no frame, not counted.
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

printf '%s\n' "" "${pass} pass, ${fail} fail, 0 skip"
[ "${fail}" -eq 0 ] || exit 1
