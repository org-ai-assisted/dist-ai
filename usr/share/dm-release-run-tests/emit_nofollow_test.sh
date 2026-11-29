#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## image-test-result-emit ingests the account-owned step stderr tail and screenshot
## as root. It MUST open each no-follow and refuse a symlink, so an unprivileged
## producer cannot swap one in and make root read an off-limits target into the
## world-readable results plane (the TOCTOU the old `[ ! -L ]` pre-check could not
## close -- the emitter reopened the path later). Drives the REAL emitter; no root
## needed, the refusal is uid-independent.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

test_dir="$(dirname -- "$(readlink --canonicalize -- "$0")")"

emit="${IMAGE_TEST_RESULT_EMIT_BIN:-}"
if [ -z "${emit}" ]; then
   if [ -f "${test_dir}/../../bin/image-test-result-emit" ]; then
      emit="${test_dir}/../../bin/image-test-result-emit"
   else
      emit='/usr/bin/image-test-result-emit'
   fi
fi
[ -r "${emit}" ] || { printf '%s\n' "FATAL: image-test-result-emit not found at ${emit}" >&2; exit 1; }

workdir="$(mktemp --directory --tmpdir emit-nofollow-test.XXXXXX)"
cleanup() {
   safe-rm --recursive --force -- "${workdir}"
}
trap cleanup EXIT

## A neutral sentinel standing in for a symlink target the account must not be able
## to make root read (RFC-neutral, not an alarming path).
sentinel='SYMLINK-TARGET-SENTINEL-DO-NOT-LEAK'
printf '%s\n' "${sentinel}" > "${workdir}/target.txt"
printf '%s\n' 'genuine stderr tail' > "${workdir}/err.txt"
printf '%s' 'fake-png-bytes' > "${workdir}/shot.png"
ln --symbolic -- "${workdir}/target.txt" "${workdir}/err.symlink"
ln --symbolic -- "${workdir}/target.txt" "${workdir}/shot.symlink"

pass=0
fail=0
check() {
   local label got want
   label="$1"
   got="$2"
   want="$3"
   if [ "${got}" = "${want}" ]; then
      printf '%s\n' "PASS: ${label}"
      pass=$((pass + 1))
   else
      printf '%s\n' "FAIL: ${label} (got ${got}, want ${want})"
      fail=$((fail + 1))
   fi
}

## Drive the emitter with a fixed run envelope; emit the exit code.
emit_rc() {
   local dest="$1"
   shift
   local rc=0
   "${emit}" \
      --run-id r-1 --lane testlane --builder builder --mode cli \
      --origin built --rc 0 --step-name cli --dest "${dest}" "$@" \
      >/dev/null 2>&1 || rc="$?"
   printf '%s' "${rc}"
}

## True iff the sentinel appears in an (optionally absent) result.json.
leaked() {
   local json="$1"
   if [ -f "${json}" ] && grep --quiet --fixed-strings -- "${sentinel}" "${json}"; then
      printf '%s' "yes"
   else
      printf '%s' "no"
   fi
}

## 1. A genuine regular stderr file is read and its tail recorded.
out1="${workdir}/r1.json"
check "regular stderr file accepted" \
   "$(emit_rc "${out1}" --step-stderr-file "${workdir}/err.txt")" '0'
check "regular stderr tail recorded" \
   "$(grep --quiet --fixed-strings -- 'genuine stderr tail' "${out1}" && printf '%s' "yes" || printf '%s' "no")" 'yes'

## 2. A symlinked stderr file is REFUSED but the run is still published (exit 0): the
##    target never reaches the output and the tail is empty. The account cannot
##    suppress its own result by planting a symlink.
##    (Canary: the pre-fix emitter followed the symlink and leaked the target.)
out2="${workdir}/r2.json"
check "symlinked stderr file does not abort the publish" \
   "$(emit_rc "${out2}" --step-stderr-file "${workdir}/err.symlink")" '0'
check "symlinked stderr target not leaked" \
   "$(leaked "${out2}")" 'no'

## 3. A symlinked screenshot source is likewise refused, no leak, publish still OK and
##    no attachment recorded.
out3="${workdir}/r3.json"
check "symlinked shot-src does not abort the publish" \
   "$(emit_rc "${out3}" --step-shot cli.png --step-shot-src "${workdir}/shot.symlink")" '0'
check "symlinked shot target not leaked" \
   "$(leaked "${out3}")" 'no'
check "symlinked shot records no attachment" \
   "$(grep --quiet --fixed-strings -- '"attachments": []' "${out3}" && printf '%s' "yes" || printf '%s' "no")" 'yes'

## 4. A genuine regular screenshot is copied into the result dir and attached.
out4="${workdir}/r4.json"
check "regular shot-src accepted" \
   "$(emit_rc "${out4}" --step-shot cli.png --step-shot-src "${workdir}/shot.png")" '0'
check "regular shot copied into result dir" \
   "$([ -f "${workdir}/cli.png" ] && printf '%s' "yes" || printf '%s' "no")" 'yes'

## 5. A missing screenshot source is the normal 'no shot this run': clean, no attachment.
out5="${workdir}/r5.json"
check "missing shot-src is a clean no-shot" \
   "$(emit_rc "${out5}" --step-shot cli.png --step-shot-src "${workdir}/absent.png")" '0'
check "missing shot-src records no attachment" \
   "$(grep --quiet --fixed-strings -- '"attachments": []' "${out5}" && printf '%s' "yes" || printf '%s' "no")" 'yes'

## 6. An oversized screenshot (beyond the cap) is dropped: no attachment, no partial
##    copy, the run still published. Cap lowered via the env seam so the fixture is
##    tiny; an isolated dest dir so the check sees only this run's copy.
mkdir --parents -- "${workdir}/d6"
out6="${workdir}/d6/r6.json"
printf '%s' 'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx' > "${workdir}/big.png"
rc6=0
IMAGE_TEST_MAX_SHOT_BYTES=8 "${emit}" \
   --run-id r-1 --lane testlane --builder builder --mode cli \
   --origin built --rc 0 --step-name cli --dest "${out6}" \
   --step-shot cli.png --step-shot-src "${workdir}/big.png" >/dev/null 2>&1 || rc6=$?
check "oversized shot does not abort the publish" "${rc6}" '0'
check "oversized shot records no attachment" \
   "$(grep --quiet --fixed-strings -- '"attachments": []' "${out6}" && printf '%s' "yes" || printf '%s' "no")" 'yes'
check "oversized shot leaves no partial copy" \
   "$([ -e "${workdir}/d6/cli.png" ] && printf '%s' "exists" || printf '%s' "absent")" 'absent'

## A bad INDIVIDUAL shot must SKIP that attachment, never abort the whole emit -- else
## an untrusted account could suppress its own result.json by planting one odd *.png
## next to the real milestones. Two genuine sources to pair bad shots with a good one.
printf '%s' 'GOOD-ONE' > "${workdir}/good1.png"
printf '%s' 'GOOD-TWO' > "${workdir}/good2.png"

## 7. A duplicate --step-shot-name is SKIPPED (one attachment kept), publish still OK.
##    (Canary: the pre-fix emitter `return 2`'d and wrote NO result.json.)
out7="${workdir}/d7/r7.json"
mkdir --parents -- "${workdir}/d7"
check "duplicate shot name does not abort the publish" \
   "$(emit_rc "${out7}" \
      --step-shot a.png --step-shot-src "${workdir}/good1.png" --step-shot-name dup \
      --step-shot b.png --step-shot-src "${workdir}/good2.png" --step-shot-name dup)" '0'
check "duplicate shot name kept exactly once" \
   "$(grep --count --fixed-strings -- '"name": "dup"' "${out7}")" '1'

## 8. An unsafe --step-shot-name (a control char) is SKIPPED, a co-emitted good shot
##    is still recorded, and result.json is written.
out8="${workdir}/d8/r8.json"
mkdir --parents -- "${workdir}/d8"
check "unsafe shot name does not abort the publish" \
   "$(emit_rc "${out8}" \
      --step-shot bad.png --step-shot-src "${workdir}/good1.png" --step-shot-name "$(printf '%s' "bad"$'\t'"name")" \
      --step-shot ok.png --step-shot-src "${workdir}/good2.png" --step-shot-name good)" '0'
check "unsafe shot name skipped, good shot kept" \
   "$(grep --quiet --fixed-strings -- '"name": "good"' "${out8}" \
      && ! grep --quiet --fixed-strings -- '"name": "bad' "${out8}" && printf '%s' "yes" || printf '%s' "no")" 'yes'

## 9. Two shots with the SAME stored basename: the second is skipped, so it cannot
##    TRUNCATE the first; the stored file keeps the first shot's bytes, publish OK.
out9="${workdir}/d9/r9.json"
mkdir --parents -- "${workdir}/d9"
check "duplicate stored basename does not abort the publish" \
   "$(emit_rc "${out9}" \
      --step-shot same.png --step-shot-src "${workdir}/good1.png" --step-shot-name one \
      --step-shot same.png --step-shot-src "${workdir}/good2.png" --step-shot-name two)" '0'
check "duplicate stored basename keeps the first shot's bytes" \
   "$(cat -- "${workdir}/d9/same.png")" 'GOOD-ONE'
check "duplicate stored basename records one attachment path" \
   "$(grep --count --fixed-strings -- '"path": "same.png"' "${out9}")" '1'

## 10. PARENT-DIR TOCTOU: O_NOFOLLOW guards only the LEAF, so a bare open of a full
##     path still resolves the PARENT through a symlink. The adversary owns the shot
##     dir and can swap it to a symlink AFTER enumeration, redirecting root's read into
##     a root-only tree. The emitter must open the parent no-follow + openat the leaf,
##     so a symlinked parent is REFUSED (no copy, no leak), run still published.
##     Canary: a regular leaf inside a SYMLINKED parent dir. Pre-fix (bare O_NOFOLLOW on
##     the full path) followed the parent symlink and COPIED the sentinel.
realparent="${workdir}/realparent"
mkdir --parents -- "${realparent}"
printf '%s\n' "${sentinel}" > "${realparent}/leaf.png"
ln --symbolic -- "${realparent}" "${workdir}/symparent"
out10="${workdir}/d10/r10.json"
mkdir --parents -- "${workdir}/d10"
check "symlinked parent dir does not abort the publish" \
   "$(emit_rc "${out10}" --step-shot leaf.png --step-shot-src "${workdir}/symparent/leaf.png")" '0'
check "symlinked parent dir -- leaf NOT copied (records no attachment)" \
   "$(grep --quiet --fixed-strings -- '"attachments": []' "${out10}" && printf '%s' "yes" || printf '%s' "no")" 'yes'
## The real leak is the COPIED file in the world-readable plane, not the json text:
## grep the whole run dir for the sentinel (pre-fix copied realparent/leaf.png there).
check "symlinked parent dir -- sentinel NOT leaked into the plane" \
   "$(grep --quiet --recursive --fixed-strings -- "${sentinel}" "${workdir}/d10" 2>/dev/null && printf '%s' "LEAKED" || printf '%s' "no")" 'no'

## 11. A DROPPED first shot (oversized -> copy skips it) must NOT reserve its milestone,
##     so a valid same-milestone retake is still emitted (not skipped as a dup). The
##     publisher strips the NN- prefix, so 00-welcome and 01-welcome both map to
##     'welcome'. Pre-fix reserved the name BEFORE copy_shot, losing the milestone.
out11="${workdir}/d11/r11.json"
mkdir --parents -- "${workdir}/d11"
printf '%s' 'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx' > "${workdir}/oversize.png"
rc11=0
IMAGE_TEST_MAX_SHOT_BYTES=8 "${emit}" \
   --run-id r-1 --lane testlane --builder builder --mode cli \
   --origin built --rc 0 --step-name cli --dest "${out11}" \
   --step-shot 00-welcome.png --step-shot-src "${workdir}/oversize.png" --step-shot-name welcome \
   --step-shot 01-welcome.png --step-shot-src "${workdir}/good1.png" --step-shot-name welcome \
   >/dev/null 2>&1 || rc11=$?
check "dropped first shot does not abort the publish" "${rc11}" '0'
check "dropped first shot -- same-milestone retake still emitted" \
   "$(grep --count --fixed-strings -- '"name": "welcome"' "${out11}")" '1'
check "dropped first shot -- retake stored, oversize not" \
   "$([ -f "${workdir}/d11/01-welcome.png" ] && [ ! -f "${workdir}/d11/00-welcome.png" ] && printf '%s' "yes" || printf '%s' "no")" 'yes'

## 12. ANCESTOR-COMPONENT TOCTOU: a symlink NOT in the immediate parent but higher in
##     the path. O_NOFOLLOW + an immediate-parent-only openat still FOLLOWS an ancestor
##     symlink, so root reads the redirected target. The full component-wise walk must
##     refuse ANY symlinked component. Canary: a 2-level link (box/link/sub/leaf, link ->
##     a real tree) -- the pre-fix immediate-parent emitter copied the sentinel; the walk
##     refuses at 'link' and copies nothing, run still published.
realtree="${workdir}/realtree"
mkdir --parents -- "${realtree}/sub"
printf '%s\n' "${sentinel}" > "${realtree}/sub/leaf.png"
mkdir --parents -- "${workdir}/box"
ln --symbolic -- "${realtree}" "${workdir}/box/link"
out12="${workdir}/d12/r12.json"
mkdir --parents -- "${workdir}/d12"
check "ancestor-symlink component does not abort the publish" \
   "$(emit_rc "${out12}" --step-shot leaf.png --step-shot-src "${workdir}/box/link/sub/leaf.png")" '0'
check "ancestor-symlink -- leaf NOT copied (records no attachment)" \
   "$(grep --quiet --fixed-strings -- '"attachments": []' "${out12}" && printf '%s' "yes" || printf '%s' "no")" 'yes'
check "ancestor-symlink -- sentinel NOT leaked into the plane" \
   "$(grep --quiet --recursive --fixed-strings -- "${sentinel}" "${workdir}/d12" 2>/dev/null && printf '%s' "LEAKED" || printf '%s' "no")" 'no'

## 13. A harmless '.' component must NOT be rejected: the component walk drops '.' (a
##     no-op in resolution), so an unnormalized caller path like <dir>/./err.txt is
##     accepted and its tail read. (Canary: the pre-fix walk refused '.' -> tail omitted.)
out13="${workdir}/r13.json"
check "dot-component path accepted" \
   "$(emit_rc "${out13}" --step-stderr-file "${workdir}/./err.txt")" '0'
check "dot-component stderr tail recorded" \
   "$(grep --quiet --fixed-strings -- 'genuine stderr tail' "${out13}" && printf '%s' "yes" || printf '%s' "no")" 'yes'

## 14. A '..' component is STILL rejected (it could climb out of the walked chain), so
##     even a path that lexically resolves to a real file is refused -> tail omitted, run
##     still published. Guards against loosening '..' while fixing '.'.
mkdir --parents -- "${workdir}/sub14"
out14="${workdir}/r14.json"
check "dotdot path does not abort the publish" \
   "$(emit_rc "${out14}" --step-stderr-file "${workdir}/sub14/../err.txt")" '0'
check "dotdot path REJECTED -- tail NOT recorded" \
   "$(grep --quiet --fixed-strings -- 'genuine stderr tail' "${out14}" && printf '%s' "yes" || printf '%s' "no")" 'no'

## ---------------------------------------------------------------------------
## Per-shot CONTENT validation + OCR sidecar + state-card text (the DISPLAY/publish half).
## ---------------------------------------------------------------------------
printf '%s' 'OCRTEXT-WELCOME' > "${workdir}/shot.ocr.txt"
printf '%s' 'CARDTEXT-VM-DEFINED' > "${workdir}/10-vm-defined.card.txt"
ln --symbolic -- "${workdir}/target.txt" "${workdir}/ocr.symlink"
ln --symbolic -- "${workdir}/target.txt" "${workdir}/card.symlink"

has_json() { grep --quiet --fixed-strings -- "$2" "$1" && printf '%s' "yes" || printf '%s' "no"; }

## 15. --step-shot-status lands as the attachment's `validation` field.
out15="${workdir}/d15/r15.json"; mkdir --parents -- "${workdir}/d15"
check "status shot publishes" \
   "$(emit_rc "${out15}" --step-shot cli.png --step-shot-src "${workdir}/shot.png" \
      --step-shot-name welcome --step-shot-status validated)" '0'
check "shot validation recorded on the attachment" "$(has_json "${out15}" '"validation": "validated"')" 'yes'

## 16. --step-shot-ocr is copied no-follow into the run dir as <shot>.ocr.txt and recorded as a
##     second text/plain attachment (paired to the shot by that path suffix).
out16="${workdir}/d16/r16.json"; mkdir --parents -- "${workdir}/d16"
check "ocr shot publishes" \
   "$(emit_rc "${out16}" --step-shot cli.png --step-shot-src "${workdir}/shot.png" \
      --step-shot-name welcome --step-shot-ocr "${workdir}/shot.ocr.txt")" '0'
check "ocr sidecar copied into the run dir" \
   "$([ -f "${workdir}/d16/cli.png.ocr.txt" ] && printf '%s' yes || printf '%s' no)" 'yes'
check "ocr sidecar recorded as text/plain attachment" "$(has_json "${out16}" '"path": "cli.png.ocr.txt"')" 'yes'
check "ocr sidecar mediaType text/plain" "$(has_json "${out16}" '"mediaType": "text/plain"')" 'yes'

## 17. A SYMLINKED --step-shot-ocr source is refused (no leak), the shot is still emitted, and NO
##     text attachment is recorded. (Canary: a followed symlink would copy the sentinel.)
out17="${workdir}/d17/r17.json"; mkdir --parents -- "${workdir}/d17"
check "symlinked ocr source does not abort the publish" \
   "$(emit_rc "${out17}" --step-shot cli.png --step-shot-src "${workdir}/shot.png" \
      --step-shot-name welcome --step-shot-ocr "${workdir}/ocr.symlink")" '0'
check "symlinked ocr -- sentinel NOT leaked into the plane" \
   "$(grep --quiet --recursive --fixed-strings -- "${sentinel}" "${workdir}/d17" 2>/dev/null && printf '%s' LEAKED || printf '%s' no)" 'no'
check "symlinked ocr -- shot still recorded, no text attachment" \
   "$(grep --count --fixed-strings -- '"mediaType":' "${out17}")" '1'

## 18. A state card publishes its TEXT: --step-card-text-file is copied no-follow as a text/plain
##     attachment NAMED by --step-card-name (the synthetic cards leave the image path entirely).
out18="${workdir}/d18/r18.json"; mkdir --parents -- "${workdir}/d18"
check "card publishes" \
   "$(emit_rc "${out18}" --step-card-name vm-defined \
      --step-card-text-file "${workdir}/10-vm-defined.card.txt")" '0'
check "card text copied into the run dir" \
   "$([ -f "${workdir}/d18/10-vm-defined.card.txt" ] && printf '%s' yes || printf '%s' no)" 'yes'
check "card recorded as a named text/plain attachment" "$(has_json "${out18}" '"name": "vm-defined"')" 'yes'
check "card attachment path is the card file" "$(has_json "${out18}" '"path": "10-vm-defined.card.txt"')" 'yes'

## 19. A SYMLINKED card source is refused (no leak), the publish still succeeds, no card attachment.
out19="${workdir}/d19/r19.json"; mkdir --parents -- "${workdir}/d19"
check "symlinked card source does not abort the publish" \
   "$(emit_rc "${out19}" --step-card-name vm-defined --step-card-text-file "${workdir}/card.symlink")" '0'
check "symlinked card -- sentinel NOT leaked into the plane" \
   "$(grep --quiet --recursive --fixed-strings -- "${sentinel}" "${workdir}/d19" 2>/dev/null && printf '%s' LEAKED || printf '%s' no)" 'no'
check "symlinked card -- no attachment recorded" "$(has_json "${out19}" '"attachments": []')" 'yes'

## 20. A DROPPED shot (oversized) must NOT emit a dangling OCR sidecar -- the sidecar is paired to
##     the shot, so no shot means no sidecar (else the generator would misread it as a card).
out20="${workdir}/d20/r20.json"; mkdir --parents -- "${workdir}/d20"
printf '%s' 'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx' > "${workdir}/oversize20.png"
rc20=0
IMAGE_TEST_MAX_SHOT_BYTES=8 "${emit}" \
   --run-id r-1 --lane testlane --builder builder --mode cli \
   --origin built --rc 0 --step-name cli --dest "${out20}" \
   --step-shot cli.png --step-shot-src "${workdir}/oversize20.png" --step-shot-name welcome \
   --step-shot-ocr "${workdir}/shot.ocr.txt" >/dev/null 2>&1 || rc20=$?
check "dropped shot does not abort the publish" "${rc20}" '0'
check "dropped shot emits NO dangling ocr sidecar (attachments empty)" "$(has_json "${out20}" '"attachments": []')" 'yes'
check "dropped shot leaves no ocr file in the run dir" \
   "$([ -e "${workdir}/d20/cli.png.ocr.txt" ] && printf '%s' exists || printf '%s' absent)" 'absent'

## 21. WRITE side: a preplanted symlink at the shot DESTINATION must be refused -- root
##     must never write the copied bytes THROUGH it to the symlink target. The result
##     dir can be owned by the (unprivileged) web account on a stale pre-hardening run,
##     so the dest is as untrusted as the source. (Canary: the pre-fix emitter did a
##     bare open(dst,'wb') that FOLLOWED the symlink and clobbered the target.)
mkdir --parents -- "${workdir}/dw"
printf '%s\n' 'ORIGINAL-PROTECTED-CONTENT' > "${workdir}/protected.txt"
ln --symbolic -- "${workdir}/protected.txt" "${workdir}/dw/evil.png"
outw="${workdir}/dw/rw.json"
check "preplanted shot-dest symlink does not abort the publish" \
   "$(emit_rc "${outw}" --step-shot evil.png --step-shot-src "${workdir}/good1.png")" '0'
check "preplanted shot-dest symlink NOT written through (target intact)" \
   "$(cat "${workdir}/protected.txt")" 'ORIGINAL-PROTECTED-CONTENT'
check "preplanted shot-dest records no attachment" \
   "$(grep --quiet --fixed-strings -- '"attachments": []' "${outw}" && printf '%s' "yes" || printf '%s' "no")" 'yes'

## 22. WRITE side: a preplanted '<dest>.tmp' symlink for result.json must be refused --
##     the emit FAILS (publisher records NO-DATA), root never writes the payload through
##     it. (Canary: the pre-fix bare open(tmp,'w') followed it and clobbered the target.)
mkdir --parents -- "${workdir}/dj"
printf '%s\n' 'ORIGINAL-JSON-TARGET' > "${workdir}/jtarget.txt"
ln --symbolic -- "${workdir}/jtarget.txt" "${workdir}/dj/rj.json.tmp"
rcj=0
"${emit}" --run-id r-1 --lane testlane --builder builder --mode cli \
   --origin built --rc 0 --step-name cli --dest "${workdir}/dj/rj.json" >/dev/null 2>&1 || rcj="$?"
check "preplanted result.json.tmp symlink is refused (emit fails)" \
   "$([ "${rcj}" -ne 0 ] && printf '%s' "refused" || printf '%s' "allowed")" 'refused'
check "preplanted result.json.tmp target intact (no write-through)" \
   "$(cat "${workdir}/jtarget.txt")" 'ORIGINAL-JSON-TARGET'

printf '%s\n' "" "${pass} pass, ${fail} fail, 0 skip"
if [ "${fail}" -ne 0 ]; then
   printf '%s\n' "FAILED"
   exit 1
fi
printf '%s\n' "OK"
