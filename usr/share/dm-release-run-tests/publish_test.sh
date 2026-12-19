#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Unit-tests the shared results-plane publisher (results-publish.bsh), used by
## both image-test-run and dm-release-run. Runs as a normal user into a temp
## results root (root-owned plane; the publisher makes it a+rX, never chowns), no network.
## Drives the REAL publisher, which shells out to the REAL image-test-result-emit
## (resolved as its in-tree sibling) -- no synthetic JSON.
##
## Canary (fails on the pre-schema code): the result is dm-test-result/v1 with a
## steps[] array carrying a per-step status and a summary that agrees with it; the
## shot is stored step-named (calamares-install.png), not the old generic
## screenshot.png; and rc 2 maps to step status 'broken' (an INCONCLUSIVE setup
## gap), not the old binary pass/fail. A reverted flat-schema / screenshot.png /
## binary-pass writer would fail these.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

test_dir="$(dirname -- "$(readlink --canonicalize -- "$0")")"

lib="${RESULTS_PUBLISH_LIB:-}"
if [ -z "${lib}" ]; then
   if [ -f "${test_dir}/../../libexec/image-test/results-publish.bsh" ]; then
      lib="${test_dir}/../../libexec/image-test/results-publish.bsh"
   else
      lib='/usr/libexec/image-test/results-publish.bsh'
   fi
fi
[ -r "${lib}" ] || { printf '%s\n' "FATAL: results-publish.bsh not found at ${lib}" >&2; exit 1; }
# shellcheck disable=SC1090
source "${lib}"

failures=0
work=""

publish_test_cleanup() {
   [ -n "${work}" ] || return 0
   safe-rm --recursive --force -- "${work}"
}

work="$(mktemp --directory --tmpdir dm-release-run-publish.XXXXXX)"
trap publish_test_cleanup EXIT

## The publisher runs as ROOT in production and RECLAIMS the results subtree to root
## (chown root:root -- so a lower-priv web account can never own, thus never preplant a
## symlink into, the tree, nor tamper with published results). Tests run UNPRIVILEGED, so
## stub chown to RECORD its args and let the publish proceed, then assert the reclaim is
## actually issued. Regression: a prior LPE fix dropped the chown entirely, leaving stale
## web-owned subtrees foreign-owned (a false 'root-owned' invariant) -- FAILS here (no
## chown recorded) on that code.
## Fresh mktemp work dir, so no stale logs. Two regression probes recorded here:
##   - the reclaim chown is ISSUED (a prior fix dropped it entirely), and
##   - it runs BEFORE the emitter writes. grok 2/3: a legacy web-owned lane dir can race
##     the emitter's os.replace if the reclaim is only at the END of publish, so the
##     reclaim MUST come first. Stub chown to record to an ordered log, wrap the emitter
##     (via IMAGE_TEST_RESULT_EMIT) to record 'EMIT' into the same log, then assert the
##     reclaim precedes the first emit.
chown_log="${work}/chown.log"
order_log="${work}/order.log"
chown() { printf '%s\n' "$*" >> "${chown_log}"; printf '%s\n' "CHOWN $*" >> "${order_log}"; }
real_emit="${test_dir}/../../bin/image-test-result-emit"
[ -x "${real_emit}" ] || real_emit='/usr/bin/image-test-result-emit'
emit_wrap="${work}/emit-wrap.sh"
cat > "${emit_wrap}" <<EOF
#!/bin/bash
printf '%s\n' EMIT >> "${order_log}"
exec "${real_emit}" "\$@"
EOF
chmod +x "${emit_wrap}"
export IMAGE_TEST_RESULT_EMIT="${emit_wrap}"

shot="${work}/shot.png"
printf '%s\n' "PNGDATA" > "${shot}"
results_root="${work}/results"

outdir="$(image_test_results_publish "${results_root}" \
   "kicksecure-18-2-3-5" "eph-inst-kicksecure-18-2-3-5" "calamares-install" \
   0 "${shot}" \
   --lane kicksecure-lxqt --version 18.2.3.5 --builder dm-release-run \
   --origin downloaded --expect Kicksecure)"

check() {
   local label cond
   label="$1"
   cond="$2"
   if [ "${cond}" = 'true' ]; then
      printf '%s\n' "ok: ${label}"
   else
      printf '%s\n' "FAIL: ${label}" >&2
      failures=$((failures + 1))
   fi
}

check "subtree reclaimed to root (chown -R --no-dereference root:root)" \
   "$(grep --quiet --extended-regexp -- '--recursive --no-dereference -- root:root' "${chown_log}" && printf '%s' "true" || printf '%s' "false")"
check "lane reclaimed to root BEFORE the emitter writes (grok 2/3 race)" \
   "$(awk '/^CHOWN .*root:root/{seen=1} /^EMIT/{print (seen?"true":"false"); exit}' "${order_log}")"

json="${outdir}/result.json"
check "outdir created" "$([ -d "${outdir}" ] && printf '%s' "true" || printf '%s' "false")"
check "result.json written" "$([ -f "${json}" ] && printf '%s' "true" || printf '%s' "false")"
## Shot stored step-named (canary: old code wrote the generic screenshot.png).
check "shot stored step-named" "$([ -f "${outdir}/calamares-install.png" ] && printf '%s' "true" || printf '%s' "false")"
check "no legacy screenshot.png" "$([ ! -f "${outdir}/screenshot.png" ] && printf '%s' "true" || printf '%s' "false")"
## Schema envelope (canary: the old flat {name,test_user,pass,timestamp} schema
## carried none of these).
check "json has schema tag" "$(grep --quiet '"schema": "dm-test-result/v1"' -- "${json}" && printf '%s' "true" || printf '%s' "false")"
check "json has stage finished" "$(grep --quiet '"stage": "finished"' -- "${json}" && printf '%s' "true" || printf '%s' "false")"
check "json has lane" "$(grep --quiet '"lane": "kicksecure-lxqt"' -- "${json}" && printf '%s' "true" || printf '%s' "false")"
check "json has version" "$(grep --quiet '"version": "18.2.3.5"' -- "${json}" && printf '%s' "true" || printf '%s' "false")"
check "json has mode" "$(grep --quiet '"mode": "calamares-install"' -- "${json}" && printf '%s' "true" || printf '%s' "false")"
check "json has test_user" "$(grep --quiet '"test_user": "eph-inst-kicksecure-18-2-3-5"' -- "${json}" && printf '%s' "true" || printf '%s' "false")"
check "json has origin downloaded" "$(grep --quiet '"origin": "downloaded"' -- "${json}" && printf '%s' "true" || printf '%s' "false")"
## run.target DEFAULTS to virtualbox when --target is not passed (A1 producer default; an old
## result.json simply lacks the key, read as virtualbox downstream).
check "json target defaults to virtualbox" "$(grep --quiet '"target": "virtualbox"' -- "${json}" && printf '%s' "true" || printf '%s' "false")"
check "json has verdict PASS" "$(grep --quiet '"verdict": "PASS"' -- "${json}" && printf '%s' "true" || printf '%s' "false")"
check "json has expect token" "$(grep --quiet '"Kicksecure"' -- "${json}" && printf '%s' "true" || printf '%s' "false")"
## steps[] + per-step status + summary agreement (canary: old schema had no steps).
check "step status passed" "$(grep --quiet '"status": "passed"' -- "${json}" && printf '%s' "true" || printf '%s' "false")"
check "summary passed 1" "$(grep --quiet '"passed": 1' -- "${json}" && printf '%s' "true" || printf '%s' "false")"
check "summary total 1" "$(grep --quiet '"total": 1' -- "${json}" && printf '%s' "true" || printf '%s' "false")"
## Attachment references the stored shot by name + mediaType.
check "attachment path" "$(grep --quiet '"path": "calamares-install.png"' -- "${json}" && printf '%s' "true" || printf '%s' "false")"
check "attachment mediaType png" "$(grep --quiet '"mediaType": "image/png"' -- "${json}" && printf '%s' "true" || printf '%s' "false")"
## No --provenance-artifact-sha256 was passed, so the artifact digest stays null.
check "sha256 null when none passed" "$(grep --quiet '"sha256": null' -- "${json}" && printf '%s' "true" || printf '%s' "false")"

## latest must point at the run's timestamp dir (basename of outdir).
latest="${results_root}/kicksecure-18-2-3-5/latest"
link_target="$(readlink -- "${latest}" 2>/dev/null || true)"
check "latest symlink points at run" "$([ "${link_target}" = "$(basename -- "${outdir}")" ] && printf '%s' "true" || printf '%s' "false")"

## Multi-shot "full story": shot_src is a DIRECTORY of NN-<milestone>.png files. Each is
## published as its own attachment NAMED by the milestone (the NN- prefix stripped), stored
## step-named so basenames never collide, in filename (capture) order. Canary for the
## multi-screenshot extension: the pre-extension publisher only forwarded a single shot file.
story="${work}/story"
mkdir --parents -- "${story}"
printf '%s\n' "WELCOME"    > "${story}/01-welcome.png"
printf '%s\n' "PARTITIONS" > "${story}/02-partitions.png"
printf '%s\n' "FAILURE"    > "${story}/99-failure.png"
story_out="$(image_test_results_publish "${results_root}" \
   "kicksecure-story-18-2-3-5" "eph-inst-kicksecure-story" "calamares-install" \
   0 "${story}" \
   --lane kicksecure-lxqt --version 18.2.3.5 --builder dm-release-run \
   --origin built --expect Kicksecure)"
story_json="${story_out}/result.json"
check "full story: welcome attachment named" "$(grep --quiet '"name": "welcome"' -- "${story_json}" && printf '%s' "true" || printf '%s' "false")"
check "full story: partitions attachment named" "$(grep --quiet '"name": "partitions"' -- "${story_json}" && printf '%s' "true" || printf '%s' "false")"
check "full story: failure attachment named" "$(grep --quiet '"name": "failure"' -- "${story_json}" && printf '%s' "true" || printf '%s' "false")"
check "full story: welcome shot stored step-named" "$([ -f "${story_out}/calamares-install-01-welcome.png" ] && printf '%s' "true" || printf '%s' "false")"
check "full story: partitions shot stored step-named" "$([ -f "${story_out}/calamares-install-02-partitions.png" ] && printf '%s' "true" || printf '%s' "false")"
check "full story: failure shot stored step-named" "$([ -f "${story_out}/calamares-install-99-failure.png" ] && printf '%s' "true" || printf '%s' "false")"
## Order in result.json is capture order (NN-sorted), not alphabetical by milestone name.
w_pos="$(grep --byte-offset --only-matching '"name": "welcome"' -- "${story_json}" | head -1 | cut -d: -f1)"
p_pos="$(grep --byte-offset --only-matching '"name": "partitions"' -- "${story_json}" | head -1 | cut -d: -f1)"
f_pos="$(grep --byte-offset --only-matching '"name": "failure"' -- "${story_json}" | head -1 | cut -d: -f1)"
check "full story: milestones in capture order" "$([ "${w_pos}" -lt "${p_pos}" ] && [ "${p_pos}" -lt "${f_pos}" ] && printf '%s' "true" || printf '%s' "false")"

## Canary (finding D -- a '+'-bearing shot name must be PUBLISHED, not dropped): a KVM failure frame
## is ${vm}-stuck.png and ${vm} carries the git-describe version (e.g. 17.3.0.1+g7911fc2), so the
## milestone derived from the shot name contains '+'. The shot-name filter must allow '+' or the only
## failure screenshot is skipped (attachments:[]) on exactly the '+'-version runs whose evidence
## matters most. Pre-fix the filter rejected '+'.
plus="${work}/plus-story"
mkdir --parents -- "${plus}"
printf '%s\n' "BOOTFRAME" > "${plus}/01-v17.3.0.1+g7911fc2.png"
plus_out="$(image_test_results_publish "${results_root}" \
   "kicksecure-cli-bios-kvm-17-3-0-1+g7911fc2" "eph-inst-kicksecure-cli" "boot" \
   5 "${plus}" \
   --lane kicksecure-cli-bios --version 17.3.0.1+g7911fc2 --builder dm-release-run \
   --origin built --target kvm --expect Kicksecure)"
plus_json="${plus_out}/result.json"
check "plus-name shot: result.json written" "$([ -f "${plus_json}" ] && printf '%s' "true" || printf '%s' "false")"
check "plus-name shot PUBLISHED (not dropped): '+'-version milestone attachment present" "$(grep --quiet '"name": "v17.3.0.1+g7911fc2"' -- "${plus_json}" && printf '%s' "true" || printf '%s' "false")"
check "plus-name shot stored step-named" "$([ -f "${plus_out}/boot-01-v17.3.0.1+g7911fc2.png" ] && printf '%s' "true" || printf '%s' "false")"

## Full story is ROBUST to a stray/odd file in the account-owned dir: a 0-byte shot and
## an argparse-hostile name (milestone '-x') are SKIPPED, the good milestones still publish,
## and result.json IS written -- the account cannot suppress its own result with junk.
hardstory="${work}/hardstory"
mkdir --parents -- "${hardstory}"
printf '%s\n' "WELCOME" > "${hardstory}/01-welcome.png"
touch -- "${hardstory}/02-empty.png"        ## 0-byte -> skipped
printf '%s\n' "X" > "${hardstory}/03--x.png"     ## milestone '-x' (leading dash) -> skipped
hard_out="$(image_test_results_publish "${results_root}" \
   "kicksecure-hardstory-18-2-3-5" "eph-inst-kicksecure-hardstory" "calamares-install" \
   0 "${hardstory}" \
   --lane kicksecure-lxqt --version 18.2.3.5 --builder dm-release-run \
   --origin built --expect Kicksecure)"
hard_json="${hard_out}/result.json"
check "junk-in-dir: result.json still written" "$([ -f "${hard_json}" ] && printf '%s' "true" || printf '%s' "false")"
check "junk-in-dir: good milestone kept" "$(grep --quiet '"name": "welcome"' -- "${hard_json}" && printf '%s' "true" || printf '%s' "false")"
check "junk-in-dir: 0-byte shot skipped" "$([ ! -f "${hard_out}/calamares-install-02-empty.png" ] && printf '%s' "true" || printf '%s' "false")"
check "junk-in-dir: latest advanced to this run" "$([ -L "${results_root}/kicksecure-hardstory-18-2-3-5/latest" ] && printf '%s' "true" || printf '%s' "false")"

## rc 2 = SETUP/inconclusive: run verdict INCONCLUSIVE AND step status 'broken'
## (an infra/setup error, distinct from a FAIL). Canary: the old binary pass/fail
## schema published rc 2 as FAIL and had no step status at all. No shot here (the
## packet-based whonix lane), so attachments must be empty.
inc_out="$(image_test_results_publish "${results_root}" \
   "whonix-18-2-3-5" "persist-leak-whonix" "whonix-pair" \
   2 "" --lane whonix-gw-ws --version 18.2.3.5 --builder dm-release-run \
   --origin downloaded --expect tor-confirm)"
inc_json="${inc_out}/result.json"
check "rc 2 verdict INCONCLUSIVE" "$(grep --quiet '"verdict": "INCONCLUSIVE"' -- "${inc_json}" && printf '%s' "true" || printf '%s' "false")"
check "rc 2 step status broken" "$(grep --quiet '"status": "broken"' -- "${inc_json}" && printf '%s' "true" || printf '%s' "false")"
check "rc 2 summary broken 1" "$(grep --quiet '"broken": 1' -- "${inc_json}" && printf '%s' "true" || printf '%s' "false")"
check "rc 2 no attachment" "$(grep --quiet '"attachments": \[\]' -- "${inc_json}" && printf '%s' "true" || printf '%s' "false")"

fail_out="$(image_test_results_publish "${results_root}" \
   "whonix-18-2-3-6" "persist-leak-whonix" "whonix-pair" \
   5 "" --lane whonix-gw-ws --version 18.2.3.6 --builder dm-release-run \
   --origin downloaded --expect tor-confirm)"
fail_json="${fail_out}/result.json"
check "rc 5 verdict FAIL" "$(grep --quiet '"verdict": "FAIL"' -- "${fail_json}" && printf '%s' "true" || printf '%s' "false")"
check "rc 5 step status failed" "$(grep --quiet '"status": "failed"' -- "${fail_json}" && printf '%s' "true" || printf '%s' "false")"

## Canary: a step name with a path-traversal component is rejected BEFORE any
## root write; nothing is created and no latest is published. (The publisher
## writes as root, so this guards a latent escape of the run dir.)
## '../../evil' from the ts run dir resolves to ${results_root}/evil.png on the
## OLD (unvalidated) publisher -- outside the run dir. The fix rejects it.
trav_rc=0
image_test_results_publish "${results_root}" \
   "trav-run" "acct" "calamares-install" 0 "${shot}" \
   --lane l --version v --builder b --origin built --step-name "../../evil" >/dev/null 2>&1 || trav_rc=$?
check "unsafe step name rejected (nonzero)" "$([ "${trav_rc}" -ne 0 ] && printf '%s' "true" || printf '%s' "false")"
check "no traversal file written outside run dir" "$([ ! -e "${results_root}/evil.png" ] && printf '%s' "true" || printf '%s' "false")"
check "no latest for a rejected run" "$([ ! -e "${results_root}/trav-run/latest" ] && printf '%s' "true" || printf '%s' "false")"

## Canary: an emitter failure (an empty --expect token the schema rejects) FAILS
## the publish and does NOT repoint latest -- a run with no result.json must never
## become the published 'latest' (that would be a NO-DATA dir reading as current).
emitfail_rc=0
image_test_results_publish "${results_root}" \
   "emitfail-run" "acct" "calamares-install" 0 "${shot}" \
   --lane l --version v --builder b --origin built --expect "" >/dev/null 2>&1 || emitfail_rc=$?
check "emitter failure fails the publish (nonzero)" "$([ "${emitfail_rc}" -ne 0 ] && printf '%s' "true" || printf '%s' "false")"
check "no latest when result.json was not written" "$([ ! -e "${results_root}/emitfail-run/latest" ] && printf '%s' "true" || printf '%s' "false")"
check "no result.json for the failed emit" "$([ -z "$(find "${results_root}/emitfail-run" -name result.json 2>/dev/null)" ] && printf '%s' "true" || printf '%s' "false")"

## Provenance sha256: a valid 64-hex digest flows into provenance.artifact.digest.sha256
## (identifies the EXACT ISO); a malformed one is DROPPED (stays null) -- it is written as
## root, so junk must not reach the record. Canary: the old publisher had no
## --provenance-artifact-sha256 passthrough, so the digest was always null.
sha_valid='0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'
sha_out="$(image_test_results_publish "${results_root}" \
   "kicksecure-sha-18-2-3-5" "eph-inst-kicksecure-sha" "calamares-install" \
   0 "${shot}" \
   --lane kicksecure-lxqt --version 18.2.3.5 --builder dm-release-run \
   --origin downloaded --expect Kicksecure --provenance-artifact-sha256 "${sha_valid}")"
sha_json="${sha_out}/result.json"
check "valid sha256 recorded in provenance" "$(grep --quiet "\"sha256\": \"${sha_valid}\"" -- "${sha_json}" && printf '%s' "true" || printf '%s' "false")"

badsha_out="$(image_test_results_publish "${results_root}" \
   "kicksecure-badsha-18-2-3-5" "eph-inst-kicksecure-badsha" "calamares-install" \
   0 "${shot}" \
   --lane kicksecure-lxqt --version 18.2.3.5 --builder dm-release-run \
   --origin downloaded --expect Kicksecure --provenance-artifact-sha256 'NOT-A-SHA')"
badsha_json="${badsha_out}/result.json"
check "malformed sha256 dropped (stays null)" "$(grep --quiet '"sha256": null' -- "${badsha_json}" && printf '%s' "true" || printf '%s' "false")"
check "malformed sha256 value not in json" "$(grep --quiet 'NOT-A-SHA' -- "${badsha_json}" && printf '%s' "false" || printf '%s' "true")"

## World-readable results: published under a RESTRICTIVE umask, the result.json + screenshots
## must still be world-readable -- nginx serves them and the static-site regenerate pulls them
## as a non-owner. Canary: the pre-fix publisher did no chmod a+rX and the emitter inherited
## the umask, so a shot landed 0600 (a failed pull, the real bug).
wr_shot="${work}/wr-shot.png"
printf '%s\n' 'PNGDATA' > "${wr_shot}"
wr_out="$(umask 077; image_test_results_publish "${results_root}" \
   "kicksecure-wr-18-2-3-5" "eph-inst-wr" "calamares-install" \
   0 "${wr_shot}" \
   --lane kicksecure-lxqt --version 18.2.3.5 --builder dm-release-run \
   --origin downloaded --expect Kicksecure)"
wr_json="${wr_out}/result.json"
wr_png="${wr_out}/calamares-install.png"
check "result.json world-readable under a restrictive umask" "$([ "$(( 0$(stat -c %a "${wr_json}") & 04 ))" -ne 0 ] && printf '%s' "true" || printf '%s' "false")"
check "published screenshot world-readable under a restrictive umask" "$([ "$(( 0$(stat -c %a "${wr_png}") & 04 ))" -ne 0 ] && printf '%s' "true" || printf '%s' "false")"

## Step log tail: a multi-KB step stderr (e.g. a full systemcheck / check-battery run) must be
## stored IN FULL, not clipped. Canary: the old 4 KB TAIL_BYTES cap kept only the last 4000
## bytes, silently dropping the head of a real systemcheck log before the page ever rendered it.
big_log="${work}/biglog.txt"
{
   printf '%s\n' 'STDERRSTART_NEEDLE'
   head -c 12000 /dev/zero | tr '\0' 'x'
   printf '%s\n' '' 'STDERREND_NEEDLE'
} > "${big_log}"
big_out="$(image_test_results_publish "${results_root}" \
   "kicksecure-biglog-18-2-3-5" "eph-inst-biglog" "calamares-install" \
   5 "${shot}" \
   --lane kicksecure-lxqt --version 18.2.3.5 --builder dm-release-run \
   --origin downloaded --expect Kicksecure --step-stderr-file "${big_log}")"
big_json="${big_out}/result.json"
check "multi-KB stderr: head survives (START present, no 4 KB clip)" "$(grep --quiet 'STDERRSTART_NEEDLE' -- "${big_json}" && printf '%s' "true" || printf '%s' "false")"
check "multi-KB stderr: tail present (END)" "$(grep --quiet 'STDERREND_NEEDLE' -- "${big_json}" && printf '%s' "true" || printf '%s' "false")"
check "sub-ceiling log is NOT marked truncated" "$(grep --quiet 'earlier output truncated' -- "${big_json}" && printf '%s' "false" || printf '%s' "true")"

## An over-ceiling (runaway) log IS clipped -- but honestly marked, and the TAIL is kept.
huge_log="${work}/hugelog.txt"
{
   printf '%s\n' 'HUGESTART_NEEDLE'
   head -c 200000 /dev/zero | tr '\0' 'z'
   printf '%s\n' '' 'HUGEEND_NEEDLE'
} > "${huge_log}"
huge_out="$(image_test_results_publish "${results_root}" \
   "kicksecure-hugelog-18-2-3-5" "eph-inst-hugelog" "calamares-install" \
   5 "${shot}" \
   --lane kicksecure-lxqt --version 18.2.3.5 --builder dm-release-run \
   --origin downloaded --expect Kicksecure --step-stderr-file "${huge_log}")"
huge_json="${huge_out}/result.json"
check "oversized stderr: honest truncation marker present" "$(grep --quiet 'earlier output truncated' -- "${huge_json}" && printf '%s' "true" || printf '%s' "false")"
check "oversized stderr: tail kept (END)" "$(grep --quiet 'HUGEEND_NEEDLE' -- "${huge_json}" && printf '%s' "true" || printf '%s' "false")"
check "oversized stderr: head dropped at the ceiling (START absent)" "$(grep --quiet 'HUGESTART_NEEDLE' -- "${huge_json}" && printf '%s' "false" || printf '%s' "true")"

## A PASS step's stdout tail flows through to result.json (the step EVIDENCE a passing run must
## carry -- the per-check lines + proof the battery ran, not a black box). Canary: before the fix
## the publisher dropped --step-stdout-file, so a PASS published an empty stdout_tail.
sout_log="${work}/stdoutlog.txt"
printf '%s\n' 'STDOUTEVIDENCE_NEEDLE' 'check 3 PASS (apt-get full-upgrade from local repo)' > "${sout_log}"
sout_out="$(image_test_results_publish "${results_root}" \
   "whonix-cli-stdout-18-2-3-5" "eph-inst-sout" "whonix-func" \
   0 "" \
   --lane whonix-cli --version 18.2.3.5 --builder dm-release-run \
   --origin downloaded --expect release-checks --step-stdout-file "${sout_log}")"
sout_json="${sout_out}/result.json"
check "PASS step publishes its stdout tail as evidence (not a black box)" "$(grep --quiet 'STDOUTEVIDENCE_NEEDLE' -- "${sout_json}" && printf '%s' "true" || printf '%s' "false")"

## Firmware-lane evidence flows through to result.json's environment block (the booted-lane
## proof the detail page renders). Canary: the pre-#17 publisher dropped these flags.
fw_out="$(image_test_results_publish "${results_root}" \
   "kicksecure-fw-18-2-3-6" "eph-inst-fw" "calamares-install" \
   0 "${shot}" \
   --lane kicksecure-lxqt-efi-secureboot --version 18.2.3.6 --builder dm-release-run \
   --origin downloaded --expect Kicksecure \
   --env-firmware-declared efi-secureboot --env-firmware-detected 'UEFI+SecureBoot' \
   --env-firmware-evidence 'FWPROBE: /sys/firmware/efi present; mokutil --sb-state -> SecureBoot enabled' \
   --env-firmware-match true)"
fw_json="${fw_out}/result.json"
check "firmware evidence: declared recorded" "$(grep --quiet '"declared": "efi-secureboot"' -- "${fw_json}" && printf '%s' "true" || printf '%s' "false")"
check "firmware evidence: detected recorded" "$(grep --quiet '"detected": "UEFI+SecureBoot"' -- "${fw_json}" && printf '%s' "true" || printf '%s' "false")"
check "firmware evidence: probe command+output recorded" "$(grep --quiet 'FWPROBE' -- "${fw_json}" && printf '%s' "true" || printf '%s' "false")"
check "firmware evidence: match true recorded" "$(grep --quiet '"match": true' -- "${fw_json}" && printf '%s' "true" || printf '%s' "false")"

## Per-shot CONTENT verdict + OCR sidecar + state-card TEXT: the publisher reads the account-owned
## sibling <shot>.status / <shot>.ocr.txt / NN-<name>.card.txt files in a shot_dir and threads them
## to the emitter. A valid .status token lands as the attachment's `validation`; a BOGUS one
## collapses to 'unvalidated' (fail-closed -- junk can never paint a shot green); a SYMLINKED
## .status is not read at all (and never leaked); the .ocr.txt is published as a text/plain
## attachment; a .card.txt publishes as a named text panel. Canary: the pre-#60 publisher forwarded
## none of these, so every shot read green with no content check.
vstory="${work}/vstory"
mkdir --parents -- "${vstory}"
printf '%s\n' "WELCOME" > "${vstory}/01-welcome.png"
printf '%s\n' "validated" > "${vstory}/01-welcome.png.status"
printf '%s\n' "recognized welcome text" > "${vstory}/01-welcome.png.ocr.txt"
printf '%s\n' "PARTITIONS" > "${vstory}/02-partitions.png"
printf '%s\n' "not-a-real-token" > "${vstory}/02-partitions.png.status"   ## bogus -> unvalidated
printf '%s\n' "SUMMARY" > "${vstory}/03-summary.png"
printf '%s\n' "KEYBOARD" > "${vstory}/04-keyboard.png"
printf '%s\n' "vali dated" > "${vstory}/04-keyboard.png.status"   ## internal space -> NOT 'validated'
status_sentinel='STATUS-SYMLINK-SENTINEL-DO-NOT-LEAK'
printf '%s\n' "${status_sentinel}" > "${work}/status-target.txt"
ln --symbolic -- "${work}/status-target.txt" "${vstory}/03-summary.png.status"   ## symlink -> skipped
printf '%s\n' "[state card] VM defined (pre-boot)" > "${vstory}/10-vm-defined.card.txt"
v_out="$(image_test_results_publish "${results_root}" \
   "kicksecure-vstory-18-2-3-5" "eph-inst-vstory" "calamares-install" \
   0 "${vstory}" \
   --lane kicksecure-lxqt --version 18.2.3.5 --builder dm-release-run \
   --origin built --expect Kicksecure)"
v_json="${v_out}/result.json"
check "per-shot status: welcome validated recorded" "$(grep --quiet '"validation": "validated"' -- "${v_json}" && printf '%s' true || printf '%s' false)"
check "per-shot status: bogus token collapses to unvalidated" "$(grep --quiet '"validation": "unvalidated"' -- "${v_json}" && printf '%s' true || printf '%s' false)"
## #7 canary: a malformed "vali dated" status must NOT be whitespace-collapsed into "validated".
## Only the welcome shot is genuinely validated, so exactly ONE validated token may appear.
check "per-shot status: internal-whitespace token not fabricated into validated" \
   "$([ "$(grep --count '"validation": "validated"' -- "${v_json}")" -eq 1 ] && printf '%s' true || printf '%s' false)"
check "per-shot status: symlinked .status not leaked" "$(grep --quiet --recursive --fixed-strings -- "${status_sentinel}" "${v_out}" 2>/dev/null && printf '%s' false || printf '%s' true)"
check "ocr sidecar: text/plain attachment recorded" "$(grep --quiet '"path": "calamares-install-01-welcome.png.ocr.txt"' -- "${v_json}" && printf '%s' true || printf '%s' false)"
check "ocr sidecar: copied into the run dir" "$([ -f "${v_out}/calamares-install-01-welcome.png.ocr.txt" ] && printf '%s' true || printf '%s' false)"
check "state card: named text attachment recorded" "$(grep --quiet '"name": "vm-defined"' -- "${v_json}" && printf '%s' true || printf '%s' false)"
check "state card: text copied into the run dir" "$([ -f "${v_out}/10-vm-defined.card.txt" ] && printf '%s' true || printf '%s' false)"
check "state card: NOT stored as a png shot" "$([ ! -f "${v_out}/calamares-install-10-vm-defined.png" ] && printf '%s' true || printf '%s' false)"

## localRepo provenance block (fast-iteration apt-repo lane): a JSON object passed via
## --provenance-local-repo flows end-to-end (publisher -> emitter json.loads -> model) and lands
## under provenance.localRepo; it is OMITTED entirely when not passed (no null noise); a malformed
## value FAILS the publish (no result.json, latest not advanced). Canary: the pre-change chain had
## no --provenance-local-repo passthrough, so the publisher rejected the flag and nothing published.
lr_json='{"derivative":"whonix","repoPath":"/srv/derivative-maker/aptrepo_local/whonix","sourceSha":"deadbeefcafe","packages":["anon-apps-config=7:18.1-1","whonix-gw-network-conf=3:18.2-1"]}'
lr_out="$(image_test_results_publish "${results_root}" \
   "whonix-lr-18-2-3-5" "persist-inst-whonix" "whonix-func" \
   0 "" --lane whonix-cli-inst --version 18.2.3.5 --builder dm-release-run \
   --origin downloaded --expect release-checks --provenance-local-repo "${lr_json}")"
lr_result="${lr_out}/result.json"
check "localRepo: block present under provenance" "$(grep --quiet '"localRepo"' -- "${lr_result}" && printf '%s' true || printf '%s' false)"
check "localRepo: derivative recorded" "$(grep --quiet '"derivative": "whonix"' -- "${lr_result}" && printf '%s' true || printf '%s' false)"
check "localRepo: repoPath recorded" "$(grep --quiet '/srv/derivative-maker/aptrepo_local/whonix' -- "${lr_result}" && printf '%s' true || printf '%s' false)"
check "localRepo: sourceSha recorded" "$(grep --quiet '"sourceSha": "deadbeefcafe"' -- "${lr_result}" && printf '%s' true || printf '%s' false)"
check "localRepo: package name=version recorded" "$(grep --quiet 'whonix-gw-network-conf=3:18.2-1' -- "${lr_result}" && printf '%s' true || printf '%s' false)"

## OMIT when absent: the top calamares run carried no --provenance-local-repo, so its provenance
## must have NO localRepo key at all (not a null) -- no null noise on the common path.
check "localRepo: key OMITTED on a run without --provenance-local-repo" "$(grep --quiet '"localRepo"' -- "${json}" && printf '%s' false || printf '%s' true)"

## MALFORMED JSON -> the emitter fails loud -> no result.json, latest not advanced (fail-closed;
## a bogus provenance claim must never be recorded).
badlr_rc=0
image_test_results_publish "${results_root}" \
   "whonix-badlr-18-2-3-5" "persist-inst-whonix" "whonix-func" \
   0 "" --lane whonix-cli-inst --version 18.2.3.5 --builder dm-release-run \
   --origin downloaded --expect release-checks --provenance-local-repo '{not valid json' >/dev/null 2>&1 || badlr_rc=$?
check "localRepo: malformed JSON fails the publish (nonzero)" "$([ "${badlr_rc}" -ne 0 ] && printf '%s' true || printf '%s' false)"
check "localRepo: no result.json for the malformed run" "$([ -z "$(find "${results_root}/whonix-badlr-18-2-3-5" -name result.json 2>/dev/null)" ] && printf '%s' true || printf '%s' false)"
check "localRepo: latest not advanced for the malformed run" "$([ ! -e "${results_root}/whonix-badlr-18-2-3-5/latest" ] && [ ! -L "${results_root}/whonix-badlr-18-2-3-5/latest" ] && printf '%s' true || printf '%s' false)"

## A DANGLING 'latest' symlink (link present, target absent) is a malformed advance that `[ ! -e ]`
## alone MISSES: -e follows the link, so a dangling link reads as "does not exist" and the weak
## assertion wrongly reports "not advanced". The `[ ! -L ]` above rejects any symlink regardless of
## its target. Canary: craft a dangling latest and confirm the hardened predicate flags it ADVANCED
## (with only `[ ! -e ]` this assertion FAILS, proving the `! -L` is load-bearing).
dangling_latest="${results_root}/whonix-dangling-18-2-3-5"
mkdir --parents -- "${dangling_latest}"
ln --symbolic -- 'missing-run-target' "${dangling_latest}/latest"
check "localRepo: a dangling 'latest' symlink is caught as advanced (not masked by -e)" "$([ ! -e "${dangling_latest}/latest" ] && [ ! -L "${dangling_latest}/latest" ] && printf '%s' false || printf '%s' true)"

## --target round-trip: the publisher forwards --target through to the emitter, which records it as
## run.target. The caller (dm-release-run) builds a -kvm SUBTREE name; --lane stays clean. Here the
## test plays the caller: a -kvm subtree name + a clean --lane + --target kvm, asserting the emitted
## result.json carries run.target=kvm with the lane unchanged.
kvm_shot="${work}/kvm-shot.png"
printf '%s\n' "PNGDATA" > "${kvm_shot}"
kvm_outdir="$(image_test_results_publish "${results_root}" \
   "kicksecure-lxqt-bios-kvm-18-2-3-5" "eph-kvm-kicksecure" "boot" \
   0 "${kvm_shot}" \
   --lane kicksecure-lxqt-bios --version 18.2.3.5 --builder dm-release-run \
   --origin built --target kvm --expect Kicksecure)"
kvm_json="${kvm_outdir}/result.json"
check "kvm target: result.json written" "$([ -f "${kvm_json}" ] && printf '%s' true || printf '%s' false)"
check "kvm target: run.target is kvm" "$(grep --quiet '"target": "kvm"' -- "${kvm_json}" && printf '%s' true || printf '%s' false)"
check "kvm target: lane stays clean (no -kvm)" "$(grep --quiet '"lane": "kicksecure-lxqt-bios"' -- "${kvm_json}" && printf '%s' true || printf '%s' false)"
check "kvm target: origin built" "$(grep --quiet '"origin": "built"' -- "${kvm_json}" && printf '%s' true || printf '%s' false)"
## The -kvm subtree is its OWN dir with its OWN latest (never the VBox cell's).
check "kvm target: own subtree dir" "$([ -d "${results_root}/kicksecure-lxqt-bios-kvm-18-2-3-5" ] && printf '%s' true || printf '%s' false)"

## An unknown --target is REJECTED by the emitter (argparse choices) -> the publish fails nonzero,
## never silently coerced to virtualbox.
bad_rc=0
image_test_results_publish "${results_root}" \
   "kicksecure-bad" "eph" "boot" 0 "${kvm_shot}" \
   --lane kicksecure-lxqt --version 18.2.3.5 --builder dm-release-run \
   --origin built --target qemu --expect Kicksecure >/dev/null 2>&1 || bad_rc=$?
check "unknown --target rejected (nonzero publish)" "$([ "${bad_rc}" -ne 0 ] && printf '%s' true || printf '%s' false)"

## Canary (finding 1): the ${name} subtree positional ($2) is validated BEFORE any root write
## (mkdir --parents / chown -R). A traversing name is rejected and creates nothing OUTSIDE the
## results root; names the Python result model ACCEPTS (a git-describe '+' version, an '@' lane like
## 'nightly@amd64', a ':' lane like 'nightly:amd64') must still publish -- the guard MIRRORS the
## model's _require_safe_component (reject only '/'/'.'/'..'/leading-'-'/control), so it never over-
## rejects a model-valid name and silently drops the result. Fails on the pre-fix publisher:
## '../escape' reaches mkdir and creates $(dirname results_root)/escape.
name_trav_rc=0
image_test_results_publish "${results_root}" \
   "../escape" "acct" "calamares-install" 0 "${shot}" \
   --lane l --version v --builder b --origin built --expect Kicksecure >/dev/null 2>&1 || name_trav_rc=$?
check "unsafe subtree name rejected (nonzero)" "$([ "${name_trav_rc}" -ne 0 ] && printf '%s' true || printf '%s' false)"
check "no subtree created outside the results root" "$([ ! -e "$(dirname -- "${results_root}")/escape" ] && printf '%s' true || printf '%s' false)"

plus_name="kicksecure-18-2-3-5+g7911fc2-kvm"
plus_rc=0
plus_out="$(image_test_results_publish "${results_root}" \
   "${plus_name}" "eph-plus" "boot" 0 "${kvm_shot}" \
   --lane kicksecure-lxqt-bios --version 18.2.3.5 --builder dm-release-run \
   --origin built --target kvm --expect Kicksecure)" || plus_rc=$?
check "git-describe '+' subtree name accepted (not over-rejected)" "$([ "${plus_rc}" -eq 0 ] && [ -f "${plus_out}/result.json" ] && printf '%s' true || printf '%s' false)"

## codex finding: an '@' lane name (e.g. 'nightly@amd64') passes the config validator + the result
## model but the pre-fix allowlist dropped '@', so the VM test ran and publication then returned 2.
at_name="nightly@amd64"
at_rc=0
at_out="$(image_test_results_publish "${results_root}" \
   "${at_name}" "eph-at" "boot" 0 "${kvm_shot}" \
   --lane "${at_name}" --version 18.2.3.5 --builder dm-release-run \
   --origin built --target kvm --expect Kicksecure)" || at_rc=$?
check "'@' subtree name accepted (model-consistent, not over-rejected)" "$([ "${at_rc}" -eq 0 ] && [ -f "${at_out}/result.json" ] && printf '%s' true || printf '%s' false)"

## A ':' lane name ('nightly:amd64') passes the config validator + the result model, so the publisher
## must ACCEPT it (model-consistent), not drop it: HTML/URL-escaping of the href is the site
## generator's job, not this shared publisher's. Guards against re-narrowing to a URL-safe allowlist.
colon_name="nightly:amd64"
colon_rc=0
colon_out="$(image_test_results_publish "${results_root}" \
   "${colon_name}" "eph-colon" "boot" 0 "${kvm_shot}" \
   --lane "${colon_name}" --version 18.2.3.5 --builder dm-release-run \
   --origin built --target kvm --expect Kicksecure)" || colon_rc=$?
check "':' subtree name accepted (model-consistent, not over-rejected)" "$([ "${colon_rc}" -eq 0 ] && [ -f "${colon_out}/result.json" ] && printf '%s' true || printf '%s' false)"

## A NON-ASCII name must be rejected BEFORE any write, mirroring the model's _require_token
## (value.encode('ascii')). Pre-fix the `*[[:cntrl:]]*` guard passed non-ASCII (LC_ALL=C [[:cntrl:]]
## catches only 0x00-0x1F/0x7F), so a root-owned orphan subtree was created and publish failed only
## later at emit. The fix refuses it at the guard: nonzero rc AND nothing created under results_root.
na_name=$'caf\xc3\xa9'
na_rc=0
image_test_results_publish "${results_root}" \
   "${na_name}" "eph-na" "boot" 0 "${kvm_shot}" \
   --lane l --version 18.2.3.5 --builder dm-release-run \
   --origin built --target kvm --expect Kicksecure >/dev/null 2>&1 || na_rc=$?
check "non-ASCII subtree name rejected before any write (rc + no orphan dir)" \
   "$([ "${na_rc}" -ne 0 ] && [ ! -e "${results_root}/${na_name}" ] && printf '%s' true || printf '%s' false)"

if [ "${failures}" -ne 0 ]; then
   printf '%s\n' "" "${failures} publish assertion(s) failed" >&2
   exit 1
fi
printf '%s\n' "" "all publish assertions passed"
