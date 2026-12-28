#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Regression: the REAL-GUI live-zoom lane (zoom_live_capture in comparison-capture.sh, wired as
## the `zoom-live` mode in the secure-terminal-shots wrapper + the -sandbox driver). Display-free:
## SOURCE the real comparison-capture.sh (source-safe via its was_executed guard) so
## zoom_live_capture is the CURRENT body with zero drift, stub its collaborators (the ST launch,
## window discovery, screenshot, and the `secure-terminal ctl` client), and drive it -- asserting
## it steps the zoom LIVE with one `ctl zoom --tab id:1 <pct>` per level against ONE instance (no
## relaunch) and grabs one shot per level. FAILS on the old harness (no zoom_live_capture at all),
## so it is a genuine regression, not a tautology.
##
## Subject: comparison-capture.sh + the two wrapper scripts, resolved from SECURE_TERMINAL_SHOTS_DIR
## / a checkout default / the installed path. Absent -> exit 1 (FATAL, R-220). Runs no real
## capture, spawns no process group -- pure logic, safe anywhere.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

script_dir="$(dirname -- "$(readlink --canonicalize -- "$0")")"

subject=''
for cand in \
   "${SECURE_TERMINAL_SHOTS_DIR:-}/comparison-capture.sh" \
   "${script_dir}/../secure-terminal-shots/comparison-capture.sh" \
   "${script_dir}/../../share/secure-terminal-shots/comparison-capture.sh" \
   '/usr/share/secure-terminal-shots/comparison-capture.sh'; do
   if [ -n "${cand}" ] && [ -f "${cand}" ]; then
      subject="$(readlink --canonicalize -- "${cand}")"
      break
   fi
done
if [ -z "${subject}" ]; then
   printf '%s\n' 'FATAL: comparison-capture.sh not found (set SECURE_TERMINAL_SHOTS_DIR)' >&2
   exit 1
fi
shots_bin_dir="$(dirname -- "${subject}")/../../bin"
wrapper="${shots_bin_dir}/secure-terminal-shots"
sandbox_driver="${shots_bin_dir}/secure-terminal-shots-sandbox"

pass=0
fail=0
check() {  ## $1=got $2=want $3=label
   if [ "$1" = "$2" ]; then
      printf '%s\n' "PASS: $3"
      pass=$(( pass + 1 ))
   else
      printf '%s\n' "FAIL: $3 (got '$1', want '$2')"
      fail=$(( fail + 1 ))
   fi
}
check_nonzero() {  ## $1=rc $2=label -- passes iff rc is nonzero
   if [ "$1" -ne 0 ]; then
      check '0' '0' "$2"
   else
      check '1' '0' "$2"
   fi
}

work="$(mktemp --directory)"
## Uniquely named: sourcing comparison-capture.sh below defines its OWN cleanup(), so a shared
## name would clobber THIS trap's target. zl_cleanup only removes the work dir; the sourced
## cleanup (which reaps run_marker process groups + the marker-scoped drop-ins) is never the
## active trap here.
zl_cleanup() { safe-rm --recursive --force -- "${work}" 2>/dev/null || true; }
trap zl_cleanup EXIT

## SOURCE the real script: source-safe (its was_executed guard runs no capture when sourced), so
## zoom_live_capture is the CURRENT body. check_runtime.bsh + lib-capture.sh are REQUIRED tooling;
## a genuine absence hard-fails the source, the correct loud FAILURE (not a skip).
# shellcheck source=../secure-terminal-shots/comparison-capture.sh
source "${subject}"
if ! declare -F zoom_live_capture >/dev/null 2>&1; then
   printf '%s\n' 'FAIL: zoom_live_capture not defined after sourcing comparison-capture.sh' >&2
   printf '%s\n' '' '0 pass, 1 fail, 0 skip'
   exit 1
fi

## A fake secure-terminal CLI (this IS st_bin): records every `ctl ...` invocation. zoom_live_capture
## calls it DIRECTLY as `env VAR=val "${st_bin}" ctl <args>` (via its shebang, NOT wrapped in a bare
## python3), so an executable at st_bin that logs its args captures exactly the ctl subcommands.
ctl_log="${work}/ctl.log"
true > "${ctl_log}"
st_bin="${work}/fake-st"
cat > "${st_bin}" <<PY
#!/bin/bash
## args: ctl <subcmd...>; log them. ZL_STUB_MODE drives the failure scenarios: 'no-tab' makes
## 'ctl ls' return nothing; 'ctl-ls-fail' makes 'ctl ls' EXIT NONZERO; 'zoom-fail' makes every
## 'ctl zoom' exit nonzero; anything else is the happy path.
printf '%s\n' "\$*" >> "${ctl_log}"
zl_mode="\${ZL_STUB_MODE:-ok}"
case "\$1 \$2" in
   'ctl ls')
      ## real client prints "<id>\t<title>" per tab; a fresh single-tab instance numbers from 0,
      ## so zoom_live_capture must parse id 0 (not a hardcode). 'no-tab' returns none; 'ctl-ls-fail'
      ## exits nonzero (remote_control momentarily unreachable).
      case "\${zl_mode}" in
         no-tab)
            true
            ;;
         ctl-ls-fail)
            exit 1
            ;;
         *)
            printf '0\tmain\n'
            ;;
      esac
      ;;
   'ctl zoom')
      ## real client prints the resulting zoom; 'zoom-fail' fails instead.
      case "\${zl_mode}" in
         zoom-fail)
            exit 1
            ;;
         *)
            printf '%s\n' "\${5:-100}"
            ;;
      esac
      ;;
esac
exit 0
PY
chmod +x "${st_bin}"

## sudo: the privileged drop-in work must not need real root in the test. A passthrough -- the
## drop-in dir is routed at the test's OWN tree (SECURE_TERMINAL_SHOT_RC_DIR below), never the
## real /usr/local/etc -- so shots_rc_dropin_create really writes a marker-tagged
## zoom-live-rc.<tag>.*.conf there and shots_rc_dropin_remove really deletes it. ZL_SUDO_FAIL
## forces the safe-rm removal to fail, driving the cleanup-warns-loudly / returns-nonzero checks.
sudo() {
   if [ "${1:-}" = 'safe-rm' ] && [ -n "${ZL_SUDO_FAIL:-}" ]; then
      return 1
   fi
   "$@"
}

## Stub the GUI/capture collaborators so no display / process is needed.
capture_log="${work}/capture.log"
true > "${capture_log}"
shots_spawn_session() { : ; }           ## no real launch
wdog_log="${work}/wdog.log"
true > "${wdog_log}"
shots_watchdog_start() { printf '%s\n' "$1" >> "${wdog_log}"; printf '%s' '0'; }
shots_watchdog_cancel() { : ; }
shots_reap_group() { : ; }
set_window_rule() { : ; }                ## no compositor: skip the labwc windowRule/reconfigure
find_window() { printf '%s' '12345'; }  ## a non-empty window id
wait_window_ready() { : ; }
st_wait_render_settled() { : ; }
# shellcheck disable=SC2034  # read by the sourced zoom_live_capture
SHOTS_CMDLOG="${work}/cmdlog"
SHOT_PROMPT='user@host:~$ '
shots_transcript_has_content() { [ "${ZL_STUB_MODE:-ok}" != 'empty-board' ]; }
shots_cmd_ran_ok() { [ "${ZL_STUB_MODE:-ok}" != 'cat-failed' ]; }
capture_settled() { printf '%s\n' "$(basename -- "$1")" >> "${capture_log}"; }

## The globals zoom_live_capture reads (normally set by the main flow above the source boundary).
runtime_dir="${work}/rt"; mkdir --parents -- "${runtime_dir}"
export HOME="${work}/home"; mkdir --parents -- "${HOME}"
printf '%s\n' 'board' > "${HOME}/tui-showcase.payload"
out="${work}/shots"; mkdir --parents -- "${out}"
## st_bin is the executable logging stub created above (do NOT truncate it here).
st_pkg="${work}/pkg"
SHOT_DEADLINE=90
## Route the privileged drop-in dir at the test tree, and give this run a marker tag: create
## embeds the tag in the filename and cleanup reaps by it (the real, discipline-free design).
export SECURE_TERMINAL_SHOT_RC_DIR="${work}/rc.d"
run_marker_tag="zlw-$$-${RANDOM}${RANDOM}"
## zoom_live_capture interpolates ${run_marker} into the ST launch (the SHOTS_RUN_MARKER env), so
## it must be BOUND or set -u aborts the sourced function fatally (uncaught by the `|| true` below
## -> a silent exit 1). Inert here: shots_spawn_session is stubbed to a no-op, so nothing runs it.
run_marker="${runtime_dir}/run-marker"

## Drive the live-zoom loop over three levels (incl. a clamp-boundary value).
zoom_live_capture 50 150 400 >/dev/null 2>&1 || true

## SHOT_DEADLINE is per capture: one for the launch, then a fresh one per level.
n="$(grep --count --line-regexp --fixed-strings -- '90' "${wdog_log}" || true)"
check "${n}" '4' 'zoom-live gives the launch and each level its own deadline'

## The tab id is DISCOVERED from `ctl ls` (id 0 here), never hardcoded: assert exactly one live
## `ctl zoom --tab id:0 <level>` per level, on the SAME instance (no relaunch).
n="$(grep --count --fixed-strings -- 'ctl ls' "${ctl_log}" || true)"
check "${n}" '1' 'zoom-live discovers the tab id via a single ctl ls (not a hardcoded id)'
for lvl in 50 150 400; do
   n="$(grep --count --fixed-strings -- "ctl zoom --tab id:0 ${lvl}" "${ctl_log}" || true)"
   check "${n}" '1' "zoom-live issues exactly one live 'ctl zoom --tab id:0 ${lvl}'"
done
n="$(grep --count --fixed-strings -- 'ctl send-text --tab id:0 --submit cat tui-showcase-withprompt.payload' "${ctl_log}" || true)"
check "${n}" '4' 'zoom-live draws the board before the first zoom and at every level'
first="$(grep --extended-regexp --max-count=1 -- '^ctl (send-text|zoom) ' "${ctl_log}" | cut -d ' ' -f 2 || true)"
check "${first}" 'send-text' 'the first zoom resizes a filled board'
## Exactly one shot per level, named zoom-live-<zero-padded-pct>.png.
for f in zoom-live-050.png zoom-live-150.png zoom-live-400.png; do
   n="$(grep --count --fixed-strings -- "${f}" "${capture_log}" || true)"
   check "${n}" '1' "zoom-live captures one real-GUI shot ${f}"
done
## zoom-live enables remote_control by CREATING a privileged drop-in. It is a UNIQUE marker-tagged
## path (zoom-live-rc.<run-tag>.*.conf) under the routed dir -- never a fixed name (which would
## truncate an admin file or a concurrent run's drop-in), and the tag lets cleanup reap it
## marker-scoped. Assert exactly one such file was created by the successful capture above.
created="$(find "${SECURE_TERMINAL_SHOT_RC_DIR}" -maxdepth 1 -type f \
   -name "zoom-live-rc.${run_marker_tag}.*.conf" 2>/dev/null | wc -l)"
check "${created}" '1' 'zoom-live creates a UNIQUE marker-tagged zoom-live-rc.<tag>.*.conf drop-in'

## (i-a) SAFETY-CRITICAL cleanup: a leaked drop-in keeps remote_control on system-wide. cleanup()
## reaps by the run's marker tag; drive that reaper directly (cleanup's own trap is zl_cleanup
## here) and assert the drop-in is gone. A reaper regressed to a no-op is caught here.
shots_rc_dropin_reap_marked "${run_marker_tag}" >/dev/null 2>&1 || true
gone="$(find "${SECURE_TERMINAL_SHOT_RC_DIR}" -maxdepth 1 -type f \
   -name "zoom-live-rc.${run_marker_tag}.*.conf" 2>/dev/null | wc -l)"
check "${gone}" '0' 'zoom-live: the marker-scoped reaper removes the success-path drop-in'

## (ii) drop-in removal is LOUD on failure: shots_rc_dropin_remove NAMES the leaked path and does
## not swallow the error (a leaked drop-in keeps remote_control enabled system-wide).
leaked_dropin="${work}/leaked-dropin.conf"
warn_out="$(ZL_SUDO_FAIL=1 shots_rc_dropin_remove "${leaked_dropin}" 2>&1 1>/dev/null || true)"
case "${warn_out}" in
   *'could not remove privileged remote_control drop-in'*"${work}/leaked-dropin.conf"*)
      check '0' '0' 'zoom-live cleanup warns loudly and names the leaked drop-in on removal failure'
      ;;
   *)
      check '1' '0' 'zoom-live cleanup warns loudly and names the leaked drop-in on removal failure'
      ;;
esac
rc=0
ZL_SUDO_FAIL=1 shots_rc_dropin_remove "${leaked_dropin}" >/dev/null 2>&1 || rc="$?"
check_nonzero "${rc}" 'zoom-live cleanup returns nonzero when the drop-in removal fails'

## (i) A failed sweep must RETURN NONZERO -- never false-green while claiming to verify a live zoom.
## no-tab: `ctl ls` yields no tab (remote_control unreachable), so no shot reflects a live zoom.
true > "${ctl_log}"
true > "${capture_log}"
rc=0
ZL_STUB_MODE=no-tab zoom_live_capture 50 100 >/dev/null 2>&1 || rc="$?"
check_nonzero "${rc}" 'zoom_live_capture returns nonzero when ctl ls yields no tab'
## The window chrome paints around an empty grid too: such a shot is a failure and is not kept.
for mode in empty-board cat-failed; do
   true > "${out}/zoom-live-050.png"
   rc=0
   ZL_STUB_MODE="${mode}" zoom_live_capture 50 >/dev/null 2>&1 || rc="$?"
   check_nonzero "${rc}" "zoom_live_capture returns nonzero on ${mode}"
   kept=no
   [ ! -e "${out}/zoom-live-050.png" ] || kept=yes
   check "${kept}" 'no' "zoom_live_capture keeps no shot on ${mode}"
done
## zoom-fail: every `ctl zoom` fails.
true > "${ctl_log}"
true > "${capture_log}"
rc=0
ZL_STUB_MODE=zoom-fail zoom_live_capture 50 100 >/dev/null 2>&1 || rc="$?"
check_nonzero "${rc}" 'zoom_live_capture returns nonzero when every ctl zoom fails'

## (i-b) ctl-ls-fail: `ctl ls` EXITS NONZERO. Under errexit+pipefail the tab-discovery
## command-substitution must NOT kill the function -- its '|| true' lets it fall through to the
## graceful id:0 fallback (warn + count a failure) and STILL drive the zoom. Without the '|| true',
## the function aborts at the assignment before the warn and before any ctl zoom, capturing nothing.
true > "${ctl_log}"
true > "${capture_log}"
safe-rm --recursive --force -- "${out}" 2>/dev/null || true
mkdir --parents -- "${out}"
ctlfail_out="$(ZL_STUB_MODE=ctl-ls-fail zoom_live_capture 50 100 2>&1 || true)"
n="$(printf '%s\n' "${ctlfail_out}" | grep --count --fixed-strings -- 'returned no tab' || true)"
check "${n}" '1' 'zoom-live warns and does NOT abort when ctl ls exits nonzero (|| true fallthrough)'
n="$(grep --count --fixed-strings -- 'ctl zoom --tab id:0 50' "${ctl_log}" || true)"
check "${n}" '1' 'zoom-live reaches the id:0 fallback and still zooms when ctl ls exits nonzero'

## (iii) A non-numeric level is SKIPPED (never crashes `$(( 10#level ))` into a zoom-live-.png that
## silently overwrites): no ctl zoom for it, no zoom-live-.png, and the numeric levels still shoot.
true > "${ctl_log}"
true > "${capture_log}"
safe-rm --recursive --force -- "${out}" 2>/dev/null || true
mkdir --parents -- "${out}"
zoom_live_capture 50 abc 100 >/dev/null 2>&1 || true
n="$(grep --count --fixed-strings -- 'ctl zoom --tab id:0 abc' "${ctl_log}" || true)"
check "${n}" '0' 'zoom-live issues no ctl zoom for a non-numeric level'
n="$(grep --count --fixed-strings -- 'zoom-live-.png' "${capture_log}" || true)"
check "${n}" '0' 'zoom-live never writes the collapsed zoom-live-.png for a non-numeric level'
for f in zoom-live-050.png zoom-live-100.png; do
   n="$(grep --count --fixed-strings -- "${f}" "${capture_log}" || true)"
   check "${n}" '1' "zoom-live still captures numeric level ${f} alongside a skipped one"
done

## (iv) Levels do not glob: a '*' level reaches the function as a LITERAL token (array-carried), so
## it is never expanded against the cwd. If it globbed, the cwd filenames would surface in the
## function's own processing (here as per-level "skipping non-numeric" warnings); assert they don't.
true > "${ctl_log}"
true > "${capture_log}"
safe-rm --recursive --force -- "${out}" 2>/dev/null || true
mkdir --parents -- "${out}"
true > "${HOME}/globbait-a"
true > "${HOME}/globbait-b"
cd -- "${HOME}"
glob_out="$(zoom_live_capture '*' 2>&1 || true)"
cd -- "${work}"
n="$(printf '%s\n' "${glob_out}" | grep --count --fixed-strings -- 'globbait' || true)"
check "${n}" '0' 'zoom-live does not glob a * level against the cwd (no cwd filename enters processing)'
## The literal '*' is the token actually seen (skipped as non-numeric), proving it was not expanded.
n="$(printf '%s\n' "${glob_out}" | grep --count --fixed-strings -- "non-numeric zoom level '*'" || true)"
check "${n}" '1' 'zoom-live sees the literal * level (not a glob expansion)'

## (v) An all-digit but OUT-OF-RANGE level is skipped, not silently accepted: a huge digit string
## passes the "is it numeric" guard but overflows bash's 64-bit `$(( 10#... ))` to a negative,
## garbled value. It must be rejected (no ctl zoom for it, warned as out-of-range) while the
## in-range levels still shoot.
true > "${ctl_log}"
true > "${capture_log}"
safe-rm --recursive --force -- "${out}" 2>/dev/null || true
mkdir --parents -- "${out}"
huge='99999999999999999999999999'
oor_out="$(zoom_live_capture 50 "${huge}" 100 2>&1 || true)"
n="$(grep --count --fixed-strings -- "ctl zoom --tab id:0 ${huge}" "${ctl_log}" || true)"
check "${n}" '0' 'zoom-live issues no ctl zoom for an out-of-range (overflowing) level'
n="$(printf '%s\n' "${oor_out}" | grep --count --fixed-strings -- 'out-of-range zoom level' || true)"
check "${n}" '1' 'zoom-live warns that the out-of-range level was skipped'
for lvl in 50 100; do
   n="$(grep --count --fixed-strings -- "ctl zoom --tab id:0 ${lvl}" "${ctl_log}" || true)"
   check "${n}" '1' "zoom-live still zooms in-range level ${lvl} alongside the out-of-range one"
done

## Wrapper + sandbox-driver register the zoom-live lane (load-bearing dispatch lines, not comments).
[ -f "${wrapper}" ] || { printf '%s\n' "FATAL: wrapper not found at ${wrapper}" >&2; exit 1; }
[ -f "${sandbox_driver}" ] || { printf '%s\n' "FATAL: sandbox driver not found at ${sandbox_driver}" >&2; exit 1; }
if grep --quiet --fixed-strings -- "= 'zoom-live' ]" "${wrapper}" \
      && grep --quiet --fixed-strings -- "\${mode}\" = 'zoom-live'" "${wrapper}"; then
   check '0' '0' "secure-terminal-shots wrapper dispatches the zoom-live mode"
else
   check '1' '0' "secure-terminal-shots wrapper dispatches the zoom-live mode"
fi
# Match the zoom-live label in the dispatch CASE ARM, wherever it sits in the sibling
# alternation: followed by another lane (`zoom-live|tooltip)`) OR closing the pattern
# (`...|zoom-live)`) -- [|)] tolerates a sibling on either side, unlike a fixed 'zoom-live)'
# that broke when a lane was appended after it. Anchor to a non-comment line that STARTS
# (after indent) with a lowercase lane token, so the `## Usage: [...|zoom-live|tooltip]`
# comment cannot satisfy the check when the real arm is gone.
if grep --quiet --extended-regexp -- '^[[:space:]]*[a-z].*zoom-live[|)]' "${sandbox_driver}"; then
   check '0' '0' "secure-terminal-shots-sandbox accepts the zoom-live lane"
else
   check '1' '0' "secure-terminal-shots-sandbox accepts the zoom-live lane"
fi

printf '%s\n' '' "${pass} pass, ${fail} fail, 0 skip"
[ "${fail}" -eq 0 ] || exit 1
printf '%s\n' 'OK: zoom-live real-GUI live-zoom lane is wired'
