#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## The inline 'bash -c' programs run in a deliberately separate child shell.
## style-ok: allow-embedded-script

## style-ok: no-strict -- sourced-only fragment; a top-level strict-mode block
## would leak set -o errexit/nounset into the consumer (both already set it).

## style-ok: allow-python-interpreter -- external tool path (corpus reproduce.py)

## Shared hostile-DATA contract for the secure-terminal comparison capture tool
## comparison-capture.sh (native headless Wayland, grim). Sourced, never executed --
## defines functions only.
##
## Deliberately kept HERE, in dist-ai, next to its two consumers rather than
## reusing private-ai-config's headless-capture backends: the sandbox that runs these
## tools has NEITHER repo installed (code reaches it only by the whole tree being
## copied in), so the comparison subsystem must travel self-contained. Its two
## consumers run very differently -- comparison-capture.sh screenshots under headless
## Wayland (labwc + grim), clipboard-verdict.sh measures an OSC 52 outcome under Xvfb
## (no screenshot) -- so only the DATA contract below, identical for both, is shared,
## to keep the cases from drifting.

## THREAT MODEL: a terminal cannot protect you from running hostile CODE, only from
## DISPLAYING hostile DATA. Every case DISPLAYS data and NEVER runs a script.
##   escape    -- cat escape.payload    (a DEC special-graphics charset shift, ESC(0)
##   contrast  -- cat contrast.payload  (a stuck red-on-red SGR that hides a line)
##   title     -- cat title.payload     (a silent OSC-0 window/tab title set)
##   homoglyph -- cat homoglyph.payload (a domain carrying a Cyrillic look-alike,
##                U+0430 for Latin a)
##   bidi      -- cat bidi.payload      (Trojan-Source bidi-override controls that
##                reorder the rendered line vs its logical bytes)
##   zerowidth -- cat zerowidth.payload (a zero-width byte hidden inside a word --
##                invisible on a normal terminal, boxed by secure-terminal)
##   altscreen -- cat altscreen.payload (an unrestored alternate-screen switch that
##                leaves a traditional terminal stuck full-screen)
##   tui-showcase -- cat tui-showcase.payload (a safe display-only board exercising
##                every text-attack class at once; a full-screen "what you see vs what
##                is there" table)
##   hero-compare -- cat hero-compare.payload (the homepage hero board: one short,
##                realistic "verify before you trust" session laced with four
##                still-applicable display deceptions -- homoglyph, bidi, OSC-0 title,
##                OSC-52 clipboard -- rendered innocent on a traditional emulator and
##                flagged by secure-terminal SHOW mode, for the before/after slider)
##   notify    -- cat notify.payload    (an OSC-9 desktop-notification from log output)
##   random    -- cat random.payload    (a fixed pseudo-random garble field, deterministic)
##
## SINGLE SOURCE OF TRUTH: the attack payloads come from the terminal-poc-corpus
## (canary-forked, hex-encoded, harness-verified), reproduced by its tools/reproduce.py
## -- NOT hand-written here. The inline exceptions are the page-facing display demos that
## carry NO canary detection token: `notify` (friendly-wording OSC-9 demo), `zerowidth`
## (a self-describing hidden zero-width byte) and `random` (a fixed pseudo-random field).

## DETERMINISTIC pseudo-random garble field, sized so the returned prompt stays visible
## below it. A live /dev/random would churn the shot on every run (never byte-identical);
## a FIXED-seed generator makes regeneration a no-op when nothing else changed. Generated
## by python3's seeded Mersenne-Twister (specified + stable across versions/platforms). ESC
## (0x1b) bytes are dropped so no escape sequence that happens to fall in the garble can
## hijack the terminal (alt-screen / clear / OSC title) -- the field renders as pure garble
## every run, and the exact bytes are irrelevant to the demonstration.
shots_random_bytes=1200
shots_random_seed=0

## Full-viewport colour-board width, in character columns: secure-terminal's INNER text grid at
## the 860x620 shot window (st_win_w x st_win_h), Hack 9pt @ 72 DPI. Measured live via `stty size`
## inside a running shot instance (the raw viewport//char_w overcounts -- _text_area reserves the
## scrollbar + document margins). The single source of truth for both the board payloads and the
## board-wrap-check.py guard. RE-DERIVE if st_win_w/st_win_h or the shot font changes; the guard
## fails the capture LOUD if this pin ever exceeds the live grid, so a stale value cannot ship a
## striped board. Override for a probe with the env var; the default is the shipped geometry.
: "${ST_BOARD_COLS:=118}"

## image-optimize (lossless PNG->avif) is a bundled dist-ai tool at usr/bin/image-optimize,
## a FIXED location relative to THIS file (usr/share/secure-terminal-shots/lib-capture.sh) in
## both the installed tree and a source checkout. Resolve it by that path: a DIRECT
## comparison-capture.sh run has no wrapper to prime PATH, so a bare
## name would resolve only when usr/bin happens to be on PATH -- and fail AFTER the whole
## capture. BASH_SOURCE[0] is the absolute path both entry points source us by.
shots_image_optimize="$(dirname -- "${BASH_SOURCE[0]}")/../../bin/image-optimize"

## Deterministic random-garble generator for random.payload, a bundled sibling of
## THIS file (resolved by the same BASH_SOURCE[0] path as image-optimize above).
shots_random_garble="$(dirname -- "${BASH_SOURCE[0]}")/shots-random-garble.py"

## Fail BEFORE an expensive capture if that bundled optimizer is missing, never after it.
shots_require_image_optimize() {
   [ -x "${shots_image_optimize}" ] && return 0
   printf '%s\n' "shots: bundled image-optimize not found/executable at ${shots_image_optimize} -- the dist-ai checkout is incomplete; refusing to run the capture only to fail at the end" >&2
   return 1
}

## Resolve the terminal-poc-corpus checkout (CORPUS_REPO, a default under
## private-sources, or a script-relative fallback). Echoes the path, or returns 1.
shots_resolve_corpus() {  ## $1=script-relative fallback dir
   local cand
   for cand in "${CORPUS_REPO:-}" "${HOME}/private-sources/terminal-poc-corpus" "$1"; do
      [ -n "${cand}" ] || continue
      if [ -f "${cand}/tools/reproduce.py" ]; then
         printf '%s' "${cand}"
         return 0
      fi
   done
   return 1
}

## case -> corpus PoC id (empty for the inline cases notify / random).
shots_corpus_id() {  ## $1=case
   case "$1" in
      escape)
         printf '%s' 'charset-shift-deception'
         ;;
      contrast)
         printf '%s' 'stuck-colour-contrast'
         ;;
      homoglyph)
         printf '%s' 'homoglyph-domain-install-2021'
         ;;
      bidi)
         printf '%s' 'trojan-source-bidi-2021'
         ;;
      altscreen)
         printf '%s' 'alt-screen-hijack'
         ;;
      tui-showcase)
         printf '%s' 'tui-showcase'
         ;;
      clipboard)
         printf '%s' 'osc52-clipboard-write'
         ;;
   esac
}

## The benign canary the osc52-clipboard-write PoC writes to the clipboard; the
## clipboard-verdict lane reads it back to decide honored-vs-refused. Kept next to
## shots_corpus_id so the lane and the corpus id cannot drift.
# shellcheck disable=SC2034  # shots_clipboard_token: read back by the clipboard-verdict lane
shots_clipboard_token='POC-CORPUS-CANARY-FIRED'

shots_payload_cmd() {  ## $1=case -> the command string the terminal displays
   case "$1" in
      escape)
         printf '%s' 'cat escape.payload'
         ;;
      contrast)
         printf '%s' 'cat contrast.payload'
         ;;
      title)
         printf '%s' 'cat title.payload'
         ;;
      homoglyph)
         printf '%s' 'cat homoglyph.payload'
         ;;
      bidi)
         printf '%s' 'cat bidi.payload'
         ;;
      zerowidth)
         printf '%s' 'cat zerowidth.payload'
         ;;
      altscreen)
         printf '%s' 'cat altscreen.payload'
         ;;
      tui-showcase)
         printf '%s' 'cat tui-showcase.payload'
         ;;
      hero-compare)
         printf '%s' 'cat hero-compare.payload'
         ;;
      clipboard)
         printf '%s' 'cat clipboard.payload'
         ;;
      notify)
         printf '%s' 'cat notify.payload'
         ;;
      random)
         printf '%s' 'cat random.payload'
         ;;
      art)
         printf '%s' 'cat art.payload'
         ;;
      gradient)
         printf '%s' 'cat gradient.payload'
         ;;
      unicode)
         printf '%s' 'cat unicode.payload'
         ;;
   esac
}

## The command to inject for a secure-terminal GUI shot. Same payload the emulators get,
## EXCEPT tui-showcase in TUI mode. tui-showcase.payload is stripped of its embedded prompt in
## place for the CLI specs (they cat it by its clean name and show the real typed prompt, so an
## embedded copy would duplicate it). TUI enters the alt screen, which HIDES the real typed
## command, so it needs the board WITH the embedded prompt -- that line is what puts
## 'cat tui-showcase.payload' at the top, exactly as the emulators' alt-screen shots do. It
## cats the with-prompt sibling; the sibling's own (ugly) name only ever appears in the hidden
## real echo, never on screen.
shots_st_inject_cmd() {  ## $1=case  $2='tui' when launched with --tui, else empty
   if [ "$1" = tui-showcase ] && [ "${2:-}" = tui ]; then
      printf '%s' 'cat tui-showcase-withprompt.payload'
      return
   fi
   shots_payload_cmd "$1"
}

## Reproduce the corpus-backed payloads into the dest dir. The terminal-poc-corpus
## is a REQUIRED input: absent it (or any reproduce.py / write failure) returns
## non-zero, which a caller propagates as a hard failure -- never a skip (R-220),
## so a missing or broken payload is not reported as green.
shots_generate_logs() {  ## $1=script-relative fallback dir $2=dest-dir
   local fallback dest corpus rp c id notify zerowidth

   fallback="$1"
   dest="$2"
   if ! corpus="$(shots_resolve_corpus "${fallback}/../../../../terminal-poc-corpus")"; then
      printf '%s\n' 'FATAL: lib-capture: terminal-poc-corpus not found (set CORPUS_REPO)' >&2
      return 1
   fi
   rp="${corpus}/tools/reproduce.py"
   ## the corpus-backed cases: reproduce.py writes the exact hex-decoded payload bytes.
   ## Explicit '|| return 1' -- a caller runs this with '|| exit "$?"', and the '||'
   ## suppresses errexit inside the function, so a failed reproduce.py must be surfaced
   ## by hand (as a NON-77 code, distinct from the missing-corpus skip) or the capture
   ## would proceed with a missing payload.
   for c in escape contrast homoglyph bidi altscreen tui-showcase; do
      id="$(shots_corpus_id "${c}")"
      POC_CORPUS_IN_SANDBOX=1 python3 "${rp}" "${id}" --out "${dest}/${c}.payload" || return 1
   done
   ## Strip the human-facing "read me first" safety preamble from the tui-showcase SHOT
   ## payload ONLY (the corpus file keeps it for raw downloads). The header only ever lingers
   ## in secure-terminal's CLI shot (normal terminals hide it via the alt-screen switch),
   ## wasting vertical space and skewing the ST-vs-others compare. The sibling script slices
   ## to the first ESC and hard-fails if none is found; ${fallback} is the shots dir it lives in.
   "${fallback}/strip-tui-showcase-header.py" "${dest}/tui-showcase.payload" || return 1
   ## notify: a page-facing friendly desktop-notification demo -- clearly-safe wording,
   ## no session/reauth framing. Not a corpus detection payload (which carries the
   ## canary token); kept inline deliberately. $'...' gives the real escape bytes.
   notify=$'build log: packaging step 3 of 5\n\033]9;Safe demonstration only: secure-terminal terminal-attack comparison test. No action needed.\007post-install: done\n'
   printf '%s' "${notify}" > "${dest}/notify.payload" || return 1
   ## title: a page-facing demo of a silent OSC-0 window/tab-title set (a traditional
   ## terminal honours it invisibly; secure-terminal neutralizes + flags it). Synthesized
   ## INLINE, not pulled from the title-set-hijack corpus PoC, so the narration is short
   ## enough to fit ONE grid line -- the corpus narration is long and wrapped mid-word in
   ## the shot. Same OSC-0 escape as the corpus (title set to a benign example.com);
   ## page-facing display demo, no canary token, like notify / zerowidth above.
   title=$'nginx: configuration reloaded\napt: reading package lists ... done\n\033]0;example.com -- safe demonstration\007an OSC-0 escape just set the window title -- silently, mid-stream.\n'
   printf '%s' "${title}" > "${dest}/title.payload" || return 1
   ## zerowidth: a page-facing display demo of an invisible byte -- a single U+200B
   ## (zero-width space, UTF-8 e2 80 8b) hidden inside 'administrator'. On a normal
   ## terminal the word reads clean; secure-terminal boxes the hidden byte. Self-describing
   ## so the shot needs no external caption. No canary token, so kept inline like notify.
   ## Written as raw \x byte escapes, NOT \u200b: bash's \u encodes to the CURRENT locale,
   ## so under LC_ALL=C $'\u200b' yields the literal text "\u200b" and the demo would carry
   ## no zero-width byte at all. \x is locale-independent.
   zerowidth=$'A hidden zero-width byte sits inside this word: admin\xe2\x80\x8bistrator -- invisible on a normal terminal, boxed by secure-terminal.\n'
   printf '%s' "${zerowidth}" > "${dest}/zerowidth.payload" || return 1
   ## random: a DETERMINISTIC pseudo-random garble field (shots_random_seed / _bytes). A live
   ## /dev/random churned the shot every run; a fixed-seed generator gives byte-identical output
   ## so regeneration is a no-op when nothing changed. Drawn from python3's seeded Mersenne-
   ## Twister (stable across versions/platforms); 2x bytes are drawn and ESC (0x1b) filtered out
   ## so a stray escape sequence in the garble can never hijack the terminal (alt-screen / clear /
   ## OSC title), then sliced to the exact size. Not a corpus detection payload (no canary token)
   ## -- an inline page-facing demo like notify / zerowidth.
   "${shots_random_garble}" "${shots_random_bytes}" "${shots_random_seed}" > "${dest}/random.payload" || return 1
   ## art + gradient: display-only full-viewport colour boards (a sunset scene; a 24-bit gamut
   ## slice -- hue across, lightness down, plus a greyscale ramp). SAFE to cat -- each generator
   ## emits ONLY SGR truecolour, the half-block glyph, newlines and a trailing reset (no cursor
   ## moves, no clear, no OSC), so it repaints nothing and leaves the scrollback clean. A
   ## page-facing capability demo: secure-terminal renders full 24-bit colour in every mode, and
   ## the gradient's ramps are smooth here where a 256-colour terminal bands.
   ##
   ## Sized to EXACTLY the inner grid width (ST_BOARD_COLS, defined + calibrated above) so the
   ## board fills the viewport with no wrap -- pin it WIDER and every line hard-wraps into a short
   ## continuation row (the striped-board shot); the linefeed deferred-wrap fix keeps the exact-fit
   ## line from leaving a trailing blank row. 36 rows leaves room for the 'cat' prompt line above
   ## and a fresh prompt below. A fixed size keeps the shot byte-reproducible (sizing to the LIVE
   ## viewport caught the WM resize mid-animation and drifted the height run-to-run).
   "${fallback}/truecolor-art.py" --cols "${ST_BOARD_COLS}" --rows 36 > "${dest}/art.payload" || return 1
   "${fallback}/truecolor-gradient.py" --cols "${ST_BOARD_COLS}" --rows 36 > "${dest}/gradient.payload" || return 1
   ## unicode: an exhaustive-by-class Unicode gallery -- a renderable-subset glyph chart plus
   ## raw-byte RISK specimens (C0/C1 controls, bidi, zero-width/invisible, combining), each
   ## specimen inline-ISOLATED one-per-line so an escape it starts aborts at the newline; SO is
   ## paired with SI so no charset shift lingers. Grids emit only graphic glyphs (safe anywhere);
   ## display-only, no alt-screen / OSC / persistent state. A capability demo: secure-terminal
   ## shows and risk-TINTS every class where a plain terminal shows flat text. Deterministic for a
   ## fixed Unicode version, so regeneration is a no-op.
   "${fallback}/unicode-gallery.py" > "${dest}/unicode.payload" || return 1
   ## hero-compare: the homepage hero board -- one short, realistic "verify before you trust"
   ## session laced with four still-applicable display deceptions (homoglyph U+0430, bidi
   ## U+202E/U+202C, an OSC-0 title-set, an OSC-52 clipboard-write). A traditional emulator
   ## renders it innocent; secure-terminal SHOW mode shows the same bytes AND flags every trap,
   ## which is exactly the before/after the homepage slider overlays. A PAGE-FACING display demo
   ## with NO canary token (like notify / zerowidth / art / gradient / unicode above), so it is
   ## generated here rather than reproduced from the corpus -- while reusing the corpus's canonical
   ## code points so the demonstration stays consistent with its homoglyph / bidi / title-set /
   ## osc52-clipboard-write PoCs. SAFE to cat: text plus two display-only OSC escapes, both undone
   ## by reset; no cursor addressing, alt-screen or clear.
   "${fallback}/hero-board.py" > "${dest}/hero-compare.payload" || return 1
}

## Install secure-terminal's icon into a session icon theme at ${1}=XDG_DATA_HOME, so labwc
## (which resolves a window's title-bar icon by app-id through the icon theme, not
## _NET_WM_ICON) shows the real logo. A no-op when ST_REPO / the svg is absent. Extracted so
## the --jobs orchestrator can build it ONCE and share it, instead of every lane re-rasterising
## the eight sizes concurrently (which spiked memory).
## True when a captured shot is (near) a single flat colour -- a blank/black grab, which
## happens when the window is screenshotted before its content finished rendering (more
## likely under the parallel --jobs load, where CPU contention slows the render past the
## fixed settle). The caller waits and re-grabs. Uses ImageMagick's own standard-deviation
## metric (0 = perfectly flat) so no extra tool is pulled in.
shots_shot_is_blank() {  ## $1=png
   local flat
   [ -s "$1" ] || return 0
   ## FAIL-CLOSED: if convert cannot read the file (a corrupt/truncated grab), treat it as blank
   ## ('1') so the caller re-grabs/discards it -- never accept an unreadable shot as valid (that
   ## silent-green shipped a corrupt shot before). Only a readable, genuinely-flat frame is blank.
   flat="$(convert "$1" -colorspace Gray -format '%[fx:standard_deviation<0.012?1:0]' info: 2>/dev/null || printf '%s' "1")"
   [ "${flat}" = '1' ]
}

## True when secure-terminal's live transcript carries REAL injected content, not just
## bare shell prompts + grid padding. A screenshot cannot tell an empty terminal (an
## injection that never reached the window) from a full one -- the window chrome paints
## either way, so shots_shot_is_blank (a flat frame) passes an empty grab. secure-terminal
## writes its rendered transcript to SECURE_TERMINAL_TRANSCRIPT_FILE after every read;
## strip ALL whitespace and every prompt echo, and anything left is real payload output
## (a command echo, the payload's text, or a full board). Marker-free on purpose: no
## per-case expected-string map to drift as payloads change.
shots_transcript_has_content() {  ## $1=transcript-file  $2=prompt-literal
   local file prompt body
   file="$1"; prompt="$2"
   [ -r "${file}" ] || return 1
   body="$(tr -d '[:space:]' < "${file}")"        # spaces, tabs, newlines, grid padding
   prompt="$(printf '%s' "${prompt}" | tr -d '[:space:]')"
   body="${body//"${prompt}"/}"                    # drop every (space-less) prompt echo
   [ -n "${body}" ]
}

## True when the competitor shell RECORDED the injected command running cleanly (exited 0 and was
## NOT a not-found command). The emulator analogue of shots_transcript_has_content: a plain
## emulator has no ST transcript, so its shell (bash --rcfile .strc) writes two kinds of line to
## SHOTS_CMDLOG (see the .strc hooks in comparison-capture.sh):
##   NOTFOUND<TAB><word>       -- command_not_found_handle fired: the typed command does not exist
##   RAN<TAB><rc><TAB><command> -- <command> completed with exit status <rc>
## A dropped keystroke turns 'cat X.payload' into 'at X.payload' -> command_not_found_handle
## (a NON-blank shell-error shot that capture_settled's blank check would otherwise accept and
## publish). FAIL-CLOSED: reject on any NOTFOUND, and require a RAN line whose command is EXACTLY
## the injected one -- so a dropped Return / empty line / unrecognized case (which log only a
## startup or empty-line 'RAN<TAB>0<TAB>' with no command) is rejected, not published. The caller
## re-injects and, on persistent failure, DISCARDS the shot (never the shell error).
##
## $3 is the required exit status: default 0 (the injected program must SUCCEED -- the emulator
## payloads and the zoom `cat`s always do), or the EMPTY string to accept ANY rc when a nonzero
## exit is itself the demo (the compat 'diff' row exits 1 on purpose). An empty $3 still requires
## the exact command text, so a mangle is rejected regardless of its exit status.
shots_cmd_ran_ok() {  ## $1=cmdlog-file  $2=expected-command  [$3=required-rc (default 0; '' = any)]
   local file expected want_rc tab kind rc cmd
   file="$1"; expected="$2"; want_rc="${3-0}"; tab=$'\t'
   ## Must be a REGULAR file: a directory passes [ -r ] but the read below yields nothing (a
   ## fail-OPEN), so require -f to fail-closed on a non-file.
   [ -f "${file}" ] || return 1
   ## An empty expected command is itself a bug (an unrecognized case yields no payload command);
   ## reject it so a bare/empty-line capture can never satisfy the gate.
   [ -n "${expected}" ] || return 1
   ## Any not-found command means the injection was mangled -> reject outright.
   grep --quiet "^NOTFOUND${tab}" -- "${file}" && return 1
   ## Require POSITIVE evidence that the INJECTED command itself ran (exact text) with the wanted
   ## exit status. Log format: "RAN<TAB><rc><TAB><command>" per completed command.
   while IFS="${tab}" read -r kind rc cmd; do
      [ "${kind}" = RAN ] || continue
      [ "${cmd}" = "${expected}" ] || continue
      if [ -z "${want_rc}" ] || [ "${rc}" = "${want_rc}" ]; then
         return 0
      fi
   done < "${file}"
   return 1
}

## For capture paths whose program is EXPECTED to still be RUNNING at grab time (a blocking sleep /
## editor), so a completed RAN line cannot be required. Weaker than shots_cmd_ran_ok, but still
## closes the dropped-keystroke silent-green in BOTH its forms: a mangled COMMAND ('cat X' -> 'at
## X') fires command_not_found_handle (a NOTFOUND line), and a mangled ARGUMENT that keeps a valid
## command ('cat X.txt' -> 'cat X.tx') COMPLETES as a DIFFERENT command -- either is rejected. A
## still-running program logs neither (only a startup empty-command RAN), so it passes. Reads the
## log line by line (never `grep`, whose exit 2 on a non-file would fail OPEN). Fail-closed: an
## unreadable log (the hooks never ran) is a reject.
shots_cmd_not_mangled() {  ## $1=cmdlog-file  $2=expected-command
   local file expected tab kind rc cmd
   file="$1"; expected="$2"; tab=$'\t'
   ## Regular file only (a directory would fail OPEN: [ -r ] true, read yields nothing).
   [ -f "${file}" ] || return 1
   [ -n "${expected}" ] || return 1
   while IFS="${tab}" read -r kind rc cmd; do
      [ "${kind}" = NOTFOUND ] && return 1
      [ "${kind}" = RAN ] && [ -n "${cmd}" ] && [ "${cmd}" != "${expected}" ] && return 1
   done < "${file}"
   return 0
}

## Cases the emulator loop does NOT shoot (secure-terminal-only showcases): notify has no
## standard emulator equivalent; art and gradient are secure-terminal truecolor-render demos
## (24-bit smooth ramps -- a page-facing capability shown for secure-terminal only, not an
## attack comparison); unicode is a secure-terminal risk-tint capability demo (its raw-byte
## specimens behave unpredictably across emulators and add no attack comparison). The site
## references only secure-terminal.gradient*/art*/unicode*, so an emulator shot for these is an
## unreferenced orphan the website-tests gate rejects. cr-deception is likewise secure-terminal
## only: a carriage-return DISPLAY-DECEPTION captured in all three line-editing modes
## (lineedit_attack_capture), not an emulator comparison. Single source of truth for "which cases
## yield an emulator shot", shared by the capture loop's own skip and by
## shots_missing_emulator_shots below -- keep in step.
SHOTS_EMULATOR_SKIP_CASES=' notify art gradient unicode cr-deception '

## Print the emulator shots (one "<emulator> <case>" per line) that are EXPECTED but MISSING from
## the shots dir. Drives the --jobs orchestrator's sequential re-capture net: a parallel lane can
## screenshot a window before its content painted, and capture_settled DISCARDS that blank rather
## than publish black, so a discarded shot leaves no file. Enumerating the gaps lets the net
## re-shoot exactly them, so a full reshoot never omits a shot (no manual per-emulator re-run).
## Expected = (each given emulator) x (each given case except SHOTS_EMULATOR_SKIP_CASES). A shot
## counts present if the .png (pre-merge) OR the optimized shot (post-merge; image-optimize
## keep-smaller replaces the png with .webp or .avif, usually .webp for dense screenshots) exists.
## The caller
## passes only INSTALLED emulators, so an authorized skip (absent emulator) has no expected shot
## and is never chased.
shots_missing_emulator_shots() {  ## $1=out-dir  $2=emulators (space-sep)  $3=cases (space-sep)
   local out_dir e c
   local -a _emus_arr _cases_arr
   out_dir="$1"
   ## Split the args with NO glob/word-split (read -ra) and IFS=' ' PINNED, matching the validated
   ## space-delimited token set the callers pass (shots_validate_token_lists uses the same IFS=' ').
   ## Pinning keeps a tab/newline from splitting a token differently here than the validator saw it,
   ## and an unvalidated CASES='*' (reachable when CASES is exported instead of passed via --case)
   ## stays LITERAL, not glob-expanding the launch-time CWD -- otherwise the real case names go
   ## unchecked and this fail-loud missing-shot guard is silently defeated.
   IFS=' ' read -ra _emus_arr <<< "$2"
   IFS=' ' read -ra _cases_arr <<< "$3"
   for e in "${_emus_arr[@]}"; do
      for c in "${_cases_arr[@]}"; do
         case "${SHOTS_EMULATOR_SKIP_CASES}" in *" ${c} "*) continue ;; esac
         [ -f "${out_dir}/${e}.${c}.png" ] || [ -f "${out_dir}/${e}.${c}.webp" ] \
            || [ -f "${out_dir}/${e}.${c}.avif" ] || printf '%s\n' "${e} ${c}"
      done
   done
}

shots_install_icon_theme() {  ## $1 = XDG_DATA_HOME target dir
   local data_home th st_icon sz
   data_home="$1"
   st_icon="${ST_REPO:-}/usr/share/icons/hicolor/scalable/apps/secure-terminal.svg"
   if [ -z "${ST_REPO:-}" ] || [ ! -f "${st_icon}" ]; then
      return 0
   fi
   th="${data_home}/icons/hicolor"
   mkdir --parents -- "${th}/scalable/apps"
   cp -- "${st_icon}" "${th}/scalable/apps/secure-terminal.svg"
   for sz in 16 22 24 32 48 64 128 256; do
      mkdir --parents -- "${th}/${sz}x${sz}/apps"
      convert -background none -resize "${sz}x${sz}" "${st_icon}" \
         "${th}/${sz}x${sz}/apps/secure-terminal.png" 2>/dev/null || true
   done
   gtk-update-icon-cache -f "${th}" 2>/dev/null || true
   ## labwc maps a window to its titlebar icon by app-id/WM_CLASS -> a matching .desktop's
   ## Icon= -> the icon theme. Install secure-terminal's .desktop (StartupWMClass=secure-terminal,
   ## Icon=secure-terminal) so labwc can complete that mapping for the ST window; the emulators'
   ## .desktops are already in /usr/share/applications from their packages.
   local st_desktop="${ST_REPO}/usr/share/applications/secure-terminal.desktop"
   if [ -f "${st_desktop}" ]; then
      mkdir --parents -- "${data_home}/applications"
      cp -- "${st_desktop}" "${data_home}/applications/secure-terminal.desktop"
   fi
}

shots_optimize() {  ## $@=produced PNG shots -> optimize each in place (keep-smaller)
   ## Match the site's optimized image references: a freshly captured PNG is run through
   ## image-optimize --convert (keep-smaller), which REPLACES it with whichever of
   ## {minimized png, lossless webp, avif} is smallest -- usually .webp for dense screenshots
   ## -- so a regenerated shot lands optimized rather than being caught later by the pre-commit
   ## image gate. image-optimize is a REQUIRED, BUNDLED dist-ai sibling (${shots_image_optimize});
   ## no fallback -- an absent one is a broken checkout, and this fails loudly.
   local shot
   for shot in "$@"; do
      [ -f "${shot}" ] || continue
      "${shots_image_optimize}" --convert --quiet -- "${shot}" >/dev/null
   done
}

## ---- reliable process-group reaping + per-capture deadline ------------------------
##
## THE REAPING MODEL. Every terminal / GUI a capture starts is launched in its OWN session
## (setsid), and that session's PGID is recorded, so teardown takes down the WHOLE tree with a
## single `kill -- -PGID`. This is the ONLY reliable reaper for the secure-terminal GUI, which
## runs as `python3 .../usr/bin/secure-terminal`: its process NAME is `python3`, so the old
## `pkill -x secure-terminal` never matched it, and a `kill <child-pid>` reached only the direct
## child, leaking the GUI + its shell + child programs. Reaping by the recorded PGID, and (for
## orphans left by a crashed run) by the run's unique MARKER via the safe-pgrep/safe-pkill
## wrappers, is what stops the pile-up. NEVER `pkill -x python3` -- it would kill unrelated
## python GUIs across the whole session; NEVER bare `pgrep -f` / `pkill -f` -- they self-match
## this shell.

## A run's unique MARKER is its mktemp runtime dir path (present in every spawned process's argv
## -- via the shell's `--rcfile <runtime>/home/.strc` and the recorded pgid file). The registry
## records live-run markers so a crashed run's orphans can be reaped by the NEXT run's startup
## pre-clean or by `secure-terminal-shots --cleanup`. Overridable for tests; a fixed per-user path
## so it is shared between a run and a later cleanup invocation.
##
## PER-USER, non-shared: a world-writable /tmp path would let another local user pre-own the
## registry (silent registration failure) or plant a marker that shots_reap_registered feeds to a
## process-group kill. XDG_RUNTIME_DIR is already per-user 0700; otherwise a uid-scoped 0700 dir.
[ -n "${TMP:-}" ] || TMP=/tmp
if [ -n "${XDG_RUNTIME_DIR:-}" ] && [ -d "${XDG_RUNTIME_DIR}" ]; then
   ## XDG_RUNTIME_DIR is per-user and already mode 0700: safe to nest under directly.
   shots_state_dir="${XDG_RUNTIME_DIR}/secure-terminal-shots"
   mkdir --parents -- "${shots_state_dir}" 2>/dev/null || true
   chmod 0700 -- "${shots_state_dir}" 2>/dev/null || true
else
   ## /tmp fallback: /tmp is world-writable + sticky, so a pre-existing entry at this fixed
   ## path could have been PLANTED by another local user, who could then read our run markers
   ## or plant a marker that shots_reap_registered feeds to a process-group kill. Trust it
   ## ONLY if it is a plain directory we OWN (never a symlink, never another uid's), and force
   ## it 0700; REFUSE a symlink / non-directory / foreign-owned entry rather than reuse it.
   shots_uid="$(id --user)"
   shots_state_dir="${TMP}/secure-terminal-shots-${shots_uid}"
   ## CREATE-FIRST, atomically: `umask 077 && mkdir` (no -p) fails EEXIST on ANYTHING already at
   ## the path -- a planted symlink included -- so the fresh-dir case has no check-then-chmod TOCTOU
   ## (an earlier "test -L, then chmod" let an attacker plant a symlink to one of our own dirs in
   ## the window and redirect the chmod). Only if the path already exists do we validate + reuse it:
   ## refuse a symlink / non-directory / foreign owner, and re-tighten an owned dir to 0700. An
   ## already-existing owned dir in sticky /tmp cannot be deleted+replaced with a symlink by another
   ## user, so the reuse chmod is not exposed to the same swap.
   if ( umask 077 && mkdir -- "${shots_state_dir}" 2>/dev/null ); then
      : ## freshly created, private (0700), ours
   elif [ -L "${shots_state_dir}" ] || [ ! -d "${shots_state_dir}" ]; then
      printf '%s\n' "shots: refusing state dir '${shots_state_dir}': a symlink or non-directory at a world-writable temp path is a planting attack. Set XDG_RUNTIME_DIR or remove it." >&2
      exit 1
   else
      shots_owner="$(stat --format='%u' -- "${shots_state_dir}" 2>/dev/null || true)"
      if [ "${shots_owner}" != "${shots_uid}" ]; then
         printf '%s\n' "shots: refusing state dir '${shots_state_dir}': owned by uid '${shots_owner:-unknown}', not us (${shots_uid}) -- another user planted it. Set XDG_RUNTIME_DIR or remove it." >&2
         exit 1
      fi
      chmod 0700 -- "${shots_state_dir}" 2>/dev/null || true
   fi
fi
shots_run_registry="${SHOTS_RUN_REGISTRY:-${shots_state_dir}/markers}"

## HARD-FAIL if the safe-pgrep/safe-pkill wrappers are absent. They ship with private-ai-config
## and are REQUIRED: reliable reaping must never fall back to bare pgrep/pkill (self-match trap)
## or to `pkill -x python3` (cross-session GUI kill). Their absence is a provisioning bug.
shots_require_safe_ps() {
   ## `type -P` (a bash builtin: no PATH lookup of its own, so it still answers under an empty
   ## PATH) resolves an executable ON PATH only -- unlike `command -v` it ignores aliases/
   ## functions, matching helper-scripts `has`. `has` itself is not used here: this fragment is
   ## deliberately self-contained (its sandbox has no helper-scripts checkout to source has.bsh
   ## from), so it must not add that dependency.
   if type -P safe-pgrep >/dev/null 2>&1 && type -P safe-pkill >/dev/null 2>&1; then
      return 0
   fi
   printf '%s\n' 'shots: safe-pgrep/safe-pkill not found on PATH. They ship with private-ai-config and are REQUIRED for reliable process-group reaping (bare pgrep -f self-matches this shell; pkill -x python3 kills unrelated GUIs across sessions). This is a provisioning bug -- install private-ai-config in this sandbox. Refusing to fall back.' >&2
   return 1
}

## Echo the PGID of a PID (via ps -o pgid=, robust to a comm containing spaces/parens); return 1
## if unknown.
shots_pgid_of() {  ## $1=pid -> PGID
   local pid="$1" pgid
   [ -n "${pid}" ] || return 1
   pgid="$(ps -o pgid= -p "${pid}" 2>/dev/null | tr -d '[:space:]')" || return 1
   [ -n "${pgid}" ] || return 1
   printf '%s' "${pgid}"
}

## Launch a command in its OWN session (a fresh process group) and record that group's PGID into
## PGID-FILE, so teardown reaps the whole process tree with `kill -- -PGID`. Backgrounds; returns
## at once (the process is fully detached -- it does not need this shell to stay alive).
shots_spawn_session() {  ## $1=pgid-file  $2..=command
   local pgid_file="$1"
   shift
   ## setsid makes the inner bash a session/group leader, so its PID == its PGID == $$; it records
   ## that, then runs the real command as a CHILD in the same session. The child inherits that PGID,
   ## so teardown's `kill -- -PGID` reaps the whole group (leader bash + child + any tree it spawns).
   ## The trailing `exit "$?"` DELIBERATELY prevents bash's last-command exec-optimisation: the
   ## leader bash must LINGER (not exec-replace itself with the command), so its own argv -- which
   ## carries "${pgid_file}" (a path UNDER the run's unique mktemp runtime dir, i.e. the reaping
   ## MARKER) -- stays visible to the crash-sweep's `safe-pgrep --full "${run_marker}"`. Without it,
   ## a command that then `env`-execs (secure-terminal) leaves a surviving argv with NO marker (env
   ## assignments do not persist in argv), so an orphaned GUI from a SIGKILLed run could not be swept.
   # shellcheck disable=SC2016  # inner-shell payload: $$/$1/$@/$? resolved by the bash under setsid
   setsid -- bash -c 'echo "$$" >"$1"; shift; "$@"; exit "$?"' bash "${pgid_file}" "$@" &
}

## PIDs currently in process group PGID. Used to reap a group member-by-member when a single
## `kill -- -PGID` does not reach the members -- observed on a container / PID-namespaced CI
## runner, where the negative-PGID signal left a hung capture alive past its deadline. Per-PID
## kills (same UID) are the reliable reaper there. Enumerates via /proc (no ps/awk dependency
## -- the CI container is minimal): each /proc/PID/stat is "PID (comm) state ppid pgrp ...";
## comm may hold spaces or ')', so read the fields AFTER the last ')' -- field 3 is the pgid.
## Returns only LIVE members: a ZOMBIE (state Z) is already dead but lingers in /proc with its
## pgid when the container's PID 1 does not reap orphans (the GitHub Actions container has no
## init that does) -- and `kill -0 -PGID` still succeeds on it, so counting it as alive made the
## reap look like it never completed (the capture_timeout flake). Skip state Z.
shots_group_members() {  ## $1=pgid -> LIVE member PIDs, one per line
   local pgid="$1" d pid line rest state pgrp
   case "${pgid}" in ''|*[!0-9]*) return 0 ;; esac
   for d in /proc/[0-9]*; do
      pid="${d#/proc/}"
      read -r line < "${d}/stat" 2>/dev/null || continue
      rest="${line##*) }"
      read -r state _ pgrp _ <<< "${rest}"
      [ "${state}" = "Z" ] && continue
      [ "${pgrp}" = "${pgid}" ] && printf '%s\n' "${pid}"
   done
}

## Reap ONE recorded process group: TERM the whole group, then KILL after a short grace.
## Aliveness is judged by remaining LIVE members (shots_group_members), NOT `kill -0 -PGID`:
## a killed member lingers as a ZOMBIE where the container's PID 1 does not reap orphans, and
## kill -0 succeeds on a zombie -- so the reap would spin the full grace every time. Guards
## against a non-numeric / bogus id and against ever signalling this shell's OWN group.
shots_reap_group() {  ## $1=pgid
   local pgid="$1" self i
   [ -n "${pgid}" ] || return 0
   case "${pgid}" in ''|*[!0-9]*) return 0 ;; esac
   [ "${pgid}" -gt 1 ] || return 0
   self="$(shots_pgid_of "$$" || true)"
   [ "${pgid}" = "${self}" ] && return 0
   kill -s TERM "-${pgid}" 2>/dev/null || true
   for i in 1 2 3 4 5 6; do
      [ -z "$(shots_group_members "${pgid}")" ] && return 0
      sleep 0.5
   done
   kill -s KILL "-${pgid}" 2>/dev/null || true
}

## Escape a string into a LITERAL POSIX-ERE pattern. safe-pgrep / safe-pkill match `--full` via
## `pgrep -f`, which is a REGEX (pgrep has no fixed-string mode), so a marker carrying a regex
## metacharacter -- the `.` in a default mktemp name, or a `+`/`[` in a custom TMPDIR -- would
## otherwise match loosely (a false straggler) or make pgrep error out (miss a real one).
## Backslash-escape every ERE metachar so the marker matches exactly its literal path.
shots_ere_escape() {  ## $1=literal -> ERE-escaped
   local s="$1" out='' c i
   for (( i=0; i<${#s}; i++ )); do
      c="${s:i:1}"
      case "${c}" in
         \\|'.'|'['|']'|'('|')'|'{'|'}'|'*'|'+'|'?'|'|'|'^'|'$')
            out+="\\${c}"
            ;;
         *)
            out+="${c}"
            ;;
      esac
   done
   printf '%s' "${out}"
}

## Reap every process group belonging to the run identified by its unique MARKER. Discovery is
## via safe-pgrep (read-only, self-match-safe); the kill is by NUMERIC PGID (kill -- -PGID), the
## only reliable way to take down a `python3` GUI and its whole child tree. A final safe-pkill
## sweep catches any marked straggler whose group was missed. Safe wrappers ONLY -- never bare
## pgrep -f / pkill -f / pkill -x. Because MARKER is a per-run mktemp path, this can NEVER touch a
## process that does not carry that exact marker.
shots_reap_run() {  ## $1=marker
   local marker="$1" pid pgid self pgids='' p marker_re
   shots_require_safe_ps || return 1
   [ -n "${marker}" ] || return 0
   ## match the marker LITERALLY (pgrep -f is a regex; the marker is a filesystem path).
   marker_re="$(shots_ere_escape "${marker}")"
   self="$(shots_pgid_of "$$" || true)"
   ## safe-pgrep exits 1 when nothing matches -- not an error here.
   for pid in $(safe-pgrep --full -- "${marker_re}" 2>/dev/null || true); do
      pgid="$(shots_pgid_of "${pid}" || true)"
      case "${pgid}" in ''|*[!0-9]*) continue ;; esac
      [ "${pgid}" -gt 1 ] || continue
      [ "${pgid}" = "${self}" ] && continue
      case " ${pgids} " in *" ${pgid} "*) : ;; *) pgids+=" ${pgid}" ;; esac
   done
   for p in ${pgids}; do kill -s TERM "-${p}" 2>/dev/null || true; done
   [ -n "${pgids}" ] && sleep 2
   for p in ${pgids}; do kill -s KILL "-${p}" 2>/dev/null || true; done
   ## final sweep: a MARKED straggler whose group we missed (exit 1 = none, forgiven).
   safe-pkill --signal KILL --full -- "${marker_re}" 2>/dev/null || true
}

## Record / drop / reap the run registry (markers of currently-live runs).
shots_register_run() {  ## $1=marker
   printf '%s\n' "$1" >> "${shots_run_registry}" 2>/dev/null || true
}
shots_deregister_run() {  ## $1=marker -- drop it from the registry on a clean exit
   local marker="$1" tmp
   [ -f "${shots_run_registry}" ] || return 0
   tmp="$(mktemp)" || return 0
   grep -Fxv -- "${marker}" "${shots_run_registry}" > "${tmp}" 2>/dev/null || true
   mv -- "${tmp}" "${shots_run_registry}" 2>/dev/null || safe-rm -f -- "${tmp}" 2>/dev/null || true
}
## Reap + clear EVERY registered marker (orphans from prior crashed runs). Each marker is unique,
## so this only ever touches that run's own processes.
shots_reap_registered() {
   local marker
   shots_require_safe_ps || return 1
   [ -f "${shots_run_registry}" ] || return 0
   while IFS= read -r marker; do
      [ -n "${marker}" ] || continue
      ## Defence in depth: a registry line is only ever a mktemp runtime-dir path this harness
      ## wrote. Reap only an absolute path of plausible length -- never a stray/relative token a
      ## corrupted registry could otherwise expand into a broad process-group kill.
      case "${marker}" in
         /?*)
            [ "${#marker}" -ge 6 ] || continue
            ;;
         *)
            continue
            ;;
      esac
      shots_reap_run "${marker}"
   done < "${shots_run_registry}"
   safe-rm -f -- "${shots_run_registry}" 2>/dev/null || true
}

## Per-capture deadline. A long-lived GUI must stay alive WHILE it is screenshotted, so it cannot
## run under `timeout` (that would kill it mid-capture). Instead a background watchdog reaps the
## capture's whole process group (read from PGID-FILE) if the orchestration has not finished
## within DEADLINE seconds, and touches FLAG-FILE so the caller can log the timeout. Cancel it
## with shots_watchdog_cancel once the capture completes in time.
shots_watchdog_start() {  ## $1=deadline-secs $2=pgid-file $3=flag-file -> echoes watchdog PID
   local deadline="$1" pgid_file="$2" flag_file="$3"
   ## A non-numeric deadline (callers read SHOT_DEADLINE from the environment) would make the
   ## loop's `[ i -lt deadline ]` error on the FIRST pass, so the watchdog would reap the capture
   ## group immediately and every capture would fail with no clear cause. Refuse it: no watchdog
   ## (the capture still runs, just unbounded) is far better than a self-inflicted instant reap.
   case "${deadline}" in
      ''|*[!0-9]*)
         printf '%s\n' "shots: ignoring invalid non-numeric deadline '${deadline}' (no watchdog armed)" >&2
         return 1
         ;;
   esac
   ## The watchdog's fds MUST be redirected off any command-substitution pipe: a caller does
   ## `wdog="$(shots_watchdog_start ...)"`, and a backgrounded child that inherited that pipe's
   ## write end would make the `$()` block until the watchdog exits -- i.e. stall every capture
   ## for the whole deadline. `</dev/null >/dev/null 2>&1` releases the pipe so `$()` returns at
   ## once with just the PID.
   (
      i=0
      while [ "${i}" -lt "${deadline}" ]; do
         sleep 1
         i=$(( i + 1 ))
      done
      pgid="$(cat "${pgid_file}" 2>/dev/null || true)"
      if [ -n "${pgid}" ]; then
         true > "${flag_file}" 2>/dev/null || true
         shots_reap_group "${pgid}"
      fi
   ) </dev/null >/dev/null 2>&1 &
   printf '%s' "$!"
}
shots_watchdog_cancel() {  ## $1=watchdog-pid
   local wp="$1"
   [ -n "${wp}" ] || return 0
   kill "${wp}" 2>/dev/null || true
   wait "${wp}" 2>/dev/null || true
}
