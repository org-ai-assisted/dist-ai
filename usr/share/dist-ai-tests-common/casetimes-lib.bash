#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: no-strict -- sourced library; a top-level strict-mode block would leak
## 'set -o errexit'/'nounset' into the sourcing shell (the orchestrator or a test).
## style-ok: R-003  -- 3-space indent to match the dist-ai-tests-common siblings.

## Roll-up of the per-case timing sinks that suites on dist-ai-tests-common/harness.bash
## write (one file 'dist-ai-tests-all.<suite>.casetimes' per suite, TAB rows
## '<microseconds>\t<case>'). Separated from dist-ai-tests-all so the roll-up is
## source-able and unit-testable; the orchestrator is not source-able (no main guard),
## so it sources and calls this.

## casetimes_slowest <log_dir> <limit>: print the <limit> slowest cases across every
## .casetimes sink in <log_dir>, slowest first, one per line:
##     '<ms>ms  <suite> :: <case>'
## No sink files -> print nothing, return 0. Parse-free by design: concat the fixed
## 2-field TAB schema, 'sort -rn' on the microsecond key, and a counting cap that is a
## while-loop break (NEVER 'head' -- closing the pipe early would SIGPIPE the sorter
## under the caller's pipefail, R-161). nullglob is avoided (it would leak into the
## sourcing shell); an unmatched glob is filtered by an existence test instead. The us
## field is validated NUMERIC (not merely non-empty) before the arithmetic: TAB is
## IFS-whitespace, so 'read' folds a truncated '\t<label>' row's leading tab and would
## otherwise read the label into us -> a non-number in '$(( ))' trips the caller's
## nounset. A non-numeric key row is skipped at both the harvest and the emit.
casetimes_slowest() {
   local log_dir="${1:-}" limit="${2:-20}"
   local tab shown us label base row_us row_name f ms
   tab=$'\t'

   local files=()
   for f in "${log_dir}"/dist-ai-tests-all.*.casetimes; do
      ## Harvest only a REAL, readable, non-symlink regular file:
      ##   -f    : a FIFO/device sink would block the harvest 'read' forever (and it filters
      ##           the unmatched glob);
      ##   ! -L  : -f alone FOLLOWS a symlink, and a symlink to a blocking type-regular
      ##           pseudo-file (e.g. /proc/kmsg) would then still hang the read;
      ##   -r    : an unreadable sink fails 'done < "${f}"' and, under the orchestrator's
      ##           inherited errexit, aborts the harvest -- silently dropping every later
      ##           suite's timing while the function still returns 0.
      [ -f "${f}" ] && [ ! -L "${f}" ] && [ -r "${f}" ] && files+=( "${f}" )
   done
   [ "${#files[@]}" -gt 0 ] || return 0

   shown=0
   ## limit must be a plain non-negative integer; non-numeric/empty == show nothing -- and catch it
   ## HERE so a bad value never reaches '[' (which would error to stderr, and '|| return 0' would
   ## mask that exit 2 as a benign success). LC_ALL=C (orchestrator-set) keeps [!0-9] ASCII.
   case "${limit}" in
      ''|*[!0-9]*)
         return 0
         ;;
   esac
   ## An all-digit value LONGER than 18 chars overflows bash's signed-64-bit arithmetic, so the
   ## '[' below evaluates a wrapped (possibly negative) number -- defeating the "a bad value never
   ## reaches '['" invariant above. A real case limit is tiny (at most the suite's case count), so a
   ## >18-digit value is nonsense: treat it as show-nothing, keeping the guard's promise intact.
   [ "${#limit}" -le 18 ] || return 0
   ## limit 0 == nothing too: the per-row cap below is a break tested AFTER the print, so without
   ## this a 0 limit would still emit the first row.
   [ "${limit}" -ge 1 ] || return 0
   while IFS="${tab}" read -r us label; do
      case "${us}" in
         ''|*[!0-9]*)
            continue
            ;;
      esac
      ## 10#: force base-10 so a leading-zero key (e.g. a hand-corrupted '0900000' row) is
      ## NOT parsed as octal -- bash '$(( 08 ))' errors "value too great for base", and that
      ## error, swallowed inside this pipeline, would drop every row after it. 'sort -rn'
      ## already ranks the key as decimal, so base-10 here keeps the two interpretations aligned.
      ms=$(( 10#${us} / 1000 ))
      printf '%s\n' "${ms}ms  ${label}"
      shown=$(( shown + 1 ))
      [ "${shown}" -ge "${limit}" ] && break
   done < <(
      for f in "${files[@]}"; do
         base="${f##*/}"
         base="${base#dist-ai-tests-all.}"
         base="${base%.casetimes}"
         while IFS="${tab}" read -r row_us row_name; do
            case "${row_us}" in
               ''|*[!0-9]*)
                  continue
                  ;;
            esac
            printf '%s\n' "${row_us}${tab}${base} :: ${row_name}"
         done < "${f}"
      done | sort -rn
   )
   ## The while-loop's last evaluated command is the '[ shown -ge limit ]' test, which is
   ## FALSE whenever fewer rows than the limit exist; without this explicit return the
   ## function would propagate that 1 and fail a 'set -e' caller on a perfectly good run.
   return 0
}
