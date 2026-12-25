#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""Standalone R-230 check: a shell file should parse its command line in ONE
place per scope (dist_ai.rules.shell.MultipleArgParsers). Two modes, driving the
SHIPPED detector (arg_parser_loops_by_scope) -- never a copy, so the probe and
the gate cannot drift:

  multi_arg_parser_probe.py            -- run the built-in fixture assertions (the
                                          basic unit test); PASS/FAIL per case,
                                          non-zero exit on any failure.
  multi_arg_parser_probe.py PATH...    -- SWEEP: walk each PATH (a file, or a
                                          directory recursively) and report every
                                          shell file with 2+ arg-parse loops in
                                          one scope, 'file:line' per extra parser.
                                          Non-zero exit if any are found.

The sweep reports STRUCTURAL hits only -- it does NOT honor a '## style-ok:'
waiver (that is the gate's job: 'dist-ai-style --detect FILE'). When auditing the
tree for the pattern, seeing the waived hits too is the point."""

import os
import sys

_LIB = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.realpath(__file__)))),
    "lib", "python3", "dist-packages")
if os.path.isdir(_LIB) and _LIB not in sys.path:
    sys.path.insert(0, _LIB)

from dist_ai import bash_ast  # noqa: E402
from dist_ai import context  # noqa: E402
from dist_ai import engine  # noqa: E402
from dist_ai.rules import shell  # noqa: E402


def _finding_count(source):
    """Number of R-230 findings for SOURCE -- one per EXTRA parser (a scope with
    N arg-parse loops contributes N-1), summed over scopes. Mirrors the rule's
    detect(), from the same shipped grouping. parse_normalized (NOT raw parse) to
    drive the IDENTICAL tree FileContext.tree gives the gate -- else a 'shift'
    after a comment ending in '\\' (which shfmt treats as a line continuation but
    bash does not) is swallowed only here, and the probe silently drifts."""
    tree = bash_ast.parse_normalized(source)
    if tree is None:
        return 0
    return sum(max(0, len(loops) - 1)
               for loops in shell.arg_parser_loops_by_scope(tree).values())


def _offender_lines(source):
    """Sorted 1-based line numbers of each EXTRA parser in SOURCE (the loops
    detect() would flag), for the sweep's 'file:line' report. parse_normalized
    (NOT raw parse), same as _finding_count, so the sweep sees the gate's tree."""
    tree = bash_ast.parse_normalized(source)
    if tree is None:
        return []
    line_map = bash_ast.LineMap(source)
    lines = []
    for loops in shell.arg_parser_loops_by_scope(tree).values():
        for loop in loops[1:]:
            offset = (loop.get("Pos") or {}).get("Offset") or 0
            lines.append(line_map.linecol(offset)[0])
    return sorted(lines)


## ----------------------------------------------------------------------------
## Mode 1: fixture unit assertions (the basic test; run with no path arguments).

_failures = 0


def _check(name, source, expected):
    global _failures
    got = _finding_count(source)
    if got == expected:
        print("PASS: %s (findings=%d)" % (name, got))
    else:
        print("FAIL: %s -- got %d findings, want %d" % (name, got, expected))
        _failures += 1


def _run_fixtures():
    ## FLAGGED: a '$@' pre-scan bolted ahead of the real '$#' drain parser, both
    ## at top level -- the textbook precedence anti-pattern (one extra parser).
    _check("for-prescan then while-drain (top level)", r'''#!/bin/bash
for arg in "$@"; do
  case "${arg}" in
    --force) force=1 ;;
  esac
done
while [ "$#" -gt 0 ]; do
  case "$1" in
    --out) out="$2"; shift ;;
    *) break ;;
  esac
  shift
done
''', 1)

    ## FLAGGED: two '$@' scans at top level (st-xclip shape).
    _check("two for-scans (top level)", r'''#!/bin/bash
for arg in "$@"; do
  case "${arg}" in -o|--out) mode=out ;; esac
done
for arg in "$@"; do
  case "${arg}" in --*) : ;; *) files+=("${arg}") ;; esac
done
''', 1)

    ## SPARED: a single drain parser -- the norm.
    _check("single while-drain", r'''#!/bin/bash
while [ "$#" -gt 0 ]; do
  case "$1" in
    --out) out="$2"; shift ;;
    *) break ;;
  esac
  shift
done
''', 0)

    ## SPARED: a dispatcher whose subcommands each parse their OWN args in their
    ## OWN function -- one parser per scope, the legitimate pattern R-230 must not
    ## flag (claude-rc-session shape).
    _check("per-subcommand parsers (separate functions)", r'''#!/bin/bash
cmd_start() {
  while [ "$#" -gt 0 ]; do
    case "$1" in --now) now=1; shift ;; *) break ;; esac
    shift
  done
}
cmd_stop() {
  while [ "$#" -gt 0 ]; do
    case "$1" in --force) force=1; shift ;; *) break ;; esac
    shift
  done
}
case "${1:-}" in start) cmd_start "$@" ;; stop) cmd_stop "$@" ;; esac
''', 0)

    ## SPARED: a plain argv iteration (no option case) is not a parser.
    _check("plain argv iteration", r'''#!/bin/bash
for file in "$@"; do
  process "${file}"
done
while [ "$#" -gt 0 ]; do
  case "$1" in --flag) f=1; shift ;; *) break ;; esac
  shift
done
''', 0)

    ## SPARED: a value switch on a '$@' loop ('*.txt') is not option parsing.
    _check("value switch, not options", r'''#!/bin/bash
for file in "$@"; do
  case "${file}" in *.txt) texts+=("${file}") ;; *) other+=("${file}") ;; esac
done
for file in "$@"; do
  case "${file}" in *.md) docs+=("${file}") ;; esac
done
''', 0)

    ## SPARED: a '$#' test WITHOUT a shift is not the drain-parser spelling (so an
    ## option case beside a one-shot '$#' guard does not pair with the for-scan).
    _check("while-$# without shift", r'''#!/bin/bash
for arg in "$@"; do
  case "${arg}" in --force) force=1 ;; esac
done
if [ "$#" -gt 0 ]; then
  while [ "$#" -gt 0 ]; do
    printf '%s\n' "$1"
    break
  done
fi
''', 0)

    ## --- regression canaries for the agy review fixes (each FAILS on old code) ---

    ## F1: option arms spelled as SINGLE-QUOTED literals ('--force' / '--out')
    ## must still read as option parsers, so a prescan+drain over the same argv is
    ## one extra parser. word_lit declined every quoted pattern (count 0); the fix
    ## resolves them via word_string.
    _check("quoted option patterns (both parsers)", r'''#!/bin/bash
for arg in "$@"; do
  case "${arg}" in
    '--force') force=1 ;;
  esac
done
while [ "$#" -gt 0 ]; do
  case "$1" in
    '--out') out="$2"; shift ;;
    *) break ;;
  esac
  shift
done
''', 1)

    ## F3: a '$@' that only feeds a command substitution ('for x in $(f "$@")')
    ## is NOT the loop scanning argv, so this is a SINGLE parser (the while drain),
    ## not two. Old word_param_names walked into the CmdSubst and false-flagged it.
    _check("argv only inside command substitution", r'''#!/bin/bash
for item in $(filter_items "$@"); do
  case "${item}" in --flag) f=1 ;; esac
done
while [ "$#" -gt 0 ]; do
  case "$1" in --out) out="$2"; shift ;; *) break ;; esac
  shift
done
''', 0)

    ## F5: an inner drain loop inside a '--files)' arm consumes variadic values as
    ## part of the SAME single pass -- one parser, not two. Old code counted the
    ## nested while separately.
    _check("nested variadic drain is one parser", r'''#!/bin/bash
while [ "$#" -gt 0 ]; do
  case "$1" in
    --files)
      shift
      while [ "$#" -gt 0 ]; do
        case "$1" in
          --) shift; break ;;
          -*) break ;;
          *) files+=("$1"); shift ;;
        esac
      done
      ;;
    --out) out="$2"; shift 2 ;;
    *) break ;;
  esac
done
''', 0)

    ## F6: 'until' loops are OUT by design (shfmt encodes until as a WhileClause
    ## with Until=true). Old code iterated every WhileClause and flagged them.
    _check("until loops are out of scope", r'''#!/bin/bash
until [ "$#" -eq 0 ]; do
  case "$1" in --a) a=1 ;; esac
  shift
done
until [ "$#" -eq 0 ]; do
  case "$1" in --b) b=1 ;; esac
  shift
done
''', 0)

    ## F7: a 'shift' after a comment ending in '\' is real (bash does not continue
    ## a comment); parse_normalized restores it so the while is a drain parser, and
    ## the prescan+drain is one extra parser. Raw parse swallowed the shift (count
    ## 0), the exact probe-vs-gate drift this guards.
    _check("comment-trailing-backslash before shift", r'''#!/bin/bash
for arg in "$@"; do
  case "${arg}" in --force) force=1 ;; esac
done
while [ "$#" -gt 0 ]; do
  case "$1" in --out) out="$2" ;; *) break ;; esac
  true # note \
  shift
done
''', 1)

    ## --- regression canaries for the post-merge review (fix-forward) ---

    ## A 'for arg in "$@"; do ...; shift; done' collecting variadic values inside a
    ## '--files)' arm advances the SAME '$@' the outer drain re-tests -- it is one
    ## pass, not a second parser. A while-in-while refinement wrongly kept this for
    ## (false positive); the containment model drops any loop nested in another.
    _check("nested variadic for collects, one parser", r'''#!/bin/bash
while [ "$#" -gt 0 ]; do
  case "$1" in
    --files)
      shift
      for arg in "$@"; do
        case "$arg" in
          --) shift; break ;;
          -*) break ;;
          *) files+=("$arg"); shift ;;
        esac
      done
      ;;
    --out) out="$2"; shift 2 ;;
    *) break ;;
  esac
done
''', 0)

    ## An outer loop whose only option case lives in a NESTED loop (the body walk
    ## borrows it) is one parser, not two: the nested loop is contained, so it
    ## collapses into the outer. Old while-in-while code kept both (false positive).
    _check("outer loop borrowing a nested case, one parser", r'''#!/bin/bash
for spec in "$@"; do
  IFS=, read -r -a args <<< "${spec}"
  set -- "${args[@]}"
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --force) force=1; shift ;;
      *) shift ;;
    esac
  done
done
''', 0)

    ## A bare '-' case arm is the POSIX stdin operand, not an option, so a plain
    ## 'for file in "$@"; do case "$file" in -) ...' is a file loop, not a second
    ## parser. word_string resolves '-' to "-", so the arm must be excluded by the
    ## 'lit != "-"' carve-out (else a phantom second parser).
    _check("bare-dash stdin operand is not an option", r'''#!/bin/bash
while [ "$#" -gt 0 ]; do
  case "$1" in --opt) opt=1; shift ;; *) break ;; esac
  shift
done
for file in "$@"; do
  case "$file" in -) cat ;; esac
done
''', 0)

    ## A bash 'select' menu (ForClause with Select=true) reads a choice from stdin,
    ## it does not parse argv, so it is NOT a second parser beside the while drain.
    _check("select menu is not an arg parser", r'''#!/bin/bash
while [ "$#" -gt 0 ]; do
  case "$1" in --out) out="$2"; shift ;; *) break ;; esac
  shift
done
select choice in "$@"; do
  case "${choice}" in
    --cancel) break ;;
    *) run "${choice}" ;;
  esac
done
''', 0)

    ## ACCEPTED scope limit (documented, atypical -- a false negative, not a gate
    ## failure): an inline-subcommand parser nested in a dispatcher's case arm
    ## collapses into the outer drain. Flagging it would need bash-shift-flow
    ## analysis the rule deliberately omits; a real case uses a waiver or a
    ## per-subcommand function (the spared pattern). Locked at 0 so a future review
    ## round does not re-file it as a bug.
    _check("ACCEPTED: inline subcommand parser collapses", r'''#!/bin/bash
while [ "$#" -gt 0 ]; do
  case "$1" in
    --verbose) verbose=1; shift ;;
    deploy)
      shift
      while [ "$#" -gt 0 ]; do
        case "$1" in --env) env="$2"; shift 2 ;; *) break ;; esac
      done
      break
      ;;
    *) break ;;
  esac
done
''', 0)


## ----------------------------------------------------------------------------
## Mode 2: sweep the given paths and report structural offenders.

def _run_sweep(paths):
    offenders = 0
    ungateable = 0
    scanned = 0
    for path in bash_ast.walk_files(paths):
        ## Read through FileContext.from_disk -- the gate's own reader -- so the
        ## sweep sees EXACTLY the bytes the gate gates: it skips a symlink / a
        ## non-regular file (a FIFO is never opened here, so it can never block).
        ## from_disk reads the raw bytes but does NOT decode: classification below
        ## (ctx.is_shell) reads only line 1, so a large non-shell blob is skipped
        ## without the whole-file decode that spiked RAM / OOMed the sweep.
        ctx = context.FileContext.from_disk(path)
        if ctx is None:
            ## symlink / non-regular (FIFO) / unreadable. Only an unreadable
            ## REGULAR file is a problem worth flagging; a symlink or FIFO is
            ## simply not shell source, skip it silently.
            if os.path.isfile(path) and not os.path.islink(path):
                print("SKIP (unreadable): %s" % path)
            continue
        ## Classify BEFORE any report (via extension or line-1 shebang, incl. a
        ## shebang in non-UTF-8 bytes): a non-shell file -- a binary/image with no
        ## shell extension and no shebang -- is skipped silently, so the sweep
        ## never spams a tree of blobs with bogus skips.
        if not ctx.is_shell:
            continue
        source = ctx.source
        if source is None:
            ## source is None for TWO distinct reasons -- never conflate them: a
            ## conflation mislabels an OVERSIZED file 'not valid UTF-8' AND, worse,
            ## silently PASSES it (a multi-MB-padded shell file slips R-230).
            over = engine.oversized_finding(ctx)
            if over is not None:
                ## Too large to decode: the structural parse cannot run, so the
                ## gate FAILs it loudly. Mirror that here via the gate's OWN helper
                ## (never a copied predicate, so probe and gate cannot drift).
                print("%s:%d: %s" % (path, over.line, over.message))
                ungateable += 1
            elif ctx.is_oversized:
                ## Oversized but binary / linguist-vendored: data, exempt in the
                ## gate too (oversized_finding returns None) -- skip, do not fail.
                print("SKIP (oversized, binary/vendored): %s" % path)
            else:
                ## Not valid UTF-8: the structural parse cannot run (the gate's
                ## non-ASCII byte floor owns it), so report rather than drop.
                print("SKIP (not valid UTF-8): %s" % path)
            continue
        scanned += 1
        try:
            lines = _offender_lines(source)
        except bash_ast.BashParseError:
            ## A shell file shfmt cannot parse: report, never a silent skip (the
            ## gate's 'bash -n' is the authority on the syntax error itself).
            print("SKIP (unparseable): %s" % path)
            continue
        for line in lines:
            print("%s:%d: R-230 extra argument-parsing loop in this scope" % (
                path, line))
            offenders += 1
    print("")
    print("scanned %d shell file(s), %d extra-parser finding(s), "
          "%d ungateable (oversized)" % (scanned, offenders, ungateable))
    ## Nonzero on EITHER a real R-230 hit or an oversized shell file the gate
    ## FAILs: the sweep must not certify as clean a file it could not analyze.
    return offenders + ungateable


def main(argv):
    if len(argv) > 1:
        return 1 if _run_sweep(argv[1:]) else 0
    _run_fixtures()
    if _failures:
        print("")
        print("FAILED (%d)" % _failures)
        return 1
    print("")
    print("OK")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
