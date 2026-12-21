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
from dist_ai.rules import shell  # noqa: E402


def _finding_count(source):
    """Number of R-230 findings for SOURCE -- one per EXTRA parser (a scope with
    N arg-parse loops contributes N-1), summed over scopes. Mirrors the rule's
    detect(), from the same shipped grouping."""
    tree = bash_ast.parse(source)
    if tree is None:
        return 0
    return sum(max(0, len(loops) - 1)
               for loops in shell.arg_parser_loops_by_scope(tree).values())


def _offender_lines(source):
    """Sorted 1-based line numbers of each EXTRA parser in SOURCE (the loops
    detect() would flag), for the sweep's 'file:line' report."""
    tree = bash_ast.parse(source)
    if tree is None:
        return []
    line_map = bash_ast.LineMap(source)
    lines = []
    for loops in shell.arg_parser_loops_by_scope(tree).values():
        for loop in loops[1:]:
            offset = (loop.get("Pos") or {}).get("Offset") or 0
            lines.append(line_map.linecol(offset)[0])
    return sorted(lines)


def _is_shell(path):
    """A shell file by the gate's own classification: a shell extension, or a
    shell shebang on the first line. Reuses context's constants (single source)."""
    if path.endswith(context.SHELL_EXTS):
        return True
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            return bool(context.SHELL_SHEBANG_RE.match(handle.readline()))
    except OSError:
        return False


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


## ----------------------------------------------------------------------------
## Mode 2: sweep the given paths and report structural offenders.

def _run_sweep(paths):
    offenders = 0
    scanned = 0
    for path in bash_ast.walk_files(paths):
        if not _is_shell(path):
            continue
        try:
            with open(path, encoding="utf-8", errors="replace") as handle:
                source = handle.read()
        except OSError as error:
            print("SKIP (unreadable): %s (%s)" % (path, error))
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
    print("scanned %d shell file(s), %d extra-parser finding(s)" % (
        scanned, offenders))
    return offenders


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
