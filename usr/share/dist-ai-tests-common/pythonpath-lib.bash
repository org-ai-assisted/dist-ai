#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: no-strict -- sourced-only fragment; a top-level strict-mode block would leak
## style-ok: R-003 -- 3-space to match the dist-ai-tests-common sourced libs

## PYTHONPATH wiring for the GUI test runners. These suites wire every dependency
## explicitly (subject + helper-scripts, via *_REPO) and NEVER inherit the caller's
## PYTHONPATH: an inherited (or injected) component that is empty or '.' means CWD
## to the interpreter -- PYTHONSAFEPATH suppresses only the IMPLICIT prepend -- and
## would let a stray sitecustomize.py / pytest.py / dependency package in CWD run
## before or instead of the real suite (a silent no-test green, or worse).

## assert_pythonpath_safe <label> <path> -- FATAL if <path> contains ':'. ':' is
## the PYTHONPATH separator with no escaping, so a path holding one cannot be a
## single PYTHONPATH entry: concatenated, it splits into extra components, and an
## empty / '.' one is CWD. A real checkout or helper path never contains ':'.
assert_pythonpath_safe() {
   case "$2" in
      *:*)
         printf '%s\n' \
            "FATAL: ${1}='${2}' contains ':', which cannot be placed on PYTHONPATH" >&2
         exit 1
         ;;
   esac
}

## set_test_pythonpath [own_path] -- export PYTHONPATH to the runner's OWN composed
## path (colon-free components joined by ':', each a checkout path validated by
## assert_pythonpath_safe), or UNSET it when empty (installed mode). The caller's
## PYTHONPATH is deliberately not inherited. Call it BEFORE any python the suite
## runs (pyuic6 build-ui included) so CWD cannot be imported first.
set_test_pythonpath() {
   if [ -n "${1:-}" ]; then
      export PYTHONPATH="$1"
   else
      unset PYTHONPATH
   fi
}
