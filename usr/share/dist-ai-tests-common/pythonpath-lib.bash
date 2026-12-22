#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: no-strict -- sourced-only fragment; a top-level strict-mode block would leak
## style-ok: R-003 -- 3-space to match the dist-ai-tests-common sourced libs

## set_test_pythonpath [own_path] -- set PYTHONPATH to the runner's OWN composed
## path, or UNSET it when empty.
##
## These suites wire every dependency explicitly (subject + helper-scripts, via
## *_REPO) and never need the caller's PYTHONPATH, so it is NOT inherited: an
## inherited empty / whitespace / newline component means CWD to the interpreter
## (PYTHONSAFEPATH suppresses only the IMPLICIT prepend, not an explicit one), and
## would let a stray pytest.py / dependency package in CWD shadow the real one and
## exit 0 without running the suite -- a silent no-test green. own_path is built
## by the runner from checkout paths alone, so it carries no such component.
## Call it BEFORE any python the suite runs (pyuic6 build-ui included).
set_test_pythonpath() {
   if [ -n "${1:-}" ]; then
      export PYTHONPATH="$1"
   else
      unset PYTHONPATH
   fi
}
