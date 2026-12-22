#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: no-strict -- sourced-only fragment; a top-level strict-mode block would leak
## style-ok: R-003 -- 3-space to match the dist-ai-tests-common sourced libs

## sanitize_pythonpath <value> -- echo <value> with empty colon-components
## removed.
##
## An explicit empty PYTHONPATH component (a leading, trailing, or doubled
## colon, e.g. an inherited `PYTHONPATH=:` or `/foo:`) means CWD to the
## interpreter, and PYTHONSAFEPATH does NOT strip it -- it suppresses only the
## IMPLICIT CWD / script-dir prepend. Left in, CWD is back on sys.path, so a
## stray pytest.py or dependency package in CWD shadows the real one and can
## exit 0 without running the suite -- a silent no-test green. Run a composed
## PYTHONPATH through this before exporting it.
sanitize_pythonpath() {
   ## Split on ':' with parameter expansion only -- NOT `read`/word-splitting,
   ## which are line-oriented (a path component may legitimately contain a
   ## newline, and `read` would truncate the value there).
   local rest="$1" out="" part
   while [ -n "${rest}" ]; do
      part="${rest%%:*}"
      if [ "${part}" = "${rest}" ]; then
         rest=""
      else
         rest="${rest#*:}"
      fi
      if [ -n "${part}" ]; then
         out="${out:+${out}:}${part}"
      fi
   done
   printf '%s' "${out}"
}

## export_sanitized_pythonpath [prefix] -- export PYTHONPATH as <prefix> prepended
## to the inherited PYTHONPATH with empty components stripped, or UNSET it when the
## result is empty (an empty PYTHONPATH is itself CWD to the interpreter). Call it
## UNCONDITIONALLY -- installed mode (no prefix) included -- so an inherited
## `PYTHONPATH=:` cannot leave CWD on sys.path whether or not a checkout is wired.
export_sanitized_pythonpath() {
   local prefix="${1:-}" combined sanitized
   combined="${prefix}${prefix:+${PYTHONPATH:+:}}${PYTHONPATH:-}"
   sanitized="$(sanitize_pythonpath "${combined}")"
   if [ -n "${sanitized}" ]; then
      export PYTHONPATH="${sanitized}"
   else
      unset PYTHONPATH
   fi
}
