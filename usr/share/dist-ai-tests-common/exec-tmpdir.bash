#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: no-strict -- sourced-only fragment; the consumer owns strict mode.

## Tests write stub programs into their temporary folder and run them. On a noexec /tmp every stub
## fails with exit 126, which reads as a defect of the code under test.

## dir_allows_exec <directory>: true if a program placed there can be executed.
dir_allows_exec() {
  local probe rc=0
  probe="$(mktemp --tmpdir="$1" exec-probe.XXXXXX 2>/dev/null)" || return 1
  printf '%s\n' '#!/bin/bash' 'exit 0' > "${probe}"
  chmod u+x -- "${probe}"
  "${probe}" 2>/dev/null || rc=$?
  safe-rm --force -- "${probe}"
  [ "${rc}" -eq 0 ]
}

## use_exec_tmpdir: keep the temporary folder if programs run from it, else export TMPDIR and TMP as
## a folder below the user's cache. Returns 1 if that does not work either.
use_exec_tmpdir() {
  local current fallback
  [ -n "${TMP:-}" ] || TMP=/tmp
  current="${TMPDIR:-${TMP}}"
  if dir_allows_exec "${current}"; then
    return 0
  fi
  fallback="${XDG_CACHE_HOME:-${HOME}/.cache}/dist-ai-tests-tmp"
  mkdir --parents -- "${fallback}"
  if ! dir_allows_exec "${fallback}"; then
    printf '%s\n' "FATAL: programs can be run neither from '${current}' nor from '${fallback}'; set TMPDIR." >&2
    return 1
  fi
  printf '%s\n' "NOTICE: '${current}' does not allow running programs; using TMPDIR='${fallback}'." >&2
  export TMPDIR="${fallback}" TMP="${fallback}"
}
