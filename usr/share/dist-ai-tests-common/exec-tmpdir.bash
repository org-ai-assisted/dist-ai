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
  ## An own exit code: an empty file, as a full disk leaves it, runs and exits 0. '>|' because the
  ## caller may have set noclobber.
  { printf '%s\n' '#!/bin/bash' 'exit 42' >| "${probe}" && chmod u+x -- "${probe}"; } 2>/dev/null || true
  "${probe}" 2>/dev/null || rc=$?
  ## Best effort: a bare CI runner has no safe-rm yet.
  safe-rm --force -- "${probe}" 2>/dev/null || true
  [ "${rc}" -eq 42 ]
}

## use_exec_tmpdir: export TMPDIR and TMP as the first folder that programs run from: the current
## one, else one below the user's cache. Returns 1 if there is none.
use_exec_tmpdir() {
  local current fallback="" candidate
  [ -n "${TMP:-}" ] || TMP=/tmp
  current="${TMPDIR:-${TMP}}"
  ## A relative folder would be lost after a 'cd'. The XDG specification says to ignore one.
  if [[ "${XDG_CACHE_HOME:-}" == /* ]]; then
    fallback="${XDG_CACHE_HOME}/dist-ai-tests-tmp"
  elif [[ "${HOME:-}" == /* ]]; then
    fallback="${HOME}/.cache/dist-ai-tests-tmp"
  fi
  for candidate in "${current}" "${fallback}"; do
    [[ "${candidate}" == /* ]] || continue
    if [ "${candidate}" = "${fallback}" ]; then
      mkdir --parents -- "${candidate}" 2>/dev/null || continue
    fi
    dir_allows_exec "${candidate}" || continue
    if [ "${candidate}" != "${current}" ]; then
      printf '%s\n' "NOTICE: '${current}' does not allow running programs; using TMPDIR='${candidate}'." >&2
    fi
    export TMPDIR="${candidate}" TMP="${candidate}"
    return 0
  done
  printf '%s\n' "FATAL: programs can be run neither from '${current}' nor from '${fallback:-a cache folder (HOME is not set)}'; set TMPDIR." >&2
  return 1
}
