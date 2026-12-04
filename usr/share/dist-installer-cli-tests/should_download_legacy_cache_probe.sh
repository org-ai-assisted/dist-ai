#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: no-strict -- this probe sources SUBJECT (the real self-contained
## dist-installer-cli-standalone) and must observe its behaviour, so it must not
## let the subject's own strict-mode or a benign non-zero abort the probe. The
## standalone's strict preamble is inert when sourced (guarded by was_executed).
##
## Env: STANDALONE (standalone path), CASEDIR (a per-case download dir).
## Arg $1: space-separated file extensions to create beside the image ('flag'
##         creates the download flag; the image itself is always created).
## Prints 'download' (should_download rc 0) or 'skip' (rc 1).
##
## Isolates the two actions not under test: log() -> a no-op sink (no stecho /
## sanitize-string needed), root_cmd() -> run the command directly instead of
## escalating (test_file resolves its realpath through root_cmd; the file-presence
## DECISION is identical with or without the privilege hop, which a unit test must
## not require). run_as_target_user stays REAL (target_user empty -> execs directly).

## The option globals below are READ by the sourced standalone's functions
## (should_download and its callees), not by this probe -- shellcheck cannot see
## across the source boundary. File-wide directive (blank line separates it from
## the first command).
# shellcheck disable=SC2034

# shellcheck disable=SC1090,SC2154  # STANDALONE: injected by the wiring harness
source "${STANDALONE}" >/dev/null 2>&1

log() { :; }
root_cmd() { "${@}"; }

extensions="${1:-}"
virtualbox_only=""
dry_run_skip_commands=0
redownload=0
target_user=""
directory_prefix="${CASEDIR}"
guest_file="whonix-image-fixture"
guest_file_ext="dat"
image="${directory_prefix}/${guest_file}.${guest_file_ext}"
download_flag="${image}.flag"
printf '%s\n' "image bytes" > "${image}"
for extension in ${extensions}; do
  if [ "${extension}" = "flag" ]; then
    printf '%s\n' "" > "${download_flag}"
  else
    printf '%s\n' "data" > "${image}.${extension}"
  fi
done

if should_download; then
  printf '%s\n' "download"
else
  printf '%s\n' "skip"
fi
