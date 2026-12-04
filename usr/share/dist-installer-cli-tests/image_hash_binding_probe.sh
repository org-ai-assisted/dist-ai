#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: no-strict -- this probe sources SUBJECT (the real self-contained
## dist-installer-cli-standalone) and must observe its behaviour, so it must not
## let the subject's own strict-mode or a benign non-zero abort the probe. The
## standalone's strict preamble is inert when sourced (guarded by was_executed).
##
## Env: STANDALONE (standalone path), CASEDIR (a per-case image dir).
## Arg $1: 'match' | 'mismatch' | 'wrongversion' | 'selftest'.
## Prints 'accept'/'reject' (check_hash) or 'selftest-ok'/'selftest-bad'.
##
## target_user empty -> check_hash / check_hash_test exec directly (the pushd
## branch), so no privilege hop is needed; the REAL log_run executes the command
## (the standalone's inlined stecho fallback covers logging).

## The globals below are READ by the sourced standalone's functions (check_hash /
## check_hash_test), not by this probe -- shellcheck cannot see across the source
## boundary. File-wide directive (blank line separates it from the first command).
# shellcheck disable=SC2034

# shellcheck disable=SC1090,SC2154  # STANDALONE: injected by the wiring harness
source "${STANDALONE}" >/dev/null 2>&1

mode="${1:-}"
target_user=""
virtualbox_only=""
directory_prefix="${CASEDIR}"
guest_file="installer-image-fixture"
guest_file_ext="dat"
safe_rm_cmd=( "/usr/bin/rm" )
## Populate the real checkhash command array (sha512sum --check --strict ...).
get_checkhash_cmd
image="${directory_prefix}/${guest_file}.${guest_file_ext}"
shafile="${image}.sha512sums"
printf '%s\n' "genuine image bytes" > "${image}"
## Generate the manifest the way the signer does: a bare file name + hash,
## computed in the image directory.
( cd -- "${directory_prefix}" && sha512sum -- "${guest_file}.${guest_file_ext}" > "${shafile}" )

if [ "${mode}" = "mismatch" ]; then
  ## Same name, different content: a detached signature over this file could be
  ## valid, but it is not the manifest-named image.
  printf '%s\n' "tampered image bytes" > "${image}"
fi

if [ "${mode}" = "wrongversion" ]; then
  ## Downgrade: a validly-signed manifest for a DIFFERENT release. It names
  ## another file (present + matching in the persistent cache), NOT the
  ## requested image. 'sha512sum --check' passes on the named file; only the
  ## requested-image name-binding catches the mismatch.
  printf '%s\n' "a different release image" > "${directory_prefix}/other-release.dat"
  ( cd -- "${directory_prefix}" && sha512sum -- "other-release.dat" > "${shafile}" )
fi

if [ "${mode}" = "selftest" ]; then
  if check_hash_test >/dev/null 2>&1; then
    printf '%s\n' "selftest-ok"
  else
    printf '%s\n' "selftest-bad"
  fi
elif check_hash "${shafile}" "${image}" >/dev/null 2>&1; then
  printf '%s\n' "accept"
else
  printf '%s\n' "reject"
fi
