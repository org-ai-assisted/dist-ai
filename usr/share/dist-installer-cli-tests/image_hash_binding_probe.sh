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
## Arg $1: 'match' | 'mismatch' | 'wrongversion' | 'bsdsep' | 'commentline' |
##         'selftest'.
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

if [ "${mode}" = "bsdsep" ]; then
  ## BSD one-space separator bypass: sha512sum --check --strict accepts
  ## '<hash> <name>' with ONE space. A decoy 'X<requested>' is cached + matches;
  ## a naive column-131 slice drops the leading 'X' and wrongly matches the
  ## requested name. check_hash must read sha512sum's OWN 'X<requested>: OK' and
  ## reject (the requested image itself is never verified).
  decoy="X${guest_file}.${guest_file_ext}"
  printf '%s\n' "decoy cached bytes" > "${directory_prefix}/${decoy}"
  ( cd -- "${directory_prefix}" \
    && decoy_hash="$(sha512sum -- "${decoy}" | cut -d' ' -f1)" \
    && printf '%s\n' "${decoy_hash} ${decoy}" > "${shafile}" )
fi

if [ "${mode}" = "commentline" ]; then
  ## Comment-line bypass: sha512sum --strict SKIPS a '#' line, but a naive
  ## column-131 slice still extracts a name from it. A real line verifies a
  ## DIFFERENT cached file; the requested name rides only in an ignored comment
  ## (padded so the name starts at column 131). check_hash must reject.
  printf '%s\n' "a different release image" > "${directory_prefix}/other-release.dat"
  comment_prefix="$(head -c 130 /dev/zero | tr '\0' '#')"
  ( cd -- "${directory_prefix}" \
    && sha512sum -- "other-release.dat" > "${shafile}" \
    && printf '%s\n' "${comment_prefix}${guest_file}.${guest_file_ext}" >> "${shafile}" )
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
