#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Enable the trixie-backports apt suite, then refresh the apt index. Mirrors the CI
## step (developer-meta-files .github/workflows/reusable-dist-ai-tests.yml "Enable
## trixie-backports") so the local/VM full run installs a backports-only test dep
## (e.g. debsbom) exactly where CI does. backports is NotAutomatic -- no package is
## pulled from it implicitly; only an explicitly-named backports-only package installs.
##
## Runs ON the test target as root (the launcher invokes it via sandbox exec). Idempotent.

set -o errexit
set -o errtrace
set -o nounset
set -o pipefail
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

## A SCRIPT-PRIVATE path (not the generic trixie-backports.list a base image or admin may
## own): we only ever create/own this file, so we never clobber a hand-managed source.
## Overridable so a host-safe regression test can point it at a scratch file (no root).
backports_list="${DM_BACKPORTS_LIST:-/etc/apt/sources.list.d/dist-ai-trixie-backports.list}"

## Add nothing when trixie-backports is ALREADY a configured apt suite (e.g. a base image's
## deb822 debian.sources). APT compares Signed-By as a LITERAL string with no symlink
## canonicalization, so a SECOND stanza for the same (URI,suite) that pins the .gpg SYMLINK
## while the base pins the canonical .pgp HARD-FAILS apt-get update (E: Conflicting values
## set for option Signed-By ...) AND leaves the broken .list on disk, wedging every later
## apt call. So detection must be RELIABLE: a missed guard is NOT harmless here.
##
## Refresh FIRST: apt-get indextargets enumerates NOTHING until an update has populated the
## lists cache (verified against apt 3.0.4 -- a fresh / empty-lists target returns zero
## targets for every field), so a deb822-configured trixie-backports is invisible to the
## guard pre-update and the add path would wrongly fire. This one refresh also fetches the
## backports Packages index itself (so a backports-only dep is locatable) -- the skip branch
## needs no second update.
## style-ok: allow-apt-get  -- 'apt-get update' never prompts.
apt-get update --quiet

## Let apt enumerate the configured targets -- no sources-file parsing. Match on $(RELEASE)
## (the suite name from the sources ENTRY, 'trixie-backports') plus the 'Packages' index
## identifier (a BINARY deb target). NOT $(SUITE): that is the downloaded Release file's Suite
## field, which for backports is 'stable-backports' and NEVER equals 'trixie-backports', so a
## $(SUITE) guard never matches and always falls through to the conflicting write. The
## 'Packages' filter means a deb-src-ONLY stanza does not count as configured (binary
## backports packages would still be unlocatable). '$(RELEASE)'/'$(IDENTIFIER)' are apt-get's
## OWN format placeholders (expanded by apt, not the shell), so they MUST stay single-quoted.
# shellcheck disable=SC2016
configured_targets="$(apt-get indextargets --format '$(RELEASE) $(IDENTIFIER)')"
if grep --quiet --line-regexp --fixed-strings -- 'trixie-backports Packages' <<< "${configured_targets}"; then
   printf '%s\n' 'dm-enable-backports: trixie-backports already configured; leaving it untouched' >&2
else
   ## Force mode 0644 BEFORE any content exists: install sets the mode at create time
   ## regardless of umask AND resets a pre-existing world-writable file, then the '>' write
   ## inherits that 0644 (a redirect does not change an existing file's mode). A plain
   ## '>' alone would briefly create the file 0666 under a loose umask -- and leave a stale
   ## 0666 file world-writable -- letting a local '[trusted=yes]' rewrite reach the root
   ## 'apt-get update'; chmod AFTER the write is too late (it cannot revoke an open fd).
   install --mode=0644 /dev/null "${backports_list}"
   ## signed-by pins THIS source to Debian's own archive key -- the canonical .pgp real file
   ## (matching Debian's own deb822 debian.sources), so a third-party key in trusted.gpg.d
   ## cannot validate it. Mirrors the CI trixie-backports enable, key-pinned.
   printf '%s\n' \
      'deb [signed-by=/usr/share/keyrings/debian-archive-keyring.pgp] http://deb.debian.org/debian trixie-backports main' \
      >"${backports_list}"
   ## Refresh again to pick up the just-added suite. Only the add path needs this second
   ## update; the skip path was already refreshed above.
   ## style-ok: allow-apt-get  -- 'apt-get update' never prompts.
   apt-get update --quiet
fi
