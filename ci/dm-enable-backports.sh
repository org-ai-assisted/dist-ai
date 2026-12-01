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

## Add nothing when trixie-backports is ALREADY configured (e.g. a base image's deb822
## debian.sources). APT compares Signed-By as a LITERAL string with no symlink
## canonicalization, so a SECOND stanza for the same (URI,suite) pinning a DIFFERENT key
## (our canonical .pgp vs the base's .gpg SYMLINK) HARD-FAILS apt-get update (E: Conflicting
## values set for option Signed-By ...) AND leaves the broken .list on disk, wedging every
## later apt call. So we must NEVER write a second stanza once backports is configured --
## detection (below) has to be reliable.
##
## We do NOT reclaim (delete) our own list first. The guard below writes ONLY when NO
## trixie-backports is configured, so our file -- when it exists -- is the SOLE backports
## source and cannot have a Signed-By conflict. A conflict could arise only if the base GAINED
## a differently-keyed backports stanza AFTER we wrote: a base-config change between runs,
## which cannot happen on this script's only callers (dist-ai-run-all-sandbox's local sandbox,
## whose base already ships backports so we never write, and the DISPOSABLE OVH guest, one
## lifecycle). An unconditional pre-update reclaim would instead turn any TRANSIENT apt-get
## update failure into a destroyed working source for the whole run (the caller only warns and
## continues), so reclaiming costs more than it could ever save here.
##
## Refresh FIRST: apt-get indextargets enumerates NOTHING until an update has populated the
## lists cache (verified against apt 3.0.4 -- a fresh / empty-lists target returns zero
## targets for every field), so a deb822-configured trixie-backports is invisible to the
## guard pre-update and the add path would wrongly fire. This one refresh also fetches the
## backports Packages index (so a backports-only dep is locatable) -- the skip branch needs
## no second update.
## style-ok: allow-apt-get  -- 'apt-get update' never prompts.
apt-get update --quiet

## Let apt enumerate the configured targets -- no sources-file parsing. Match on $(CODENAME),
## the Release file's Codename: it is 'trixie-backports' whether the base configured the suite
## as 'trixie-backports' OR via the 'stable-backports' alias. NOT $(SUITE) (the Release Suite
## field is 'stable-backports', never matches) and NOT $(RELEASE) (the sources-entry suite
## name, which is 'stable-backports' under that alias and would miss it). Match ANY
## component/type: if backports is configured at all we must not add a second (key-conflicting)
## stanza, so a partial base config (e.g. deb-src-only, or no 'main') is deliberately treated
## as configured -- writing there would wedge apt, and such a config does not occur on our
## targets (where the base ships binary main backports). '$(CODENAME)' is apt-get's OWN format
## placeholder (expanded by apt, not the shell), so it MUST stay single-quoted.
# shellcheck disable=SC2016
configured_codenames="$(apt-get indextargets --format '$(CODENAME)')"
if grep --quiet --line-regexp --fixed-strings -- 'trixie-backports' <<< "${configured_codenames}"; then
   printf '%s\n' 'dm-enable-backports: trixie-backports already configured; leaving it untouched' >&2
else
   ## Force mode 0644 BEFORE any content exists: install sets the mode at create time
   ## regardless of umask AND resets a pre-existing world-writable file, then the '>' write
   ## inherits that 0644 (a redirect does not change an existing file's mode). A plain
   ## '>' alone would briefly create the file 0666 under a loose umask -- and leave a stale
   ## 0666 file world-writable -- letting a local '[trusted=yes]' rewrite reach the root
   ## 'apt-get update'; chmod AFTER the write is too late (it cannot revoke an open fd).
   install --mode=0644 -- /dev/null "${backports_list}"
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
