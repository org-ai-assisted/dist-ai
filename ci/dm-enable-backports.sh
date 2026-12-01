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

backports_list=/etc/apt/sources.list.d/trixie-backports.list
## signed-by pins THIS source to Debian's own archive key, so a third-party key in
## trusted.gpg.d cannot validate it. Mirrors the CI trixie-backports enable, key-pinned.
printf '%s\n' \
   'deb [signed-by=/usr/share/keyrings/debian-archive-keyring.gpg] http://deb.debian.org/debian trixie-backports main' \
   >"${backports_list}"
## 0644, never world-writable: a 0666 file under a loose umask could be rewritten with a
## [trusted=yes] malicious repo before the root apt install trusts it.
chmod 0644 -- "${backports_list}"
## style-ok: allow-apt-get  -- 'apt-get update' never prompts.
apt-get update --quiet
