#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: no-strict -- sources SUBJECT (the real self-contained
## dist-installer-cli-standalone), whose strict preamble is inert when sourced.
## errexit is enabled below.
## style-ok: R-003 -- 3-space to match the dist-installer-cli-tests siblings.
##
## Env: STANDALONE (standalone path).
## Prints the Oracle repository signing key the installer ships.

# shellcheck disable=SC1090,SC2154  # STANDALONE: injected by the caller
source "${STANDALONE}" >/dev/null 2>&1

set -o errexit
set -o nounset
set -o pipefail
shopt -s inherit_errexit

## An inherited value must not stand in for a key the installer no longer ships.
unset oracle_pgp
set_globals >/dev/null
# shellcheck disable=SC2154  # oracle_pgp: assigned by the sourced set_globals
printf '%s\n' "${oracle_pgp}"
