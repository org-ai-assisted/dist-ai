#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003  -- 3-space indent to match ci/dm-consumer-apt-packages.sh sibling.

## Print the normalized package atoms of a debian/control's Recommends field, one
## per line, deduped + sorted.
##
## WHY: dist-ai keeps its e2e/image TEST tooling (tor, imagemagick, privleap,
## tor-control-panel, optipng, ...) in Recommends -- NOT Depends -- so the production
## .deb stays installable offline / x86-only. install-runtime-deps (and genmkfile
## deb-run-dep) install Depends with --no-install-recommends, so a full-coverage TEST
## host (the resource-rich OVH VM running dist-ai-tests-all --all) never gets those
## tools and every suite that needs one FATALs, reading as a real failure when it is
## only an unprovisioned host. The orchestrator folds THIS output into its best-effort
## apt install, from the SAME control it is about to test, so declared-vs-installed
## cannot drift and nothing is duplicated into a dm-consumer.yml.
##
## Normalization (so the atoms feed apt): split on ',' and the '|' of an alternative,
## drop version '(...)', arch '[...]' and build-profile '<...>' qualifiers, strip
## whitespace, drop blanks. An alternative 'a | b' yields BOTH atoms -- the downstream
## best-effort installer (apt-get install --simulate per package) keeps whichever is
## actually available and skips the rest, so an arch-specific or unavailable atom
## (qemu-system-arm on a filtered suite, a Whonix-only component) is dropped, never an
## atomic-abort of the whole batch.
##
## Usage:
##   dm-control-recommends.sh <debian/control>
##
## grep-dctrl (dctrl-tools) must be on PATH.

set -o errexit
set -o errtrace
set -o nounset
set -o pipefail
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

if [ "$#" -ne 1 ]; then
   printf '%s\n' "usage: dm-control-recommends.sh <debian/control>" >&2
   exit 64
fi

control="$1"
if [ ! -f "${control}" ]; then
   printf '%s\n' "FATAL: control file not found: ${control}" >&2
   exit 1
fi

if ! type -P grep-dctrl >/dev/null; then
   printf '%s\n' "FATAL: grep-dctrl not on PATH (apt dctrl-tools)" >&2
   exit 1
fi

## grep-dctrl -n -s Recommends '' : print JUST the Recommends field value (continuation
## lines folded), no field name, every stanza. A control with no Recommends prints
## nothing -> a valid empty atom set (exit 0).
recommends="$( grep-dctrl --no-field-names --show-field=Recommends '' -- "${control}" )"

## ',' and the alternative '|' both separate atoms -> one per line; then strip the three
## qualifier kinds and all whitespace; awk 'NF' drops blanks so an empty field exits 0.
## tr pads the shorter set2 by repeating its last char, so both ',' and '|' map to a newline.
printf '%s\n' "${recommends}" \
   | tr ',|' '\n' \
   | sed -E 's/\([^)]*\)//g; s/\[[^]]*\]//g; s/<[^>]*>//g; s/[[:space:]]//g' \
   | awk 'NF' \
   | sort -u
