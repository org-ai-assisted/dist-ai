#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003 -- 3-space indent to match the dist-installer-cli-tests siblings.

## Regression: ci/dist-installer-cli-build/normal-user-with-sudo.sh creates the
## per-user runtime dir /run/user/<uid> as ROOT. It must do so WITHOUT following a
## pre-planted symlink and WITHOUT a permissive parent, or root is steered into
## chown/chmod-ing an attacker-chosen target (reviewers reproduced chown/chmod of
## /etc via a symlink planted at the leaf, and a world-writable /run/user under a
## 000 umask).
##
## Source-structural, no root/network: a faithful runtime test would need real root
## and would manipulate the hardcoded host /run/user while driving an adduser
## script -- more hazardous than the one-line property it guards. So assert the two
## properties that make the creation symlink-safe. RED on the old source
## ('mkdir --parents -- "/run/user/${user_uid}"' plus a bare chown/chmod and no
## explicit parent mode).
##
## Exit: 0 pass | 1 fail. A missing subject is FATAL, never a silent skip.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

test_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
## usr/share/dist-installer-cli-tests -> repo root is three levels up (installed: '/').
repo="${DIST_AI_REPO:-${test_dir}/../../..}"
subject="${repo}/ci/dist-installer-cli-build/normal-user-with-sudo.sh"

if [ ! -r "${subject}" ]; then
   printf '%s\n' "FATAL: subject not readable: '${subject}' (DIST_AI_REPO='${DIST_AI_REPO:-}')." >&2
   exit 1
fi

failures=0

## Property 1: the parent /run/user is created with an EXPLICIT mode. 'mkdir
## --parents' alone takes the ambient umask; under umask 000 that leaves /run/user
## world-writable, so any user can swap the per-uid dir.
if grep --extended-regexp --quiet 'mkdir[[:space:]].*--mode=[0-7]+[[:space:]].*/run/user([[:space:]]|$)' -- "${subject}"; then
   printf '%s\n' "PASS: parent /run/user created with an explicit --mode"
else
   printf '%s\n' "FAIL: parent /run/user has no explicit --mode (ambient umask -> possibly world-writable)" >&2
   failures=$((failures + 1))
fi

## Property 2: the per-uid LEAF must NOT be created with 'mkdir --parents'. With
## --parents a pre-planted symlink at /run/user/<uid> is silently followed and the
## subsequent chown/chmod hit the symlink TARGET. Without --parents mkdir fails
## (EEXIST) on any pre-existing path, so root only ever touches a dir it just made.
if grep --extended-regexp --quiet 'mkdir[[:space:]]+--parents[[:space:]].*/run/user/\$\{' -- "${subject}"; then
   printf '%s\n' "FAIL: per-uid runtime dir created with 'mkdir --parents' -- follows a pre-planted symlink" >&2
   failures=$((failures + 1))
else
   printf '%s\n' "PASS: per-uid runtime dir leaf not created with --parents (planted path aborts)"
fi

if [ "${failures}" -ne 0 ]; then
   printf '%s\n' "FAILED: ${failures} check(s) in $(basename -- "$0")" >&2
   exit 1
fi
printf '%s\n' "PASS: normal-user-with-sudo.sh creates /run/user/<uid> symlink-safely"
exit 0
