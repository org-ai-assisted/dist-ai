#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Static lint of msgcollector-gui.service's filesystem/kernel hardening block
## (the defense-in-depth layer that complements the nosymfollow spool mount).
## Asserts the directives are PRESENT and ACTIVE, and that the GUI-breaking ones
## are kept commented (not active). Canary: dropping ProtectSystem=full flips the
## first assertion to FAIL. No root, no systemd -- pure text lint. Subject unit
## resolved via MSGCOLLECTOR_REPO (unset -> installed /usr).

set -o errexit
set -o nounset
set -o errtrace
set -o pipefail
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

[ -v MSGCOLLECTOR_REPO ] || MSGCOLLECTOR_REPO=""
unit="${MSGCOLLECTOR_REPO}/usr/lib/systemd/user/msgcollector-gui.service"

if [ ! -r "${unit}" ]; then
  printf '%s\n' "$0: FATAL: unit not readable at '${unit}'" >&2
  printf '%s\n' "$0: set MSGCOLLECTOR_REPO to a msgcollector checkout, or install the package" >&2
  exit 1
fi

PASS=0
FAIL=0

pass() {
  printf '%s\n' "$0: PASS: $1"
  PASS=$(( PASS + 1 ))
}

fail() {
  printf '%s\n' "$0: FAIL: $1" >&2
  FAIL=$(( FAIL + 1 ))
}

## An ACTIVE directive: a line whose first non-space char is the key (not '#').
has_active() {
  grep --quiet --extended-regexp -- "^[[:space:]]*${1}" "${unit}"
}

## A COMMENTED directive: present only behind a '#'.
has_commented() {
  grep --quiet --extended-regexp -- "^[[:space:]]*#${1}" "${unit}"
}

## Must be ACTIVE (the shipped hardening). ProtectSystem=full specifically -- NOT
## strict, which would make $HOME read-only and break GTK/Qt/fontconfig caches.
for directive in \
  'ProtectSystem=full' \
  'ProtectKernelTunables=true' \
  'ProtectKernelModules=true' \
  'ProtectKernelLogs=true' \
  'ProtectControlGroups=true' \
  'ProtectClock=true' \
  'ProtectHostname=true' \
  'RestrictRealtime=true' \
  'RestrictSUIDSGID=true' \
  'RestrictNamespaces=true' \
  ; do
  if has_active "${directive}"; then
    pass "active: ${directive}"
  else
    fail "missing active directive: ${directive}"
  fi
done

## Must NOT be active (would break the three GUI toolkits). Each is kept
## commented-in-place with its reason.
for directive in \
  'ProtectSystem=strict' \
  'ProtectHome=' \
  'PrivateTmp=' \
  'PrivateDevices=' \
  ; do
  if has_active "${directive}"; then
    fail "GUI-breaking directive is ACTIVE (must stay commented): ${directive}"
  else
    pass "not active: ${directive}"
  fi
done

## The commented NOT-set reasons must actually be present (documentation guard:
## a silent drop of the rationale block regresses the review decision).
for directive in \
  'ProtectHome=tmpfs' \
  'PrivateTmp=true' \
  ; do
  if has_commented "${directive}"; then
    pass "documented (commented): ${directive}"
  else
    fail "missing the commented rationale for: ${directive}"
  fi
done

## Documentation guard: the mount-ns block (ProtectSystem/NoExecPaths/ProtectKernel*)
## works in this `systemd --user` unit only via systemd's implicitly-enabled
## PrivateUsers=self, which needs unprivileged userns; if that is ever restricted the
## directives are SILENTLY skipped (a false hardening claim), so the dependency must
## stay recorded in the unit. Canary: deleting the note flips this to FAIL.
if grep --quiet --extended-regexp -- '^[[:space:]]*##.*[Uu]nprivileged userns' "${unit}" \
   && grep --quiet --extended-regexp -- '^[[:space:]]*##.*PrivateUsers' "${unit}"; then
  pass "documented: userns / PrivateUsers dependency of the mount-ns block"
else
  fail "missing the userns / PrivateUsers dependency note for the mount-ns block"
fi

printf '%s\n' "$0: SUMMARY: PASS=${PASS} FAIL=${FAIL}"
if [ "${FAIL}" -ne 0 ]; then
  exit 1
fi
exit 0
