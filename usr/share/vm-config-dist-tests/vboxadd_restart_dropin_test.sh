#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## vm-config-dist ships a vboxadd.service.d drop-in that makes the GA-generated
## vboxadd.service (Type=oneshot, TimeoutSec=5min) more reliable: under heavy host-CPU
## contention a single-vCPU hardened boot can exceed the 5min default and FAIL, leaving
## the Guest Additions wedged (run level 0, no dynamic resize). The drop-in EXTENDS the
## timeout so a slow-but-progressing build finishes instead of being killed, and keeps the
## GA-generated unit gated to VirtualBox. (This supersedes an earlier Restart=on-failure
## self-heal, replaced with the longer-timeout method as the safer approach.)
##
## This is the CHEAP static guard against the realistic regression -- a silent revert to
## the short default timeout, or a dropped virtualization condition -- with no systemd runner.
##
## No root, no network.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

[ -v VM_CONFIG_DIST_REPO ] || VM_CONFIG_DIST_REPO=""

rel="usr/lib/systemd/system/vboxadd.service.d/30_vm-config-dist.conf"
if [ -n "${VM_CONFIG_DIST_REPO}" ]; then
   subject="${VM_CONFIG_DIST_REPO}/${rel}"
else
   subject="/${rel}"
fi

if [ ! -r "${subject}" ]; then
   printf '%s\n' "FATAL: vboxadd drop-in not found at '${subject}'" >&2
   printf '%s\n' "set VM_CONFIG_DIST_REPO to a checkout, or install the package" >&2
   exit 1
fi

pass_count=0
fail_count=0

## assert <description> <grep-args...>: PASS iff the grep MATCHES. Run in an if-condition so a
## no-match (the RED case) does not trip errexit -- a guard that aborted on a revert instead of
## FAILING would be a false green.
assert() {
   local desc="$1"
   shift
   if grep "$@" -- "${subject}"; then
      printf '%s\n' "PASS: ${desc}"
      pass_count=$(( pass_count + 1 ))
   else
      printf '%s\n' "FAIL: ${desc}"
      fail_count=$(( fail_count + 1 ))
   fi
}

## The reliability directive must be present; RED if reverted to the short default or typo'd.
## systemd accepts whitespace around '=' (TimeoutSec = 20min), so tolerate it here and in the
## count below -- a spaced form must not slip past either check.
assert "drop-in extends TimeoutSec past the GA 5min default (TimeoutSec=20min)" \
   --quiet --extended-regexp '^[[:space:]]*TimeoutSec[[:space:]]*=[[:space:]]*20min[[:space:]]*$'

## systemd takes the LAST TimeoutSec=, so a second (shorter) assignment would silently
## defeat the extension; this drop-in must carry exactly one TimeoutSec= line.
timeoutsec_count="$(grep --count --extended-regexp '^[[:space:]]*TimeoutSec[[:space:]]*=' -- "${subject}" || true)"
if [ "${timeoutsec_count}" = "1" ]; then
   printf '%s\n' "PASS: exactly one TimeoutSec= line (no conflicting override)"
   pass_count=$(( pass_count + 1 ))
else
   printf '%s\n' "FAIL: expected exactly one TimeoutSec= line, found '${timeoutsec_count}'"
   fail_count=$(( fail_count + 1 ))
fi

## The drop-in's original purpose -- only run vboxadd under VirtualBox -- must be preserved.
assert "drop-in keeps ConditionVirtualization=oracle" \
   --quiet --extended-regexp '^[[:space:]]*ConditionVirtualization=oracle[[:space:]]*$'

printf '%s\n' "===== vboxadd_restart_dropin: ${pass_count} pass, ${fail_count} fail ====="
if [ "${fail_count}" -gt 0 ]; then
   exit 1
fi
