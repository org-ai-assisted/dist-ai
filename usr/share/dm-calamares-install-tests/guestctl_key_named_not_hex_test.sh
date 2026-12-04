#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## The GUESTCTL keyboard verb `key` takes NAMED keys (enter/shift/up/...) on BOTH backends;
## raw set-1 scancodes moved to a vbox-ONLY `scancode` verb (kvm-ctl-local has no such verb).
## So a `"${GUESTCTL}" <vm> key <hex> ...` call is a latent break: it ValueErrors on vbox-ctl-local
## and has no kvm equivalent, and the GUI-drive call sites swallow it with `|| true`, so the
## failure is SILENT (a DPMS-wake Shift tap just stops -> blank-capture timeout). Backend-agnostic
## key motions go through the named helpers (gui_dpms_wake / gui_press_enter / `key <name>` /
## `chord <name>...`); raw scancodes stay on the vbox-only `VBoxManage keyboardputscancode` path
## (gui_scan), never on GUESTCTL.
##
## This statically scans the REAL dm-calamares-install + the sourced GUI-drive fragments for any
## `"${GUESTCTL}" ... key <hex-pair>` call. No VM, no root, no network.
## Canary: RED on the pre-fix code (dm-calamares-install's `"${GUESTCTL}" "${vm}" key 2a aa`).

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

test_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

subject=""
for candidate in "${DM_CALAMARES_INSTALL:-}" \
  "${test_dir}/../../bin/dm-calamares-install" \
  "/usr/bin/dm-calamares-install"; do
  [ -n "${candidate}" ] || continue
  if [ -x "${candidate}" ]; then
    subject="$(readlink --canonicalize -- "${candidate}")"
    break
  fi
done
[ -n "${subject}" ] || { printf '%s\n' "FATAL: dm-calamares-install not found" >&2; exit 1; }

## The sourced GUI-drive fragments (same GUESTCTL contract). Scan whichever are present beside
## the subject's boot-tests dir; a required one missing is an environment bug, not a skip.
drive_dir="$(cd -- "$(dirname -- "${subject}")/../share/dm-smbios-reader-boot-tests" && pwd)"
scan=( "${subject}" )
for frag in gui-drive.bsh ocr-session.bsh vbox-session.bsh; do
  [ -f "${drive_dir}/${frag}" ] || { printf '%s\n' "FATAL: missing ${drive_dir}/${frag}" >&2; exit 1; }
  scan+=( "${drive_dir}/${frag}" )
done

## A GUESTCTL `key` call whose first argument is a 2-digit hex scancode. Requires the literal
## "${GUESTCTL}" token on the line, so the explanatory comments (which mention `key 2a aa` but
## not "${GUESTCTL}") do not false-match.
pattern='"\$\{GUESTCTL\}".*[[:space:]]key[[:space:]]+[0-9a-fA-F][0-9a-fA-F]([[:space:]]|$)'

if hits="$(grep -nEH "${pattern}" "${scan[@]}")"; then
  printf '%s\n' "FAIL: raw-hex GUESTCTL 'key' call(s) -- the key verb is named-only (use gui_dpms_wake / 'key <name>'):" >&2
  printf '%s\n' "${hits}" >&2
  exit 1
fi

printf '%s\n' "ok: no raw-hex GUESTCTL 'key' calls (scanned ${#scan[@]} files)"
