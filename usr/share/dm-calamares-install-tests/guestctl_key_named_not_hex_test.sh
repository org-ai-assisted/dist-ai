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
## not "${GUESTCTL}") do not false-match. The 2-hex byte is `[0-9a-e].` OR `f[0a-f]` -- i.e. it
## CARVES OUT f1..f9, which look like 2 hex digits but are the NAMED function keys F1..F9, valid
## on both backends (f10..f12 are 3 chars, so the trailing (space|EOL) anchor already excludes
## them). A real set-1 scancode never spells f1..f9 (F1's make code is 3b).
pattern='"\$\{GUESTCTL\}".*[[:space:]]key[[:space:]]+([0-9a-eA-E][0-9a-fA-F]|[fF][0a-fA-F])([[:space:]]|$)'

## Capture grep's status SEPARATELY: `if hits="$(grep ...)"` would treat ANY non-zero as
## "no matches -> ok", so a read error (status 2) or a missing grep (127) would silently pass.
## 1 = no forbidden matches (the clean case); 0 = forbidden hex key found (fail); anything
## else is a scan error that must FATAL, never read as clean.
rc=0
hits="$(grep -nEH "${pattern}" "${scan[@]}")" || rc=$?
if [ "${rc}" = "0" ]; then
  printf '%s\n' "FAIL: raw-hex GUESTCTL 'key' call(s) -- the key verb is named-only (use gui_dpms_wake / 'key <name>'):" >&2
  printf '%s\n' "${hits}" >&2
  exit 1
elif [ "${rc}" != "1" ]; then
  printf '%s\n' "FATAL: grep failed (status ${rc}) scanning: ${scan[*]}" >&2
  exit 1
fi
## rc == 1: no forbidden matches -- the clean case, fall through.

## Self-test the hex-vs-named discrimination directly (the real files carry no `key f1` call to
## scan). A raw scancode byte must trip the guard; a valid NAMED key must not -- especially the
## f1..f9 function keys. RED on the old `[0-9a-fA-F][0-9a-fA-F]` pattern (it flagged `key f1`).
## Here-strings (not pipes) so the quiet grep has no upstream producer to SIGPIPE; the lines are
## double-quoted with escaped `$` so the literal "${GUESTCTL}" text is matched (not expanded).
st=0
for scancode in "2a aa" "e0"; do
  line="\"\${GUESTCTL}\" \"\${vm}\" key ${scancode}"
  grep --quiet --extended-regexp "${pattern}" <<< "${line}" \
    || { st=1; printf '%s\n' "  self-test MISS: key ${scancode} (a scancode must trip)" >&2; }
done
for named in f1 f9 shift up enter; do
  line="\"\${GUESTCTL}\" \"\${vm}\" key ${named}"
  if grep --quiet --extended-regexp "${pattern}" <<< "${line}"; then
    st=1; printf '%s\n' "  self-test FALSE-POSITIVE: key ${named} (a named key must NOT trip)" >&2
  fi
done
[ "${st}" -eq 0 ] || { printf '%s\n' "FAIL: hex-vs-named self-test" >&2; exit 1; }
printf '%s\n' "ok: hex-vs-named self-test (raw scancodes trip, named keys incl. f1..f9 pass)"

printf '%s\n' "ok: no raw-hex GUESTCTL 'key' calls (scanned ${#scan[@]} files)"
