#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003  ## 3-space indent to match the dm-calamares-install-tests siblings

## Pins dm-calamares-install's privleap_action_installed to privleapd's ACTUAL config loading:
## privleapd loads only TOP-LEVEL *.conf per conf.d and FOLLOWS symlinks (config_file.is_file()).
## REGRESSION (agy): the old `grep --recursive` diverged BOTH ways -- it SKIPPED a symlinked .conf
## privleapd loads (false negative -> preflight aborts a valid install) and MATCHED *.conf.disabled /
## nested files privleapd ignores (false positive -> preflight passes, leaprun fails ~7-30 min in).
## PRIVLEAP_CONF_BASE points the search at a fixture tree (no writes to system dirs, no root).
##
## Drives the REAL function (sourced define-only). No VM, no root, no network.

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

work="$(mktemp --directory)"
# shellcheck disable=SC2317  ## runs via the EXIT trap
cleanup() { safe-rm --recursive --force -- "${work}"; }
trap cleanup EXIT

# shellcheck disable=SC1090
source "${subject}"

pass=0; fail=0
check() { if [ "$2" -eq 0 ]; then pass=$(( pass + 1 )); printf '%s\n' "PASS: $1"; else fail=$(( fail + 1 )); printf '%s\n' "FAIL: $1"; fi; }
## $2 is the function's rc; the action must be ABSENT, i.e. a NON-zero rc is the pass.
check_absent() { local st=1; [ "$2" -ne 0 ] && st=0; check "$1" "${st}"; }

## Fixture conf.d tree + the real-config source the symlink points at (OUTSIDE conf.d, like a package
## shipping the canonical file under /usr/share and symlinking it into conf.d).
confd="${work}/root/usr/lib/privleap/conf.d"
src="${work}/share"
mkdir --parents -- "${confd}" "${src}"
## A second, EMPTY conf.d (privleapd searches /etc too): exercises the zero-*.conf-match path. The old
## printf|mapfile collection injected an empty-string element for such a dir (grep then open("") -> exit
## 2); the in-shell loop emits nothing, so every assert below implicitly guards that regression.
mkdir --parents -- "${work}/root/etc/privleap/conf.d"
export PRIVLEAP_CONF_BASE="${work}/root"

## A plain top-level *.conf -- the straightforward installed case.
printf '%s\n' '[action:plainaction]' > "${confd}/plainaction.conf"
## A SYMLINKED .conf -- privleapd follows it (is_file() True); grep --recursive would SKIP it.
printf '%s\n' '[action:linkedaction]' > "${src}/linkedaction.conf"
ln --symbolic -- "${src}/linkedaction.conf" "${confd}/linkedaction.conf"
## A *.conf.disabled -- privleapd IGNORES it (not *.conf); grep --recursive would MATCH its content.
printf '%s\n' '[action:disabledaction]' > "${confd}/disabledaction.conf.disabled"
## A nested .conf under a subdir -- privleapd does NOT recurse; grep --recursive would descend.
mkdir --parents -- "${confd}/nested"
printf '%s\n' '[action:nestedaction]' > "${confd}/nested/nestedaction.conf"
## A name privleapd's validate_id (CONFIG_FILE = [-A-Za-z0-9_]+\.conf) REJECTS -- an extra dot. privleapd
## never loads it; the top-level *.conf glob alone WOULD match it (false positive) without the name filter.
printf '%s\n' '[action:bakaction]' > "${confd}/bakaction.bak.conf"

rc=0; privleap_action_installed 'plainaction' || rc=$?
check "privleap: a plain top-level .conf action is found (rc 0)" "${rc}"

rc=0; privleap_action_installed 'linkedaction' || rc=$?
check "privleap: a SYMLINKED .conf action is found (privleapd follows symlinks; grep -r would miss)" "${rc}"

rc=0; privleap_action_installed 'disabledaction' || rc=$?
check_absent "privleap: a .conf.disabled action is NOT found (privleapd ignores it; grep -r false-matched)" "${rc}"

rc=0; privleap_action_installed 'nestedaction' || rc=$?
check_absent "privleap: a nested-subdir .conf action is NOT found (privleapd does not recurse)" "${rc}"

rc=0; privleap_action_installed 'absentaction' || rc=$?
check_absent "privleap: a genuinely absent action is NOT found (rc non-zero)" "${rc}"

rc=0; privleap_action_installed 'bakaction' || rc=$?
check_absent "privleap: an action in a validate_id-REJECTED filename (foo.bak.conf) is NOT found (privleapd skips it)" "${rc}"

## REGRESSION (coderabbit): a FIFO named *.conf with no writer. privleapd's is_file() is False for it,
## so it is never loaded; the OLD *.conf glob (no [ -f ] filter) passed it to grep as an explicit arg,
## and grep BLOCKS forever at open() on the unopened FIFO -- it sorts first ('00-'), so a real sibling
## action is never even reached. The [ -f ] filter (is_file() parity) excludes it. `timeout` turns the
## pre-fix HANG into a clean RED: fixed -> plainaction found fast (rc 0); pre-fix -> timeout (rc 124).
mkfifo -- "${confd}/00-pipe.conf"
rc=0
# shellcheck disable=SC2016  ## $1/$2 are POSITIONAL params of the CHILD bash, expanded there, not here
timeout --kill-after=5 10 "${BASH:-bash}" -c 'source -- "$1"; PRIVLEAP_CONF_BASE="$2" privleap_action_installed plainaction' \
   fifo-canary "${subject}" "${PRIVLEAP_CONF_BASE}" || rc=$?
check "privleap: a FIFO *.conf does not hang the search; a real sibling action is still found (rc 0)" "${rc}"
## Remove the FIFO before the later canaries: should the [ -f ] filter ever regress, this FIFO canary
## records the failure, but a leftover 00-pipe.conf (sorts first) would HANG the subsequent lookups at
## open() instead of letting them fail cleanly.
safe-rm --force -- "${confd}/00-pipe.conf"

## REGRESSION (codex/agy): privleapd's validate_id(CONFIG_FILE) rejects a basename over 100 chars BEFORE
## its regex, so it never loads the file. A 101-char name (96 'a' + '.conf') with a valid action must NOT
## read as installed. RED without the `[ "${#base}" -le 100 ]` guard: the *.conf glob + name regex match
## it (false-positive preflight -> leaprun fails ~7-30 min in).
longname="$(head --bytes=96 /dev/zero | tr '\0' 'a')"
printf '%s\n' '[action:toolongaction]' > "${confd}/${longname}.conf"
rc=0; privleap_action_installed 'toolongaction' || rc=$?
check_absent "privleap: an action in a >100-char filename is NOT found (privleapd's length limit)" "${rc}"

## REGRESSION (agy): privleapd uses config_dir.is_dir(follow_symlinks=False) -- a SYMLINKED conf.d dir is
## skipped. An action defined ONLY under a symlinked conf.d must NOT be found. RED without the `[ ! -L ]`
## dir guard: `[ -d ]` follows the symlink and matches (false positive).
symdir="${work}/symdir-real"
mkdir --parents -- "${symdir}" "${work}/root/usr/local/etc/privleap"
printf '%s\n' '[action:symdiraction]' > "${symdir}/symdiraction.conf"
ln --symbolic -- "${symdir}" "${work}/root/usr/local/etc/privleap/conf.d"
rc=0; privleap_action_installed 'symdiraction' || rc=$?
check_absent "privleap: an action only under a SYMLINKED conf.d dir is NOT found (is_dir follow_symlinks=False)" "${rc}"

## REGRESSION (agy): a caller with `shopt -s failglob` must not make the search abort on an EMPTY conf.d
## (etc is empty here), and the function must not LEAK its nullglob/failglob changes back to the caller.
## The child shell sets failglob + unsets nullglob, runs the function, then reports rc and its surviving
## glob state. RED pre-fix: the `*.conf` glob on the empty dir aborts under failglob and/or leaves
## nullglob ON. Expected post-fix: "0 off on" (found, nullglob still off, failglob still on).
# shellcheck disable=SC2016  ## the body runs in the CHILD bash; its $-expansions are the child's
glob_out="$("${BASH:-bash}" -c '
   shopt -u nullglob; shopt -s failglob
   source -- "$1"
   r=0; PRIVLEAP_CONF_BASE="$2" privleap_action_installed plainaction || r=$?
   ng=off; fg=off
   shopt -q nullglob && ng=on
   shopt -q failglob && fg=on
   printf "%s %s %s\n" "$r" "$ng" "$fg"
' failglob-canary "${subject}" "${PRIVLEAP_CONF_BASE}" 2>/dev/null)" || true
got=0; [ "${glob_out}" = "0 off on" ] || got=1
check "privleap: a caller's failglob neither aborts the search nor leaks glob state (got '${glob_out}')" "${got}"

printf '%s\n' "" "$(basename -- "$0"): ${pass} pass, ${fail} fail"
[ "${fail}" -eq 0 ] || exit 1
exit 0
