#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Regression test for ci/dm-enable-backports.sh, the root/CI actuator that enables the
## trixie-backports apt suite on a test target so a backports-only test dep (e.g. debsbom)
## is locatable.
##
## WHY the edges matter:
## - already-configured via deb822, PRE-UPDATE: a base image that ships trixie-backports in
##   its deb822 debian.sources pins Signed-By to the .gpg SYMLINK. apt-get indextargets'
##   $(SUITE) is sourced from CACHED Release info, which is ABSENT on a fresh target that has
##   not yet run update -- so the suite is INVISIBLE to a naive guard pre-update. If the guard
##   then falls through and writes a SECOND stanza pinning the canonical .pgp real file, APT
##   (literal-string Signed-By compare, no symlink canonicalization) HARD-FAILS apt-get update
##   (E: Conflicting values ... Signed-By) and leaves the broken .list on disk, wedging every
##   later apt call. The enabler must detect the configured suite and add nothing.
## - recovery: a prior run's leftover conflicting .pgp .list must be reclaimed BEFORE the
##   refresh, or it wedges the very update the enabler depends on.
## - not-configured: it must write the stanza, 0644, key-pinned to the canonical .pgp path.
##
## Drives the REAL script with apt-get STUBBED (so no root/network) and DM_BACKPORTS_LIST
## pointed at a scratch file. The stub models the two behaviors the enabler must survive:
## $(SUITE) is empty until an update has run, and a Signed-By conflict fails the update.
## No source tree is FATAL (exit 1), not a skip. No root, no network.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

[ -v TMP ] || TMP=/tmp

script_dir="$(dirname -- "$(readlink --canonicalize -- "$0")")"

repo="${DIST_AI_REPO:-}"
if [ -z "${repo}" ]; then
  candidate="${script_dir}/../../.."
  if [ -f "${candidate}/ci/dm-enable-backports.sh" ] && [ -d "${candidate}/debian" ]; then
    repo="$(cd -- "${candidate}" && pwd)"
  fi
fi

if [ -z "${repo}" ] || [ ! -f "${repo}/ci/dm-enable-backports.sh" ]; then
  printf '%s\n' 'FATAL: dm-enable-backports-test: no dist-ai source tree (set DIST_AI_REPO).' >&2
  exit 1
fi

enabler="${repo}/ci/dm-enable-backports.sh"

work_dir="$(mktemp --directory -- "${TMP}/dm-enable-backports-test.XXXXXX")"

## Reached only via the EXIT trap; shellcheck cannot see that path (SC2317).
# shellcheck disable=SC2317
cleanup_work_dir() {
  local rc=$?
  ## safe-rm is a required dependency; a cleanup failure is FATAL, not swallowed, while the
  ## real test-exit code captured above is preserved.
  if ! safe-rm --recursive --force -- "${work_dir}"; then
    printf '%s\n' 'FATAL: safe-rm cleanup failed (safe-rm is a required dependency)' >&2
    rc=1
  fi
  exit "${rc}"
}
trap cleanup_work_dir EXIT

failures=0
fail() {
  printf '%s\n' "FAIL: $1" >&2
  failures=$(( failures + 1 ))
}

## A stubbed 'apt-get' on PATH modelling the REAL behavior the enabler must survive (the
## enabler must consult the real apt -- no sources-file parsing of its own):
##  - indextargets: $(SUITE) comes from CACHED Release info -> EMPTY until an update has run,
##    even for a suite configured ONLY in a deb822 debian.sources (STUB_BASE_BACKPORTS=yes).
##    This reproduces the pre-update race. After an update it enumerates the configured suites
##    (base deb822 + any .list present).
##  - update: a Signed-By conflict (base deb822 pins the .gpg symlink for trixie-backports
##    while a second .list pins the .pgp real file) makes apt-get update HARD-FAIL non-zero and
##    does NOT refresh the cache -- exactly the wedge a missed guard triggers. Otherwise it
##    records that it ran (the update-marker gates indextargets' post-update visibility).
stub_dir="${work_dir}/stub"
mkdir -p -- "${stub_dir}"
cat > "${stub_dir}/apt-get" <<'STUB'
#!/bin/bash
set -o nounset
backports_list="${DM_BACKPORTS_LIST:-}"
case "${1:-}" in
  indextargets)
    ## pre-update: no cached Release info -> nothing (the race this test reproduces).
    [ -s "${STUB_UPDATE_MARKER}" ] || exit 0
    printf '%s\n' 'trixie' 'trixie-updates'
    if [ "${STUB_BASE_BACKPORTS:-no}" = 'yes' ] || [ -e "${backports_list}" ]; then
      printf '%s\n' 'trixie-backports'
    fi
    ;;
  update)
    if [ "${STUB_BASE_BACKPORTS:-no}" = 'yes' ] && [ -e "${backports_list}" ] \
       && grep --quiet -- 'debian-archive-keyring.pgp' "${backports_list}"; then
      printf '%s\n' 'E: Conflicting values set for option Signed-By regarding source http://deb.debian.org/debian trixie-backports' >&2
      exit 100
    fi
    printf 'ran\n' >> "${STUB_UPDATE_MARKER}"
    ;;
  *) ;;
esac
STUB
chmod +x -- "${stub_dir}/apt-get"

run_enabler() {  ## $1=STUB_BASE_BACKPORTS (yes|no)  $2=backports-list path  $3=update-marker path
  PATH="${stub_dir}:${PATH}" STUB_BASE_BACKPORTS="$1" STUB_UPDATE_MARKER="$3" \
    DM_BACKPORTS_LIST="$2" bash -- "${enabler}"
}

## ---- pre-update deb822 base: the enabler must NOT write a conflicting second stanza -------
## CANARY: on the current/broken code the pre-update indextargets is empty, the guard misses
## the deb822-configured suite, a .pgp stanza is written, and the next update HARD-FAILS.
list_a="${work_dir}/a.list"
marker_a="${work_dir}/a.update"
rc_a=0
run_enabler yes "${list_a}" "${marker_a}" || rc_a=$?
if [ "${rc_a}" -ne 0 ]; then
  fail "pre-update deb822 base: enabler exited '${rc_a}' (want 0 -- the pre-update indextargets race must not wedge apt)"
fi
if [ -e "${list_a}" ]; then
  fail "pre-update deb822 base: a conflicting .pgp stanza was written though the base already configures trixie-backports via deb822"
fi
if [ ! -s "${marker_a}" ]; then
  fail "pre-update deb822 base: apt-get update never ran"
fi

## ---- recovery: a prior run's conflicting .pgp .list must be reclaimed first --------------
list_c="${work_dir}/c.list"
marker_c="${work_dir}/c.update"
## Simulate the leftover a prior buggy run wrote: a .pgp stanza conflicting with the deb822 base.
install --mode=0644 /dev/null "${list_c}"
printf '%s\n' \
  'deb [signed-by=/usr/share/keyrings/debian-archive-keyring.pgp] http://deb.debian.org/debian trixie-backports main' \
  >"${list_c}"
rc_c=0
run_enabler yes "${list_c}" "${marker_c}" || rc_c=$?
if [ "${rc_c}" -ne 0 ]; then
  fail "recovery: enabler exited '${rc_c}' (want 0 -- a prior conflicting .list must be reclaimed, not wedge the refresh)"
fi
if [ -e "${list_c}" ]; then
  fail "recovery: a prior conflicting .pgp .list was not reclaimed (it would wedge every later apt call)"
fi
if [ ! -s "${marker_c}" ]; then
  fail "recovery: apt-get update never ran"
fi

## ---- not configured: enabler writes the stanza, 0644, pinned to the canonical .pgp ------
list_b="${work_dir}/b.list"
marker_b="${work_dir}/b.update"
rc_b=0
run_enabler no "${list_b}" "${marker_b}" || rc_b=$?
if [ "${rc_b}" -ne 0 ]; then
  fail "not-configured path exited '${rc_b}' (want 0)"
fi
if [ ! -f "${list_b}" ]; then
  fail "not-configured path did not write the trixie-backports stanza"
else
  if ! grep --quiet -- 'trixie-backports main' "${list_b}"; then
    fail "written stanza missing the trixie-backports suite: $(cat -- "${list_b}")"
  fi
  if ! grep --quiet -- 'signed-by=/usr/share/keyrings/debian-archive-keyring.pgp' "${list_b}"; then
    fail "written stanza not pinned to the canonical debian-archive-keyring.pgp: $(cat -- "${list_b}")"
  fi
  mode="$(stat --format='%a' -- "${list_b}")"
  if [ "${mode}" != '644' ]; then
    fail "written stanza mode '${mode}' (want 644 -- world-writable-window guard)"
  fi
fi
if [ ! -s "${marker_b}" ]; then
  fail "not-configured path skipped the apt-get update refresh"
fi

if [ "${failures}" -ne 0 ]; then
  printf '%s\n' "dm-enable-backports-test: ${failures} failure(s)" >&2
  exit 1
fi
printf '%s\n' 'dm-enable-backports-test: all assertions passed'
