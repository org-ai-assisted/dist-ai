#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Regression test for ci/dm-enable-backports.sh, the root/CI actuator that enables the
## trixie-backports apt suite on a test target so a backports-only test dep (e.g. debsbom)
## is locatable.
##
## WHY the edges matter (all verified against real apt 3.0.4):
## - apt-get indextargets enumerates NOTHING until an update has populated the lists cache,
##   so a trixie-backports configured only in a deb822 debian.sources is INVISIBLE to the
##   guard pre-update. The enabler must refresh BEFORE probing.
## - the correct match field is $(RELEASE) (the sources-entry suite name 'trixie-backports'),
##   NOT $(SUITE): apt's $(SUITE) is the Release file's Suite field, which for backports is
##   'stable-backports' and never equals 'trixie-backports'. A $(SUITE) guard never matches,
##   falls through, and writes a SECOND stanza pinning the canonical .pgp while the base pins
##   the .gpg symlink -> APT (literal-string Signed-By compare) HARD-FAILS apt-get update
##   (E: Conflicting values ... Signed-By) and leaves the broken .list on disk, wedging every
##   later apt call. So the enabler must detect the configured suite and add nothing.
## - a deb-src-ONLY trixie-backports stanza ($(IDENTIFIER) = Sources) does NOT make binary
##   packages locatable, so it must NOT count as configured: the guard filters to 'Packages'.
## - not-configured: it must write the stanza, 0644, key-pinned to the canonical .pgp path,
##   THEN refresh again so the new suite is indexed.
##
## Drives the REAL script with apt-get STUBBED. The stub reproduces the two behaviors the
## enabler must survive: indextargets is empty until an update has run and expands $(RELEASE)
## / $(SUITE) / $(IDENTIFIER) to apt's REAL per-target values (so a wrong-field guard is
## caught), and a Signed-By conflict fails the update. DM_BACKPORTS_LIST points at a scratch
## file. No source tree is FATAL (exit 1), not a skip. No root, no network.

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

## A stubbed 'apt-get' on PATH modelling the REAL apt 3.0.4 behavior the enabler must consult
## (no sources-file parsing of its own):
##  - indextargets enumerates NOTHING until an 'update' has populated the lists cache
##    (STUB_UPDATE_MARKER non-empty). This reproduces the pre-update race.
##  - after an update it lists the configured targets and EXPANDS the requested --format
##    placeholders to apt's real per-target values: $(RELEASE)=trixie-backports but
##    $(SUITE)=stable-backports, so a guard reading the wrong field is caught; $(IDENTIFIER)
##    distinguishes a binary 'Packages' target from a 'Sources' (deb-src-only) one.
##  - update: a Signed-By conflict (base deb822 pins the .gpg symlink for trixie-backports
##    while a second .list pins the .pgp real file) HARD-FAILS non-zero and does NOT refresh;
##    otherwise it records that it ran AND whether the .list existed at that moment, so a test
##    can assert the POST-write refresh (not only the pre-guard one) happened.
## STUB_BASE_BACKPORTS: yes = base deb822 binary backports (.gpg); srconly = deb-src only;
## no = none.
stub_dir="${work_dir}/stub"
mkdir -p -- "${stub_dir}"
cat > "${stub_dir}/apt-get" <<'STUB'
#!/bin/bash
set -o nounset
backports_list="${DM_BACKPORTS_LIST:-}"
case "${1:-}" in
  indextargets)
    shift
    fmt=''
    while [ "$#" -gt 0 ]; do
      case "$1" in
        --format)
          fmt="${2:-}"
          shift 2
          ;;
        *)
          shift
          ;;
      esac
    done
    ## pre-update: the lists cache is empty -> apt enumerates NO targets.
    [ -s "${STUB_UPDATE_MARKER}" ] || exit 0
    rel='$(RELEASE)'
    sui='$(SUITE)'
    idf='$(IDENTIFIER)'
    tof='$(TARGET_OF)'
    emit() {  ## $1=RELEASE $2=SUITE $3=IDENTIFIER $4=TARGET_OF -- expand fmt for one target
      local line="${fmt}"
      line="${line//${rel}/$1}"
      line="${line//${sui}/$2}"
      line="${line//${idf}/$3}"
      line="${line//${tof}/$4}"
      printf '%s\n' "${line}"
    }
    emit trixie stable Packages deb
    emit trixie-updates stable-updates Packages deb
    case "${STUB_BASE_BACKPORTS:-no}" in
      yes)
        emit trixie-backports stable-backports Packages deb
        ;;
      srconly)
        emit trixie-backports stable-backports Sources deb-src
        ;;
      *) ;;
    esac
    ## a .list this enabler wrote is a BINARY (deb) trixie-backports source.
    if [ -e "${backports_list}" ]; then
      emit trixie-backports stable-backports Packages deb
    fi
    ;;
  update)
    if [ "${STUB_BASE_BACKPORTS:-no}" = 'yes' ] && [ -e "${backports_list}" ] \
       && grep --quiet -- 'debian-archive-keyring.pgp' "${backports_list}"; then
      printf '%s\n' 'E: Conflicting values set for option Signed-By regarding source http://deb.debian.org/debian trixie-backports' >&2
      exit 100
    fi
    if [ -e "${backports_list}" ]; then
      printf 'ran list=yes\n' >> "${STUB_UPDATE_MARKER}"
    else
      printf 'ran list=no\n' >> "${STUB_UPDATE_MARKER}"
    fi
    ;;
  *) ;;
esac
STUB
chmod +x -- "${stub_dir}/apt-get"

run_enabler() {  ## $1=STUB_BASE_BACKPORTS (yes|srconly|no)  $2=backports-list path  $3=marker
  PATH="${stub_dir}:${PATH}" STUB_BASE_BACKPORTS="$1" STUB_UPDATE_MARKER="$3" \
    DM_BACKPORTS_LIST="$2" bash -- "${enabler}"
}

pgp_stanza='deb [signed-by=/usr/share/keyrings/debian-archive-keyring.pgp] http://deb.debian.org/debian trixie-backports main'

## ---- base deb822 binary backports: the enabler must NOT write a conflicting stanza -------
## CANARY: a $(SUITE) guard (old code) never matches 'trixie-backports' (apt reports
## 'stable-backports'), falls through, writes the .pgp stanza, and the update HARD-FAILS.
list_a="${work_dir}/a.list"
marker_a="${work_dir}/a.update"
rc_a=0
run_enabler yes "${list_a}" "${marker_a}" || rc_a=$?
if [ "${rc_a}" -ne 0 ]; then
  fail "deb822 base: enabler exited '${rc_a}' (want 0 -- a wrong-field guard writes a conflicting stanza and wedges apt)"
fi
if [ -e "${list_a}" ]; then
  fail "deb822 base: a conflicting .pgp stanza was written though the base already configures binary trixie-backports"
fi
if [ ! -s "${marker_a}" ]; then
  fail "deb822 base: apt-get update never ran"
fi

## ---- deb-src-only base: binary backports still unconfigured, so it MUST write -----------
## CANARY: a guard matching bare $(RELEASE) (no 'Packages' filter) would wrongly skip.
list_c="${work_dir}/c.list"
marker_c="${work_dir}/c.update"
rc_c=0
run_enabler srconly "${list_c}" "${marker_c}" || rc_c=$?
if [ "${rc_c}" -ne 0 ]; then
  fail "deb-src-only base: enabler exited '${rc_c}' (want 0)"
fi
if [ ! -f "${list_c}" ]; then
  fail "deb-src-only base: binary stanza not written though only a deb-src trixie-backports is configured"
elif ! grep --quiet -- 'trixie-backports main' "${list_c}"; then
  fail "deb-src-only base: written stanza missing the trixie-backports suite: $(cat -- "${list_c}")"
fi

## ---- re-run with our own list present: idempotent, no reclaim, no conflict --------------
list_d="${work_dir}/d.list"
marker_d="${work_dir}/d.update"
install --mode=0644 /dev/null "${list_d}"
printf '%s\n' "${pgp_stanza}" >"${list_d}"
rc_d=0
run_enabler no "${list_d}" "${marker_d}" || rc_d=$?
if [ "${rc_d}" -ne 0 ]; then
  fail "re-run: enabler exited '${rc_d}' (want 0 -- our own prior list must be detected, not rewritten)"
fi
if [ ! -e "${list_d}" ]; then
  fail "re-run: our own backports list was removed (should be left in place and detected)"
fi
if [ ! -s "${marker_d}" ]; then
  fail "re-run: apt-get update never ran"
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
## The refresh must run AFTER the stanza is written (not only the pre-guard refresh), or the
## new suite stays unindexed and the backports-only dep is unlocatable.
if ! grep --quiet -- 'list=yes' "${marker_b}"; then
  fail "not-configured path did not refresh the apt index AFTER writing the stanza: $(cat -- "${marker_b}")"
fi

if [ "${failures}" -ne 0 ]; then
  printf '%s\n' "dm-enable-backports-test: ${failures} failure(s)" >&2
  exit 1
fi
printf '%s\n' 'dm-enable-backports-test: all assertions passed'
