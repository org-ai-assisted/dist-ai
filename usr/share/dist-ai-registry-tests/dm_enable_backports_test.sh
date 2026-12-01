#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Regression test for ci/dm-enable-backports.sh, the root actuator that enables the
## trixie-backports apt suite on a provisioned sandbox target so a backports-only test dep
## (e.g. debsbom) is locatable.
##
## WHY the edges matter (all verified against real apt 3.0.4):
## - apt-get indextargets enumerates NOTHING until an update has populated the lists cache,
##   so a trixie-backports configured only in a deb822 debian.sources is INVISIBLE to the
##   guard pre-update. The enabler must refresh BEFORE probing.
## - the robust match field is $(CODENAME) (the Release file's Codename, 'trixie-backports'
##   whether the base configured the suite as 'trixie-backports' or via the 'stable-backports'
##   alias). NOT $(SUITE) (= 'stable-backports', never matches) and NOT $(RELEASE) (the
##   sources-entry suite name, which is 'stable-backports' under the alias and would miss it).
##   A guard reading the wrong field falls through and writes a SECOND stanza pinning the
##   canonical .pgp while the base pins the .gpg symlink -> APT (literal-string Signed-By
##   compare, across deb AND deb-src) HARD-FAILS apt-get update (E: Conflicting values ...
##   Signed-By) and leaves the broken .list on disk, wedging every later apt call.
## - so once trixie-backports is configured at ALL (any component/type, incl. deb-src-only),
##   the enabler must add NOTHING: writing a second, differently-keyed stanza would wedge apt.
## - self-heal: the enabler reclaims its OWN private list before the refresh, so a prior run's
##   .pgp stanza cannot wedge the update if the base later gains a .gpg backports stanza.
## - not-configured: it writes the stanza (0644, key-pinned to the canonical .pgp), THEN
##   refreshes again so the new suite is indexed.
##
## Drives the REAL script with apt-get STUBBED. The stub reproduces the behaviors the enabler
## must survive: indextargets is empty until an update has run and expands the requested
## --format placeholders to apt's REAL per-target values ($(CODENAME)=trixie-backports but
## $(SUITE)/$(RELEASE) differ under the suite alias, so a wrong-field guard is caught), and a
## Signed-By conflict fails the update. DM_BACKPORTS_LIST points at a scratch file. No source
## tree is FATAL (exit 1), not a skip. No root, no network.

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
##    placeholders to apt's real per-target values. For backports $(CODENAME)=trixie-backports
##    always, while $(RELEASE)/$(SUITE) are 'stable-backports' under the suite alias -- so a
##    guard reading the wrong field is caught. $(IDENTIFIER)/$(TARGET_OF) mark binary (Packages
##    /deb) vs source-only (Sources/deb-src).
##  - update: a Signed-By conflict (a base backports stanza pins the .gpg symlink while our
##    .list pins the .pgp real file, same URI+suite, across deb AND deb-src) HARD-FAILS
##    non-zero and does NOT refresh; otherwise it records that it ran AND whether the .list
##    existed, so a test can assert the POST-write refresh happened.
## STUB_BASE_BACKPORTS: yes = deb822 binary main backports (.gpg); stablealias = same but
## configured via the 'stable-backports' suite alias; srconly = deb-src main only; no = none.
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
    ## accept '--format VALUE' and '--format=VALUE'; shift once per iteration so a trailing
    ## bare '--format' cannot spin forever.
    while [ "$#" -gt 0 ]; do
      case "$1" in
        --format)
          fmt="${2:-}"
          shift
          ;;
        --format=*)
          fmt="${1#--format=}"
          ;;
        *)
          ;;
      esac
      shift
    done
    ## pre-update: the lists cache is empty -> apt enumerates NO targets.
    [ -s "${STUB_UPDATE_MARKER}" ] || exit 0
    rel='$(RELEASE)'
    sui='$(SUITE)'
    cod='$(CODENAME)'
    com='$(COMPONENT)'
    idf='$(IDENTIFIER)'
    tof='$(TARGET_OF)'
    emit() {  ## RELEASE SUITE CODENAME COMPONENT IDENTIFIER TARGET_OF -- expand fmt per target
      local line="${fmt}"
      line="${line//${rel}/$1}"
      line="${line//${sui}/$2}"
      line="${line//${cod}/$3}"
      line="${line//${com}/$4}"
      line="${line//${idf}/$5}"
      line="${line//${tof}/$6}"
      printf '%s\n' "${line}"
    }
    emit trixie stable trixie main Packages deb
    emit trixie-updates stable-updates trixie-updates main Packages deb
    case "${STUB_BASE_BACKPORTS:-no}" in
      yes)
        emit trixie-backports stable-backports trixie-backports main Packages deb
        ;;
      stablealias)
        emit stable-backports stable-backports trixie-backports main Packages deb
        ;;
      srconly)
        emit trixie-backports stable-backports trixie-backports main Sources deb-src
        ;;
      *) ;;
    esac
    ## a .list this enabler wrote is a BINARY (deb) trixie-backports main source.
    if [ -e "${backports_list}" ]; then
      emit trixie-backports stable-backports trixie-backports main Packages deb
    fi
    ;;
  update)
    case "${STUB_BASE_BACKPORTS:-no}" in
      yes|stablealias|srconly)
        if [ -e "${backports_list}" ] && grep --quiet -- 'debian-archive-keyring.pgp' "${backports_list}"; then
          printf '%s\n' 'E: Conflicting values set for option Signed-By regarding source http://deb.debian.org/debian trixie-backports' >&2
          exit 100
        fi
        ;;
      *) ;;
    esac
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

run_enabler() {  ## $1=STUB_BASE_BACKPORTS  $2=backports-list path  $3=update-marker path
  PATH="${stub_dir}:${PATH}" STUB_BASE_BACKPORTS="$1" STUB_UPDATE_MARKER="$3" \
    DM_BACKPORTS_LIST="$2" bash -- "${enabler}"
}

pgp_stanza='deb [signed-by=/usr/share/keyrings/debian-archive-keyring.pgp] http://deb.debian.org/debian trixie-backports main'

## assert the enabler SKIPS (configured): exits 0, writes no stanza, still refreshes.
assert_skip() {  ## $1=label  $2=base-mode
  local label="$1" base="$2"
  local list="${work_dir}/${label}.list"
  local marker="${work_dir}/${label}.update"
  local rc=0
  run_enabler "${base}" "${list}" "${marker}" || rc=$?
  if [ "${rc}" -ne 0 ]; then
    fail "${label}: enabler exited '${rc}' (want 0 -- a wrong-field or missed guard writes a conflicting stanza and wedges apt)"
  fi
  if [ -e "${list}" ]; then
    fail "${label}: a conflicting stanza was written though trixie-backports is already configured"
  fi
  if [ ! -s "${marker}" ]; then
    fail "${label}: apt-get update never ran"
  fi
}

## base ships binary main backports (the common case on our sandbox targets).
assert_skip configured-binary yes
## base configured via the 'stable-backports' suite alias: $(RELEASE)/$(SUITE) are
## 'stable-backports', only $(CODENAME) is 'trixie-backports'. CANARY for the match field.
assert_skip configured-alias stablealias
## base configured deb-src only: writing a binary stanza would hit the SAME Signed-By conflict
## (apt enforces it across deb and deb-src), so the enabler must skip, not write. CANARY.
assert_skip configured-srconly srconly

## ---- self-heal: a prior run's own .pgp list must be reclaimed before the refresh ---------
## CANARY: without the reclaim, the first apt-get update sees our .pgp list beside the base's
## .gpg stanza -> Signed-By conflict -> exit 100 -> wedged target.
list_h="${work_dir}/heal.list"
marker_h="${work_dir}/heal.update"
install --mode=0644 -- /dev/null "${list_h}"
printf '%s\n' "${pgp_stanza}" >"${list_h}"
rc_h=0
run_enabler yes "${list_h}" "${marker_h}" || rc_h=$?
if [ "${rc_h}" -ne 0 ]; then
  fail "self-heal: enabler exited '${rc_h}' (want 0 -- its own prior list must be reclaimed before the refresh)"
fi
if [ -e "${list_h}" ]; then
  fail "self-heal: the enabler's own prior list was not reclaimed (it would wedge the refresh against the base's .gpg stanza)"
fi
if [ ! -s "${marker_h}" ]; then
  fail "self-heal: apt-get update never ran"
fi

## ---- not configured: enabler writes the stanza, 0644, pinned to the canonical .pgp -------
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
