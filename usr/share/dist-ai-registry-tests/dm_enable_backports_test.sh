#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Regression test for ci/dm-enable-backports.sh, the root/CI actuator that enables the
## trixie-backports apt suite on a test target so a backports-only test dep (e.g. debsbom)
## is locatable.
##
## WHY the edges matter:
## - already-configured: a base image that ALREADY ships trixie-backports pins Signed-By to
##   the canonical debian-archive-keyring.pgp. APT compares Signed-By as a LITERAL string, so
##   a SECOND stanza for the same (URI,suite) pinning the .gpg symlink HARD-FAILS apt-get
##   update (E: Conflicting values ... Signed-By) and leaves the broken .list on disk, wedging
##   every later apt call. The enabler must detect the configured suite and add nothing.
## - not-configured: it must write the stanza, 0644, key-pinned to the canonical .pgp path.
##
## Drives the REAL script with apt-get STUBBED (so no root/network) and DM_BACKPORTS_LIST
## pointed at a scratch file. No source tree is FATAL (exit 1), not a skip. No root, no network.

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

## A stubbed 'apt-get' on PATH: 'indextargets' prints the suites named in STUB_SUITES (one per
## line), 'update' records that it ran, everything else is a no-op. The enabler must consult the
## real apt (no sources-file parsing of our own) AND still refresh regardless of the branch taken.
stub_dir="${work_dir}/stub"
mkdir -p -- "${stub_dir}"
cat > "${stub_dir}/apt-get" <<'STUB'
#!/bin/bash
set -o nounset
case "${1:-}" in
  indextargets) printf '%s' "${STUB_SUITES:-}" ;;
  update) printf 'ran\n' >> "${STUB_UPDATE_MARKER}" ;;
  *) ;;
esac
STUB
chmod +x -- "${stub_dir}/apt-get"

run_enabler() {  ## $1=STUB_SUITES value  $2=backports-list path  $3=update-marker path
  PATH="${stub_dir}:${PATH}" STUB_SUITES="$1" STUB_UPDATE_MARKER="$3" \
    DM_BACKPORTS_LIST="$2" bash -- "${enabler}"
}

## ---- already configured: enabler must NOT write a second (conflicting) stanza -----------
list_a="${work_dir}/a.list"
marker_a="${work_dir}/a.update"
rc_a=0
run_enabler $'trixie\ntrixie-updates\ntrixie-backports' "${list_a}" "${marker_a}" || rc_a=$?
if [ "${rc_a}" -ne 0 ]; then
  fail "already-configured path exited '${rc_a}' (want 0)"
fi
if [ -e "${list_a}" ]; then
  fail "a second trixie-backports stanza was written despite it already being configured (Signed-By conflict risk)"
fi
if [ ! -s "${marker_a}" ]; then
  fail "already-configured path skipped the apt-get update refresh"
fi

## ---- not configured: enabler writes the stanza, 0644, pinned to the canonical .pgp ------
list_b="${work_dir}/b.list"
marker_b="${work_dir}/b.update"
rc_b=0
run_enabler $'trixie\ntrixie-updates' "${list_b}" "${marker_b}" || rc_b=$?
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
