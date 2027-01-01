#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Drives the REAL repo-add-local (dist-ai usr/bin) end to end with
## --repo-dir against a fake local repo. The root check (id) and apt-get are
## PATH-stubbed, and the sources file is written into a temp dir via the tool's
## REPO_ADD_LOCAL_SOURCES_LIST_D env seam -- so no root, no network, and nothing
## touches the real /etc/apt. Asserts the tool emits the SHARED generator's exact
## [trusted=yes] stanza to local-apt-repo-srv.sources and runs 'apt-get update';
## canary: a repo missing dists/local is refused non-zero.

## style-ok: no-safe-rm (rm -rf of our own mktemp work dir only)

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

[ -v HELPER_SCRIPTS_REPO ] || HELPER_SCRIPTS_REPO=""
## repo-add-local is a dist-ai tool (dev-only, not shipped); its stanza LIBRARY stays in
## helper-scripts. Resolve the SUBJECT from this dist-ai checkout, the LIBRARY (and the
## HELPER_SCRIPTS_PATH the subject sources it through) from helper-scripts.
if [ -n "${DIST_AI_REPO:-}" ]; then
   subject="${DIST_AI_REPO}/usr/bin/repo-add-local"
else
   test_dir="$( cd -- "$( dirname -- "${BASH_SOURCE[0]}" )" && pwd )"
   subject="${test_dir}/../../bin/repo-add-local"
   [ -x "${subject}" ] || subject="/usr/bin/repo-add-local"
fi
if [ -n "${HELPER_SCRIPTS_REPO}" ]; then
   lib="${HELPER_SCRIPTS_REPO}/usr/libexec/helper-scripts/local-apt-repo-sources.bsh"
   hs_path="${HELPER_SCRIPTS_REPO}"
else
   lib="/usr/libexec/helper-scripts/local-apt-repo-sources.bsh"
   hs_path=""
fi

if [ ! -x "${subject}" ]; then
   printf '%s\n' "FATAL: repo-add-local not executable at '${subject}'; set HELPER_SCRIPTS_REPO or install helper-scripts." >&2
   exit 1
fi
if [ ! -r "${lib}" ]; then
   printf '%s\n' "FATAL: local-apt-repo-sources.bsh not readable at '${lib}'." >&2
   exit 1
fi
## repo-add-local's Debian-base stanza lib is a dist-ai sibling of the subject
## (usr/libexec/dist-ai); point the subject at it explicitly so the mnt base-cache case runs
## regardless of layout (REPO_ADD_LOCAL_BASE_LIB is repo-add-local's own resolution seam).
base_lib="$(cd -- "$(dirname -- "${subject}")" && pwd)/../libexec/dist-ai/local-apt-repo-base.bsh"
if [ ! -r "${base_lib}" ]; then
   printf '%s\n' "FATAL: local-apt-repo-base.bsh not readable at '${base_lib}'; set DIST_AI_REPO or install dist-ai." >&2
   exit 1
fi

# shellcheck disable=SC1090
source "${lib}"

pass_count=0
fail_count=0
ok() { pass_count=$(( pass_count + 1 )); printf '%s\n' "PASS: $1"; }
bad() { fail_count=$(( fail_count + 1 )); printf '%s\n' "FAIL: $1"; }

tmp="$(mktemp --directory)"
## Best-effort: a cleanup failure must not fire errexit in the trap and flip a
## passing case to a non-zero exit (the suite runner keys on the exit code).
cleanup() { safe-rm --recursive --force -- "${tmp}" || true; }
## safe-rm is a required dep (dist-ai CI installs it); the cleanup trap's
## 'safe-rm ... || true' tolerates a runtime rm failure but would also MASK
## safe-rm being absent -- assert it up front so a missing dep fails loud.
if ! type -P safe-rm >/dev/null 2>&1; then
   printf '%s\n' "FATAL: safe-rm not on PATH" >&2
   exit 1
fi

trap cleanup EXIT

## Fixtures: a fake 'local' repo, a sources dir, PATH stubs (root/network actions).
mkdir --parents -- "${tmp}/repo/dists/local" "${tmp}/sources" "${tmp}/prefs" "${tmp}/stubs" "${tmp}/apt"
printf '%s\n' '#!/bin/bash' 'printf %s\\n 0' > "${tmp}/stubs/id"
printf '%s\n' '#!/bin/bash' "printf '%s\\n' \"apt-get \$*\" >> \"${tmp}/apt/log\"" > "${tmp}/stubs/apt-get"
chmod +x -- "${tmp}/stubs/id" "${tmp}/stubs/apt-get"

## --- happy path: --repo-dir, kicksecure, srv location --------------------------
rc=0
PATH="${tmp}/stubs:${PATH}" \
   REPO_ADD_LOCAL_SOURCES_LIST_D="${tmp}/sources" \
   REPO_ADD_LOCAL_PREFERENCES_D="${tmp}/prefs" \
   HELPER_SCRIPTS_PATH="${hs_path}" \
   "${subject}" --repo-dir "${tmp}/repo" kicksecure >/dev/null 2>&1 || rc=$?
if [ "${rc}" -eq 0 ]; then
   ok "runs clean with --repo-dir against a valid repo"
else
   bad "exited ${rc} on a valid repo"
fi

sources_file="${tmp}/sources/local-apt-repo-srv.sources"
if [ -f "${sources_file}" ]; then
   ok "wrote the srv-location sources file (${sources_file##*/})"
else
   bad "did not write ${sources_file}"
fi

## Drift guard: the file is EXACTLY the shared generator's stanza.
expected="$(local_apt_repo_sources_stanza "file:${tmp}/repo" "local")"
if [ -f "${sources_file}" ] && [ "$(cat -- "${sources_file}")" = "${expected}" ]; then
   ok "sources file matches the shared stanza generator verbatim"
else
   bad "sources file diverges from the shared stanza generator"
fi

## It only ENABLES the repo (writes the stanza); running apt-get is the caller's
## job, so the stubbed apt-get must NOT have been invoked.
if [ ! -e "${tmp}/apt/log" ]; then
   ok "does NOT run apt-get (enabling only)"
else
   bad "ran apt-get (not its task): $(cat -- "${tmp}/apt/log")"
fi

## NO pin preferences file: the caller points the upgrade at the local sources only, so there is
## nothing to pin. Assert the prefs dir stays empty (a reintroduced pin is a regression).
if [ -z "$(ls -A -- "${tmp}/prefs" 2>/dev/null)" ]; then
   ok "wrote no apt preferences pin (local-sources-only upgrade needs none)"
else
   bad "wrote an unexpected pin to ${tmp}/prefs: $(ls -- "${tmp}/prefs")"
fi

## --- mnt location + Debian-base mirror: resident-component base sources (no pin) -----------------
## Drive the mnt path via the REPO_ADD_LOCAL_GUEST_MOUNT seam (fixture, no real mountpoint): a
## derivative 'local' repo PLUS an aptcache whose 'debian' nick offers main (RESIDENT, via the
## COMPRESSED index a real mirror stores -- the F1 path) + contrib (OFFERED but ABSENT on disk)
## for the host codename. Expect base sources with ONLY the resident component, not Trusted:yes.
mnt_cn="$( . /etc/os-release 2>/dev/null || true; printf '%s' "${VERSION_CODENAME:-trixie}" )"
mnt_arch="$(dpkg --print-architecture 2>/dev/null || printf '%s' amd64)"
mnt_dists="${tmp}/mnt/aptcache/debian/dists/${mnt_cn}"
mkdir --parents -- \
   "${tmp}/mnt/aptrepo_local/whonix/dists/local" \
   "${mnt_dists}/main/binary-${mnt_arch}" \
   "${tmp}/mnt-sources" "${tmp}/mnt-prefs"
mnt_mh="$(printf '%s' mainidx | sha256sum | cut -d' ' -f1)"
mnt_ch="$(printf '%s' contribidx | sha256sum | cut -d' ' -f1)"
## main resident via the NON-EMPTY compressed index ONLY (no uncompressed Packages, no by-hash --
## the real mirror form); contrib is offered by InRelease but has no index on disk, so it must be
## excluded.
printf '%s' idx > "${mnt_dists}/main/binary-${mnt_arch}/Packages.gz"
printf '%s' idx > "${mnt_dists}/main/binary-${mnt_arch}/Packages.xz"
printf '%s\n' "SHA256:" \
   " ${mnt_mh} 12345 main/binary-${mnt_arch}/Packages" \
   " ${mnt_ch} 6789 contrib/binary-${mnt_arch}/Packages" \
   > "${mnt_dists}/InRelease"
chmod 0644 -- "${mnt_dists}/InRelease"

rc=0
PATH="${tmp}/stubs:${PATH}" \
   REPO_ADD_LOCAL_GUEST_MOUNT="${tmp}/mnt" \
   REPO_ADD_LOCAL_SOURCES_LIST_D="${tmp}/mnt-sources" \
   REPO_ADD_LOCAL_PREFERENCES_D="${tmp}/mnt-prefs" \
   HELPER_SCRIPTS_PATH="${hs_path}" \
   REPO_ADD_LOCAL_BASE_LIB="${base_lib}" \
   "${subject}" whonix >/dev/null 2>&1 || rc=$?
if [ "${rc}" -eq 0 ]; then
   ok "runs clean in the mnt case with an aptcache present"
else
   bad "exited ${rc} in the mnt+aptcache case"
fi

base_sources="${tmp}/mnt-sources/local-apt-repo-base-mnt.sources"
if [ -f "${base_sources}" ] \
   && grep --quiet --fixed-strings "URIs: file:${tmp}/mnt/aptcache/debian" -- "${base_sources}" \
   && grep --quiet "^Suites: ${mnt_cn}$" -- "${base_sources}" \
   && grep --quiet '^Components: main$' -- "${base_sources}" \
   && grep --quiet "^Architectures: ${mnt_arch}$" -- "${base_sources}"; then
   ok "mnt: wrote Debian-base sources for the cache-resident component (main), arch-restricted"
else
   bad "mnt: base sources missing or wrong$( [ -f "${base_sources}" ] && printf '%s' " -- $(cat -- "${base_sources}")" )"
fi
## CANARY: the offered-but-uncached contrib must NOT appear, and the base source must NOT be Trusted.
if [ -f "${base_sources}" ] && ! grep --quiet 'contrib' -- "${base_sources}" && ! grep --quiet 'Trusted:' -- "${base_sources}"; then
   ok "mnt canary: offered-but-uncached contrib excluded; base source not Trusted:yes"
else
   bad "mnt canary: base source included an uncached component or Trusted:yes"
fi
if [ -z "$(ls -A -- "${tmp}/mnt-prefs" 2>/dev/null)" ]; then
   ok "mnt: wrote no apt preferences pin"
else
   bad "mnt: wrote an unexpected pin: $(ls -- "${tmp}/mnt-prefs")"
fi

## A vboxsf mount shows every file as 0640: '_apt' cannot unpack the mirror's indexes there, so the
## base must stay on its configured sources or 'apt-get update' fails.
chmod 0640 -- "${mnt_dists}/InRelease"
mkdir --parents -- "${tmp}/vboxsf-sources"
## Left over from a run when the mirror was readable: must go, or apt keeps using it.
printf '%s\n' 'stale' > "${tmp}/vboxsf-sources/local-apt-repo-base-mnt.sources"
rc=0
PATH="${tmp}/stubs:${PATH}" \
   REPO_ADD_LOCAL_GUEST_MOUNT="${tmp}/mnt" \
   REPO_ADD_LOCAL_SOURCES_LIST_D="${tmp}/vboxsf-sources" \
   HELPER_SCRIPTS_PATH="${hs_path}" \
   REPO_ADD_LOCAL_BASE_LIB="${base_lib}" \
   "${subject}" whonix >/dev/null 2>&1 || rc=$?
if [ "${rc}" -eq 0 ] && [ -f "${tmp}/vboxsf-sources/local-apt-repo-mnt.sources" ] \
   && [ ! -e "${tmp}/vboxsf-sources/local-apt-repo-base-mnt.sources" ]; then
   ok "mnt: a mirror that '_apt' cannot read is not added, the derivative repo is"
else
   bad "mnt: unreadable mirror (exit ${rc}): $(ls -- "${tmp}/vboxsf-sources")"
fi

## --- canary: a repo WITHOUT dists/local is refused -----------------------------
mkdir --parents -- "${tmp}/empty"
rc=0
PATH="${tmp}/stubs:${PATH}" \
   REPO_ADD_LOCAL_SOURCES_LIST_D="${tmp}/sources" \
   HELPER_SCRIPTS_PATH="${hs_path}" \
   "${subject}" --repo-dir "${tmp}/empty" kicksecure >/dev/null 2>&1 || rc=$?
if [ "${rc}" -ne 0 ]; then
   ok "canary: refuses a repo missing dists/local (exit ${rc})"
else
   bad "canary: accepted a repo with no dists/local"
fi

## --- regression: sources-lib resolved BESIDE the script (old-guest upgrade) --------------------
## repo-add-local exists to enable the local repo on a guest being UPGRADED from a base whose
## INSTALLED helper-scripts predates local-apt-repo-sources.bsh: the lib is then neither at the
## installed absolute path nor reachable via HELPER_SCRIPTS_PATH -- only the copy dm-shared-apt-repo
## delivers BESIDE the script. Assert the selfdir fallback finds it. CANARY: the pre-fix hard
## source (${HELPER_SCRIPTS_PATH}/usr/libexec/helper-scripts/local-apt-repo-sources.bsh) cannot see
## a beside-script copy, so with both other candidates absent this case FAILS on the old code.
mkdir --parents -- "${tmp}/enabler" "${tmp}/no-hs" "${tmp}/sel-sources"
cp -- "${subject}" "${tmp}/enabler/repo-add-local"
cp -- "${lib}" "${tmp}/enabler/local-apt-repo-sources.bsh"
rc=0
env -u REPO_ADD_LOCAL_SOURCES_LIB \
   PATH="${tmp}/stubs:${PATH}" \
   REPO_ADD_LOCAL_SOURCES_LIST_D="${tmp}/sel-sources" \
   HELPER_SCRIPTS_PATH="${tmp}/no-hs" \
   "${tmp}/enabler/repo-add-local" --repo-dir "${tmp}/repo" kicksecure >/dev/null 2>&1 || rc=$?
sel_file="${tmp}/sel-sources/local-apt-repo-srv.sources"
if [ "${rc}" -eq 0 ] && [ -f "${sel_file}" ]; then
   ok "selfdir fallback: beside-script sources-lib resolves (old-guest upgrade), stanza written"
else
   bad "selfdir fallback: exited ${rc}, stanza $( [ -f "${sel_file}" ] && printf '%s' present || printf '%s' absent )"
fi

printf '%s\n' ""
printf '%s\n' "===== repo_add_local: ${pass_count} pass, ${fail_count} fail ====="
[ "${fail_count}" -eq 0 ]
