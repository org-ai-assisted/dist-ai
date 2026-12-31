#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Producer-side guard for dm-shared-apt-repo's guest-enabler delivery.
##
## 'prepare' must drop THREE files at the share root so the guest is self-contained:
##   repo-add-local, local-apt-repo-base.bsh, local-apt-repo-sources.bsh
## The last one is the fix: a guest whose installed helper-scripts predates the sources
## lib has no local copy, so repo-add-local's selfdir fallback needs it delivered beside
## it (see helper-scripts-lib-tests/repo_add_local_test.sh for the consumer side). Drop
## the delivery and the guest's 'repo-add-local kicksecure' cannot write the local stanza.
##
## Drives the REAL tool (no synthetic copy) against a fixture repo tree with the Debian
## mirror forced ABSENT (DEBIAN_MIRROR_DIR -> nonexistent), so expose_cache no-ops and the
## whole prepare path runs with no root, no mount, no network.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

script_dir="$( cd -- "$( dirname -- "${BASH_SOURCE[0]}" )" && pwd )"

## Resolve the REAL subject + its real dev libs from the checkout, else the installed tree.
subject="${script_dir}/../../bin/dm-shared-apt-repo"
[ -x "${subject}" ] || subject='/usr/bin/dm-shared-apt-repo'
repo_add_local_src="${script_dir}/../../bin/repo-add-local"
[ -r "${repo_add_local_src}" ] || repo_add_local_src='/usr/bin/repo-add-local'
base_lib_src="${script_dir}/../../libexec/dist-ai/local-apt-repo-base.bsh"
[ -r "${base_lib_src}" ] || base_lib_src='/usr/libexec/dist-ai/local-apt-repo-base.bsh'

for req in "${subject}:x" "${repo_add_local_src}:r" "${base_lib_src}:r"; do
   path="${req%:*}" mode="${req##*:}"
   if { [ "${mode}" = x ] && [ ! -x "${path}" ]; } || { [ "${mode}" = r ] && [ ! -r "${path}" ]; }; then
      printf '%s\n' "FATAL: required subject/lib missing: ${path}" >&2
      exit 1  ## required dependency absent is an environment BUG, never a skip (dist-ai R-220)
   fi
done

pass_count=0
fail_count=0
ok()  { pass_count=$(( pass_count + 1 )); printf '%s\n' "PASS: $1"; }
bad() { fail_count=$(( fail_count + 1 )); printf '%s\n' "FAIL: $1"; }

tmp="$(realpath -- "$(mktemp -d)")"
## safe-rm is a required dep (dist-ai CI installs it); || true so a cleanup failure cannot
## fire errexit inside the trap and flip the suite result.
# shellcheck disable=SC2317  # invoked via the EXIT trap, not a direct call
cleanup() { safe-rm --recursive --force -- "${tmp}" || true; }
trap cleanup EXIT

## Fixture: the per-derivative repo dir prepare requires, and a stand-in sources lib
## (the delivery copies bytes verbatim; its content is irrelevant to the mechanism).
mkdir --parents -- "${tmp}/base/aptrepo_local/kicksecure/dists/local"
sources_lib_src="${tmp}/sources-lib-fixture.bsh"
printf '%s\n' '## fixture local-apt-repo-sources.bsh' 'MARKER=delivered' > "${sources_lib_src}"

run_prepare() {
   ## $1 = sources-lib src path; runs the real tool, mirror absent. Returns its exit code.
   local rc=0
   env \
      LOCAL_APT_REPOSITORY_BASE="${tmp}/base" \
      DEBIAN_MIRROR_DIR="${tmp}/no-such-mirror" \
      REPO_ADD_LOCAL_SRC="${repo_add_local_src}" \
      LOCAL_APT_REPO_BASE_LIB_SRC="${base_lib_src}" \
      LOCAL_APT_REPO_SOURCES_LIB_SRC="$1" \
      "${subject}" prepare kicksecure >"${tmp}/out.log" 2>&1 || rc=$?
   printf '%s' "${rc}"
}

## --- the delivery happy path ---------------------------------------------------
rc="$(run_prepare "${sources_lib_src}")"
if [ "${rc}" != 0 ]; then
   bad "prepare exited ${rc} (log below)"
   sed 's/^/    /' "${tmp}/out.log"
else
   ok "prepare succeeded with the mirror absent (expose_cache no-op path)"
fi

if [ -f "${tmp}/base/repo-add-local" ]; then
   ok "delivered repo-add-local to the share root"
else
   bad "repo-add-local NOT delivered"
fi
if [ -f "${tmp}/base/local-apt-repo-base.bsh" ]; then
   ok "delivered local-apt-repo-base.bsh to the share root"
else
   bad "local-apt-repo-base.bsh NOT delivered"
fi
## the fix: the sources lib must be delivered, byte-for-byte
if [ -f "${tmp}/base/local-apt-repo-sources.bsh" ] \
   && cmp --silent -- "${sources_lib_src}" "${tmp}/base/local-apt-repo-sources.bsh"; then
   ok "delivered local-apt-repo-sources.bsh byte-for-byte (the selfdir-fallback fix)"
else
   bad "local-apt-repo-sources.bsh NOT delivered (regression: guest selfdir fallback breaks)"
fi

## --- the delivery is MANDATORY, not silently skipped ---------------------------
## Point the sources lib at a nonexistent file: prepare must DIE, never quietly omit it.
rc="$(run_prepare "${tmp}/does-not-exist.bsh")"
if [ "${rc}" != 0 ]; then
   ok "prepare dies when the sources lib is unreadable (delivery is mandatory)"
else
   bad "prepare succeeded with an unreadable sources lib -- delivery silently skipped"
fi

## --- expose mounts as root: never on the target of a symlink ---------------------
mkdir --parents -- "${tmp}/mirror" "${tmp}/bin" "${tmp}/victim"
## A mount outside the namespace of PID 1 does not reach a VM of a VBoxSVC that already runs.
cat > "${tmp}/bin/sudo" <<'EOF'
#!/bin/bash
[ "$1 $2 $3 $4 $5" = 'nsenter --target 1 --mount --' ] \
   || { printf '%s\n' "not in the host namespace: $*" >&2; exit 1; }
shift 5
exec "$@"
EOF
printf '%s\n' '#!/bin/bash' "printf '%s\\n' \"mount \$* in \${PWD}\" >> '${tmp}/mount.log'" > "${tmp}/bin/mount"
chmod +x -- "${tmp}/bin/sudo" "${tmp}/bin/mount"
run_expose() {
   local rc=0
   true > "${tmp}/mount.log"
   env PATH="${tmp}/bin:${PATH}" LOCAL_APT_REPOSITORY_BASE="${tmp}/base" DEBIAN_MIRROR_DIR="${tmp}/mirror" \
      "${subject}" expose >"${tmp}/out.log" 2>&1 || rc=$?
   printf '%s' "${rc}"
}
ln --symbolic -- "${tmp}/victim" "${tmp}/base/aptcache"
rc="$(run_expose)"
if [ "${rc}" != 0 ] && [ ! -s "${tmp}/mount.log" ]; then
   ok "expose refuses a symlink as the mount target"
else
   bad "expose with a symlink as the mount target: rc=${rc}, mounts: $(cat -- "${tmp}/mount.log")"
fi
unlink -- "${tmp}/base/aptcache"
rc="$(run_expose)"
## Relative, not canonicalized and in one command: else a symlink swapped in after the check is followed.
if [ "${rc}" = 0 ] && [ "$(cat -- "${tmp}/mount.log")" = \
   "mount --no-canonicalize --options bind,ro,nosymfollow -- ${tmp}/mirror aptcache in ${tmp}/base" ]; then
   ok "expose mounts on a real folder, without following a late symlink"
else
   bad "expose on a real folder: rc=${rc}, $(cat -- "${tmp}/out.log")"
fi
## The repo folder is a symlink only during 'cd': the path looks right again when it is checked.
cat > "${tmp}/swap-around-cd.bash" <<EOF
cd() {
   [ "\${*: -1}" = "${tmp}/base" ] || { builtin cd "\$@"; return; }
   mv -- "${tmp}/base" "${tmp}/base.real"
   ln --symbolic -- "${tmp}/victim" "${tmp}/base"
   builtin cd "\$@"
   unlink -- "${tmp}/base"
   mv -- "${tmp}/base.real" "${tmp}/base"
   true > "${tmp}/swapped"
}
EOF
rc="$(BASH_ENV="${tmp}/swap-around-cd.bash" run_expose)"
if [ "${rc}" != 0 ] && [ -e "${tmp}/swapped" ] && [ ! -s "${tmp}/mount.log" ]; then
   ok "expose refuses a repo folder that was a symlink during 'cd'"
else
   bad "expose with a symlink during 'cd': rc=${rc}, mounts: $(cat -- "${tmp}/mount.log")"
fi

## A symlink to a mount is not "already mounted": 'mount' has to see it, and refuses it.
true > "${tmp}/mount.log"
ln --symbolic -- / "${tmp}/base/to-a-mount"
PATH="${tmp}/bin:${PATH}" "${script_dir}/../../libexec/dist-ai/bind-mount-into-folder" "${tmp}/mirror" "${tmp}/base" to-a-mount
if [ -s "${tmp}/mount.log" ]; then
   ok "a symlink to a mount does not count as mounted"
else
   bad "a symlink to a mount counts as mounted"
fi

printf '%s\n' '' "${pass_count} pass, ${fail_count} fail"
[ "${fail_count}" -eq 0 ] || exit 1
exit 0
