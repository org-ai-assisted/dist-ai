#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## REGRESSION TEST for the spool symlink confused-deputy: a same-uid process can
## plant a symlink at a spool path; the unconfined daemon then 'cat's the victim
## the symlink points at (leak into the GUI/argv), or a write redirects onto a
## victim. The fix mounts a dedicated nosymfollow tmpfs over the spool
## (/run/user/<uid>/msgcollector), so the kernel refuses to follow ANY symlink on
## it (ELOOP), for every process, on read AND write.
##
## The helper itself runs as ROOT over a user-writable parent (/run/user/<uid>),
## so a same-uid process can pre-plant a symlink AT the spool path to steer root's
## mkdir/mount at an arbitrary target (local privilege escalation). This also
## regression-tests that the helper REFUSES such a symlink and never touches its
## target.
##
## Runs the REAL mount helper (usr/libexec/msgcollector/msgcollector-spool-mount)
## inside a rootless user+mount namespace (unshare --map-root-user --mount), so no
## real root is needed. Asserts: (1) the helper mounts the spool with nosymfollow;
## (2) a symlink planted in the real spool is NOT followed on read; (3) the bare
## nosymfollow mechanism refuses a symlink read AND write, while a PLAIN tmpfs
## DOES follow it (canary -- proves nosymfollow is what blocks, not a broken test);
## (4) the helper rejects a non-numeric uid and no-ops on a missing runtime dir;
## (5) LPE: a pre-planted spool symlink to a victim dir is REFUSED and the victim
## is left untouched (mode/owner unchanged, nothing mounted on it); (6) a spool
## symlink to an existing mountpoint is REFUSED (no findmnt-resolve bypass);
## (7) fail-open: a mount failure leaves NO root-owned spool (folder_init must be
## free to recreate it user-owned, else the session is locked out with EACCES);
## (8) mechanism: the helper mounts onto /proc/self/fd of the pinned dir, so a
## concurrent rmdir+symlink cannot redirect root's mount -- mounting via the fd of
## a deleted inode FAILS.
## Canaried: dropping 'nosymfollow' flips 1-2; dropping the mkdir-fail-on-exist /
## symlink-refusal guard flips 5-6 (the helper then chmods/mounts the victim).
##
## Needs user+mount namespaces; where unavailable the core lane skips (the
## sandbox/e2e lane has them).

set -o errexit
set -o nounset
set -o errtrace
set -o pipefail
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

[ -v MSGCOLLECTOR_REPO ] || MSGCOLLECTOR_REPO=""
helper="${MSGCOLLECTOR_REPO}/usr/libexec/msgcollector/msgcollector-spool-mount"

if [ ! -x "${helper}" ]; then
  printf '%s\n' "$0: FATAL: mount helper not executable at '${helper}'" >&2
  printf '%s\n' "$0: set MSGCOLLECTOR_REPO to a msgcollector checkout, or install the package" >&2
  exit 1
fi

## The helper is source-able and sources helper-scripts' check_runtime.bsh
## (was_executed). Required dep -> FATAL if absent, never a skip.
[ -v HELPER_SCRIPTS_PATH ] || HELPER_SCRIPTS_PATH=""
export HELPER_SCRIPTS_PATH
check_runtime="${HELPER_SCRIPTS_PATH}/usr/libexec/helper-scripts/check_runtime.bsh"
if [ ! -r "${check_runtime}" ]; then
  printf '%s\n' "$0: FATAL: helper-scripts check_runtime.bsh not found at '${check_runtime}'" >&2
  printf '%s\n' "$0: set HELPER_SCRIPTS_PATH to a helper-scripts checkout (CI: dist-ai-tests.helper-scripts: true)" >&2
  exit 1
fi

## Probe that a rootless user+mount namespace can actually be created AND can
## mount a nosymfollow tmpfs (both the namespace and the kernel/util-linux
## feature are required).
## SC2016: the body is LITERAL -- its expansions run in the inner namespaced
## bash, not here.
# shellcheck disable=SC2016
if ! unshare --map-root-user --mount --fork bash -c '
      base="$(mktemp --directory)"
      mount --types tmpfs --options nosymfollow tmpfs "${base}"' 2>/dev/null; then
  printf '%s\n' "$0: SKIP: user+mount namespace with nosymfollow unavailable here." >&2
  ## style-ok: allow-skip: requires user+mount namespaces + nosymfollow support; a runner without them cannot exercise a real mount. The sandbox/e2e lane runs it.
  exit 77
fi

secret_dir="$(mktemp --directory)"
printf '%s\n' "SPOOL-CANARY-SENTINEL" > "${secret_dir}/secret"
export helper secret_dir

cleanup() {
  ## Invoked via trap, not called directly.
  # shellcheck disable=SC2317
  safe-rm --recursive --force -- "${secret_dir}" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

## All assertions run inside ONE namespace; the inner script prints PASS/FAIL and
## exits non-zero if any assertion failed. $helper and $secret_dir reach it via
## the exported environment (the heredoc is quoted, so expansion is at runtime).
inner_rc=0
unshare --map-root-user --mount --fork bash -s <<'INNER' || inner_rc=$?
set -o errexit
set -o nounset
set -o pipefail
export LC_ALL=C

fail_count=0
ipass() { printf '%s\n' "  PASS: $1"; }
ifail() { printf '%s\n' "  FAIL: $1" >&2; fail_count=$(( fail_count + 1 )); }

secret="${secret_dir}/secret"

## -- Mechanism + canary: nosymfollow vs a plain tmpfs --
mech="$(mktemp --directory)"
nf="${mech}/nosym"
pf="${mech}/plain"
mkdir --parents -- "${nf}" "${pf}"
mount --types tmpfs --options nosymfollow tmpfs "${nf}"
mount --types tmpfs tmpfs "${pf}"
ln --symbolic -- "${secret}" "${nf}/link"
ln --symbolic -- "${secret}" "${pf}/link"

if cat -- "${nf}/link" >/dev/null 2>&1; then
  ifail "nosymfollow tmpfs FOLLOWED a symlink on read"
else
  ipass "nosymfollow tmpfs refused a symlink read"
fi
if printf '%s\n' x > "${nf}/link" 2>/dev/null; then
  ifail "nosymfollow tmpfs FOLLOWED a symlink on write"
else
  ipass "nosymfollow tmpfs refused a symlink write"
fi
if [ "$(cat -- "${pf}/link" 2>/dev/null)" = "SPOOL-CANARY-SENTINEL" ]; then
  ipass "canary: plain tmpfs DID follow the symlink (so the refusals above are nosymfollow)"
else
  ifail "canary broken: plain tmpfs did not follow a symlink"
fi

## -- The real helper end to end --
## Private /run so the helper's /run/user/<uid> is isolated from the host.
## uid 0: --map-root-user maps ONLY the caller to uid 0 in this namespace, so
## chown/mount-uid= can target only 0 here (an unmapped uid gives EINVAL). Real
## root in production maps every uid; the helper's logic is uid-agnostic (string
## substitution), so uid 0 exercises the same code path.
mount --types tmpfs tmpfs /run
testuid=0
mkdir --parents -- "/run/user/${testuid}"

"${helper}" "${testuid}"

spool="/run/user/${testuid}/msgcollector"
opts="$(findmnt --noheadings --output OPTIONS -- "${spool}")" || opts=""
case ",${opts}," in
  *,nosymfollow,*)
    ipass "helper mounted the spool with nosymfollow (options: ${opts})"
    ;;
  *)
    ifail "helper spool mount lacks nosymfollow (options: '${opts}')"
    ;;
esac

ln --symbolic -- "${secret}" "${spool}/evil_titlex"
if cat -- "${spool}/evil_titlex" >/dev/null 2>&1; then
  ifail "a symlink in the real spool was FOLLOWED on read"
else
  ipass "a symlink in the real spool was refused on read"
fi

## -- LPE vectors: the helper runs as root over a user-writable parent, so a
## pre-planted spool symlink must be REFUSED, never followed. --
reset_spool() {
  umount -- "${spool}" 2>/dev/null || true
  rm --force -- "${spool}" 2>/dev/null || true
  rmdir -- "${spool}" 2>/dev/null || true
}

## Case: spool is a symlink to a victim dir -> refuse, victim untouched.
reset_spool
victim="$(mktemp --directory)"
chmod 0755 -- "${victim}"
victim_mode="$(stat --format='%a' -- "${victim}")"
victim_uid="$(stat --format='%u' -- "${victim}")"
ln --symbolic -- "${victim}" "${spool}"
if "${helper}" "${testuid}" >/dev/null 2>&1; then
  ifail "helper did NOT refuse a pre-planted spool symlink (LPE vector)"
elif [ "$(stat --format='%a' -- "${victim}")" != "${victim_mode}" ] \
  || [ "$(stat --format='%u' -- "${victim}")" != "${victim_uid}" ] \
  || [ -n "$(findmnt --noheadings --output TARGET -- "${victim}" 2>/dev/null || true)" ]; then
  ifail "helper refused but the symlink target (victim) was modified or mounted"
else
  ipass "helper refused a pre-planted spool symlink; victim untouched"
fi

## Case: spool is a symlink to an existing mountpoint -> refuse (findmnt resolves
## a symlink, so a naive 'already mounted' check would silently skip).
reset_spool
ln --symbolic -- / "${spool}"
if "${helper}" "${testuid}" >/dev/null 2>&1; then
  ifail "helper exit-0 on a symlink-to-mountpoint spool (findmnt-resolve bypass)"
else
  ipass "helper refused a symlink-to-mountpoint spool (no findmnt bypass)"
fi
reset_spool

## -- Helper input validation --
if "${helper}" "not-a-uid" >/dev/null 2>&1; then
  ifail "helper accepted a non-numeric uid"
else
  ipass "helper rejected a non-numeric uid"
fi
## Missing /run/user/<uid> -> no-op success (nothing to mount).
if "${helper}" "888777" >/dev/null 2>&1; then
  ipass "helper no-ops cleanly on a missing runtime dir"
else
  ifail "helper errored on a missing runtime dir (should be a no-op)"
fi

## -- Fail-open: a mount failure must NOT leave a root-owned spool (that would
## lock the user out with EACCES); the helper removes it so folder_init recreates
## it user-owned. Stub 'mount' to fail AFTER the helper's real mkdir. --
reset_spool
fo_stub="$(mktemp --directory)"
printf '%s\n' '#!/bin/bash' 'exit 32' > "${fo_stub}/mount"
chmod u+rwx -- "${fo_stub}/mount"
PATH="${fo_stub}:${PATH}" "${helper}" "${testuid}" >/dev/null 2>&1 || true
if [ -e "${spool}" ] || [ -L "${spool}" ]; then
  ifail "fail-open: spool survived a mount failure (would lock the user out)"
else
  ipass "fail-open: spool removed after a mount failure"
fi

## -- Mechanism the helper relies on: mounting via /proc/self/fd of a DELETED
## inode fails, so an attacker's concurrent rmdir+symlink cannot redirect root's
## mount onto an arbitrary target. --
reset_spool
mkdir --mode=0700 -- "${spool}"
exec {probe_fd}< "${spool}"
rmdir -- "${spool}"
if mount --types tmpfs --options nosymfollow tmpfs "/proc/self/fd/${probe_fd}" 2>/dev/null; then
  ifail "mechanism: mount onto a deleted-inode fd SUCCEEDED (fd-mount safety absent)"
  umount -- "/proc/self/fd/${probe_fd}" 2>/dev/null || true
else
  ipass "mechanism: mount onto a deleted-inode fd fails (rmdir+symlink cannot redirect)"
fi
exec {probe_fd}<&-

if [ "${fail_count}" -ne 0 ]; then
  exit 1
fi
exit 0
INNER

if [ "${inner_rc}" -eq 0 ]; then
  printf '%s\n' "$0: PASS: nosymfollow spool mount refuses spool symlinks (helper + mechanism + canary)"
  printf '%s\n' "$0: SUMMARY: PASS=1 FAIL=0"
  exit 0
fi

printf '%s\n' "$0: FAIL: nosymfollow spool-mount assertions failed (see inner FAIL lines above)" >&2
printf '%s\n' "$0: SUMMARY: PASS=0 FAIL=1" >&2
exit 1
