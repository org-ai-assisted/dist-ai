#!/bin/bash
## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Regression: emerg-shutdown locks ALL of its pages into RAM at startup via
## mlockall(MCL_CURRENT|MCL_FUTURE). That page lock -- not residence on a tmpfs --
## is what makes the daemon crash-immune when the root device vanishes, so the
## binary lives at /usr/bin/emerg-shutdown and is NOT executed from /run (which
## security-misc's remount-secure makes noexec). Without the lock the daemon could
## be paged back from a gone disk and crash exactly on its primary trigger.
##
## Compiles the REAL source via the repo's compile-emerg-shutdown (SECURITY_MISC_REPO,
## wired by dist-ai-tests-all), runs it in the poweroff-safe --debug monitor lane as
## root, and asserts /proc/<pid>/status VmLck > 0. mlockall needs root (CAP_IPC_LOCK);
## the security-misc-tests-root runner already gates root. FAILS on pre-mlockall source
## (VmLck stays 0).

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

repo_sm="${SECURITY_MISC_REPO:-}"
if [ -z "${repo_sm}" ] || [ ! -d "${repo_sm}/usr/libexec/security-misc" ]; then
  printf '%s\n' "${0##*/}: SKIP: security-misc not present (no SECURITY_MISC_REPO checkout)" >&2
  ## style-ok: allow-skip: security-misc not checked out -- optional target
  exit 77
fi

src="${repo_sm}/usr/src/security-misc/emerg-shutdown.c#security-misc-shared"
hdr="${repo_sm}/usr/src/security-misc/emerg-shutdown-panic-state.h#security-misc-shared"
compile="${repo_sm}/usr/libexec/security-misc/compile-emerg-shutdown#security-misc-shared"
for f in "${src}" "${hdr}" "${compile}"; do
  [ -f "${f}" ] || { printf '%s\n' "FATAL: required security-misc file not found: ${f}" >&2; exit 1; }
done

## Resolve to absolute: the `ln -s` below places the symlinks in ${workdir}, and a RELATIVE
## target resolves against the LINK's directory (${workdir}), not cwd -- so a relative
## SECURITY_MISC_REPO would dangle. realpath after the existence check keeps the clear FATAL
## for a missing file.
src="$(realpath -- "${src}")"
hdr="$(realpath -- "${hdr}")"

test_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
repo="${DIST_AI_REPO:-${test_dir}/../../..}"
proc_lib="${repo}/usr/share/dist-ai-tests-common/proc-lib.bash"
[ -r "${proc_lib}" ] || { printf '%s\n' "FATAL: required dist-ai file not found: ${proc_lib}" >&2; exit 1; }
# shellcheck source=../dist-ai-tests-common/proc-lib.bash
source "${proc_lib}"

if [ "$(id -u)" -ne 0 ]; then
  ## The security-misc-tests-root runner already gates root; this per-payload guard
  ## only matters for a direct standalone run, which cannot exercise mlockall.
  printf '%s\n' "${0##*/}: SKIP: not root (emerg-shutdown + mlockall need root)" >&2
  ## style-ok: allow-skip: needs root -- runs in dist-ai-root-lane.sh / OVH sandbox
  exit 77
fi

workdir="$(mktemp --directory -t emerg-shutdown-mlock.XXXXXX)"
daemon_pid=""
daemon_err="${workdir}/daemon.err"
cleanup() {
  if [ -n "${daemon_pid}" ] && ! proc_dead "${daemon_pid}"; then
    kill -KILL "${daemon_pid}" 2>/dev/null || true
    wait "${daemon_pid}" 2>/dev/null || true
  fi
  safe-rm --recursive --force -- "${workdir}"
}
trap cleanup EXIT

## gcc reads the language from the extension; the '.c#tag' on-disk name is misread
## as a linker script, so compile through a clean '.c' symlink (same trick as the
## keyboard-hotplug test and ci/codeql-prepare.sh). The source #includes its
## panic-state header by clean name, so expose that symlinked too.
ln -s -- "${src}" "${workdir}/emerg-shutdown.c"
ln -s -- "${hdr}" "${workdir}/emerg-shutdown-panic-state.h"
bin="${workdir}/emerg-shutdown"
if ! bash -- "${compile}" "${workdir}/emerg-shutdown.c" "${bin}" > "${workdir}/compile.log" 2>&1; then
  printf '%s\n' "FAIL: emerg-shutdown compile failed:" >&2
  cat -- "${workdir}/compile.log" >&2
  exit 1
fi

## --debug is the poweroff-safe lane (prints and exits instead of rebooting on a
## panic); the monitor still runs, so the process stays alive while we read VmLck.
## mlockall runs in main() before any mode dispatch, so the lock is in place at
## startup regardless of whether an evdev keyboard is present.
"${bin}" "--devices=" "--keys=" --debug >/dev/null 2>"${daemon_err}" &
daemon_pid="$!"

locked=0
deadline=$(( SECONDS + 10 ))
while [ "${SECONDS}" -lt "${deadline}" ]; do
  if proc_dead "${daemon_pid}"; then
    printf '%s\n' "FAIL: emerg-shutdown --debug exited before locking memory. stderr:" >&2
    cat -- "${daemon_err}" >&2 || true
    daemon_pid=""
    exit 1
  fi
  locked="$(awk '/^VmLck:/{print $2}' "/proc/${daemon_pid}/status" 2>/dev/null || printf '%s' 0)"
  [ -n "${locked}" ] || locked=0
  if [ "${locked}" -gt 0 ]; then
    break
  fi
  sleep 0.1
done

if [ "${locked}" -le 0 ]; then
  printf '%s\n' "FAIL: VmLck is 0 -- emerg-shutdown did not lock its pages into RAM (mlockall missing or failed). daemon stderr:" >&2
  cat -- "${daemon_err}" >&2 || true
  exit 1
fi

printf '%s\n' "PASS: emerg-shutdown locks ${locked} kB into RAM at startup (mlockall)"
