#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Guards that test-results-deploy takes NO positional arguments: an explicit `--help` prints
## usage and exits 0, and ANY other argument is a usage error -- BOTH decided before any side
## effect (sync/regenerate/commit/push). CANARY: the pre-fix script ignored argv entirely, so
## `--help` fell through to a full deploy; here `--help` must exit 0 WITH usage text (old code
## instead errors out at the later git-checkout probe without ever printing usage) and a bad
## argument must be rejected by name.
##
## Drives the REAL test-results-deploy (no copy). TEST_RESULTS_PAGES_REPO points at a non-git
## temp dir so the pre-fix fall-through is contained (it dies at the "not a git checkout" probe,
## which is BEFORE the flock + rsync), and an rsync recorder on PATH proves no side effect runs.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

script_dir="$(dirname -- "$(readlink --canonicalize -- "$0")")"
repo_root="$(cd -- "${script_dir}/../../.." && pwd)"
subject="${repo_root}/usr/bin/test-results-deploy"
[ -x "${subject}" ] || subject='/usr/bin/test-results-deploy'
if [ ! -x "${subject}" ]; then
   printf '%s\n' "test-results-deploy not found" >&2
   exit 1
fi

pass=0
fail=0
ok() {
   printf '%s\n' "PASS: $1"
   pass=$((pass + 1))
}
no() {
   printf '%s\n' "FAIL: $1" >&2
   fail=$((fail + 1))
}

work="$(mktemp --directory)"
# shellcheck disable=SC2317  ## invoked via the EXIT trap
cleanup() {
   safe-rm --recursive --force -- "${work}"
}
trap cleanup EXIT

## Non-git pages repo: contains any pre-fix fall-through at the git-checkout probe (no network).
pages_repo="${work}/pages"
mkdir --parents -- "${pages_repo}"

## rsync recorder on PATH: if the guard ever let a run reach the sync step, this fires.
bin="${work}/bin"
mkdir --parents -- "${bin}"
rsync_calls="${work}/rsync.calls"
cat > "${bin}/rsync" <<STUB
#!/bin/bash
printf '%s\n' "called" >> "${rsync_calls}"
exit 0
STUB
chmod +x -- "${bin}/rsync"

run_subject() {
   ## Capture stdout, stderr and rc of the subject under the hermetic env. Never touches network:
   ## the guard exits first (new code), or the git-checkout probe dies first (old code).
   PATH="${bin}:${PATH}" \
   TEST_RESULTS_PAGES_REPO="${pages_repo}" \
   TEST_RESULTS_STAGING_DIR="${work}/staging" \
      "${subject}" "$@"
}

## Case 1: --help -> exit 0 + usage on stdout. (Old code: exit != 0, no usage.)
out="$(run_subject --help 2>"${work}/help.err")" && rc=0 || rc=$?
if [ "${rc}" -eq 0 ]; then ok "--help exits 0 (not a full deploy)"; else no "--help exits 0 (not a full deploy); rc=${rc}"; fi
case "${out}" in
   "usage: "*)
      ok "--help prints a usage line"
      ;;
   *)
      no "--help prints a usage line"
      ;;
esac

## Case 2: an unknown argument is rejected BY NAME (not silently deployed).
err="$(run_subject wibble 2>&1 >/dev/null)" && rc=0 || rc=$?
if [ "${rc}" -ne 0 ]; then ok "unknown argument exits non-zero"; else no "unknown argument exits non-zero"; fi
case "${err}" in
   *"unexpected argument 'wibble'"*)
      ok "unknown argument names itself in the error"
      ;;
   *)
      no "unknown argument names itself in the error"
      ;;
esac

## Case 3: --help with an extra argument is a usage error (help takes no operand).
run_subject --help extra >/dev/null 2>&1 && rc=0 || rc=$?
if [ "${rc}" -ne 0 ]; then ok "--help with an extra argument is rejected"; else no "--help with an extra argument is rejected"; fi

## Safety: NONE of the above reached the sync step.
if [ ! -e "${rsync_calls}" ]; then ok "no run reached the rsync side effect"; else no "no run reached the rsync side effect"; fi

printf '%s\n' "" "${pass} pass, ${fail} fail, 0 skip"
[ "${fail}" -eq 0 ]
