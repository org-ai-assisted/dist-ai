#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Guards that test-results-deploy takes NO positional arguments: an explicit `--help` prints
## usage and exits 0, and ANY other argument (or `--help` with an operand) is a usage error --
## ALL decided before any side effect (sync/regenerate/commit/push). CANARY: the pre-fix script
## ignored argv entirely, so `--help` fell through to a full deploy.
##
## Drives the REAL test-results-deploy (no copy) under a hermetic env that mirrors deploy_test.sh:
## pages_repo is a VALID checkout (a git repo) so a guard fall-through
## actually REACHES the rsync sync step, where a recording stub (exit 7) fires -- making the
## "no side effect" assertion a real canary rather than a vacuous one that dies earlier at the
## git-checkout probe. A positive control proves the harness CAN reach rsync, so "rsync not
## reached" for the guarded cases is meaningful.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

## Hermetic: clear EVERY ambient TEST_RESULTS_* so a caller's environment cannot steer the subject
## (e.g. TEST_RESULTS_MIRROR_DIR redirecting the mirror install -d outside the work dir, or a
## TEST_RESULTS_SITE_*=/nonexistent dying before rsync and voiding the positive control). run_subject
## then sets ONLY the knobs each case needs. `${!TEST_RESULTS_@}` is empty-safe under set -u.
unset "${!TEST_RESULTS_@}"

script_dir="$(dirname -- "$(readlink --canonicalize -- "$0")")"
# shellcheck source=./homepage-fixture.bsh
source "${script_dir}/homepage-fixture.bsh"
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

## VALID results and homepage checkouts, so a fall-through passes the driver's
## probes and reaches the rsync sync step.
make_homepage "${work}/homepage"
pages_repo="${work}/automated-test-results"
git -c init.defaultBranch=master init --quiet "${pages_repo}"
git init --quiet --bare "${work}/origin.git"
git -C "${pages_repo}" remote add origin "${work}/origin.git"

## Stubs on PATH: rsync records it was reached then FAILS (exit 7) so a fall-through dies at the
## sync `|| die` and never touches the network or the real generator / site-deploy. generate +
## site-deploy stubs exit 0 (belt-and-suspenders; rsync dies first anyway).
bin="${work}/bin"
mkdir --parents -- "${bin}"
rsync_calls="${work}/rsync.calls"
cat > "${bin}/rsync" <<STUB
#!/bin/bash
printf '%s\n' "called" >> "${rsync_calls}"
exit 7
STUB
chmod +x -- "${bin}/rsync"
for stub in site-deploy test-results-site-generate; do
   cat > "${bin}/${stub}" <<'STUB'
#!/bin/bash
exit 0
STUB
   chmod +x -- "${bin}/${stub}"
done

run_subject() {
   ## HOME set so the knob defaults never trip set -u; pages_repo is the valid checkout; staging
   ## lands under the throwaway work dir. rsync resolves via PATH (the stub), but generate/site-deploy
   ## resolve from TEST_RESULTS_SITE_* -> sibling binary -> PATH, so pin them to the stubs explicitly
   ## -- else the REAL checkout siblings win (or an ambient TEST_RESULTS_SITE_*=/nonexistent dies at
   ## `command -v` before rsync, making the positive control vacuous regardless of PATH).
   PATH="${bin}:${PATH}" HOME="${work}" \
   TEST_RESULTS_REPO="${pages_repo}" \
   TEST_RESULTS_HOMEPAGE_REPO="${work}/homepage" \
   TEST_RESULTS_STAGING_DIR="${work}/staging" \
   TEST_RESULTS_SITE_GENERATE="${bin}/test-results-site-generate" \
   TEST_RESULTS_SITE_DEPLOY="${bin}/site-deploy" \
      "${subject}" "$@"
}

## Positive control: a NO-ARG run must REACH rsync (proves the harness reaches the sync step, so a
## later "rsync not reached" is not vacuous). rsync stub exits 7 -> the driver dies at the sync.
run_subject >/dev/null 2>&1 || true
if [ -e "${rsync_calls}" ]; then ok "positive control: a no-arg run reaches the rsync sync step"; else no "positive control: a no-arg run never reached rsync (harness broken; later checks vacuous)"; fi
safe-rm --force -- "${rsync_calls}"

## Case 1: --help -> exit 0 + usage on stdout. (Old code: fell through to a deploy, no usage.)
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

## Case 3: --help with an extra argument is a usage error. Assert the GUARD's message, not just a
## non-zero rc -- a fall-through also exits non-zero (dies at the rsync stub), so rc alone cannot
## tell rejection from a deploy attempt.
err="$(run_subject --help extra 2>&1 >/dev/null)" && rc=0 || rc=$?
if [ "${rc}" -ne 0 ]; then ok "--help with an extra argument exits non-zero"; else no "--help with an extra argument exits non-zero"; fi
case "${err}" in
   *"takes no arguments"*)
      ok "--help with an extra argument is rejected by the guard (not a deploy)"
      ;;
   *)
      no "--help with an extra argument is rejected by the guard (not a deploy)"
      ;;
esac

## Safety: NONE of the three guarded invocations reached the sync step. Real canary now -- the
## pages checkout is valid, so a pre-fix fall-through WOULD have recorded an rsync call here.
if [ ! -e "${rsync_calls}" ]; then ok "no guarded invocation reached the rsync side effect"; else no "no guarded invocation reached the rsync side effect"; fi

printf '%s\n' "" "${pass} pass, ${fail} fail, 0 skip"
[ "${fail}" -eq 0 ]
