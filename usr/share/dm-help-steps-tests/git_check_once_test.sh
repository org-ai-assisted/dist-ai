#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003 -- 3-space to match the dm-help-steps-tests suite siblings.

## Regression test for derivative-maker 'help-steps/dm-build-official-one' +
## 'build-steps.d/1100_sanity-tests' + 'help-steps/parse-cmd': the
## flavor-independent git_sanity_test (commit/signature verification) must run
## EXACTLY ONCE, BEFORE the per-flavor sanity passes, and those passes must carry
## '--skip-git-check true'.
##
## The hazard this guards is a FALSE GREEN on a security gate: if a later edit
## drops the single up-front git_sanity_test call but leaves '--skip-git-check
## true' on the per-flavor passes, the commit/signature verification is silently
## skipped for the whole build while everything still looks like it ran. So the
## load-bearing assertion is: whenever a per-flavor '*_sanity-tests' pass is told
## to skip the git check, an explicit git_sanity_test must precede it.
##
## Behavioral: SOURCES the real (source-able) orchestrator and drives main() under
## TESTING_MODE, which prints each orchestrated command instead of running it -- no
## root, no network, no build. Wiring assertions on 1100_sanity-tests + parse-cmd
## prove the flag the orchestrator passes actually gates the check.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

test_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=./help_steps_test_lib.bsh
source "${test_dir}/help_steps_test_lib.bsh"

subject="$(locate_help_step dm-build-official-one "${DM_BUILD_OFFICIAL_ONE:-}" "${test_dir}")" \
   || exit 1

## Capture the orchestration main() emits under TESTING_MODE (run_cmd prints '$*'
## instead of executing), for a given set of extra args. Every call is made inside
## its own '$()' subshell below, so the exports here are deliberately subshell-local
## -- they never leak between captures or out to the assertions (SC2030/SC2031 is
## exactly that intent, not a bug). Two flavors, so a per-flavor assertion applies
## to EVERY pass, not just the first. cd to the checkout so the
## './build-steps.d/*_sanity-tests' glob expands as in a real run. errexit is on
## inside main(); an abort would truncate output and fail the assertions (never a
## false pass).
# shellcheck disable=SC2030
capture_orchestration() {
   cd -- "$(dirname -- "${subject}")/.." || exit 1
   export TESTING_MODE=1
   export flavors_list="kicksecure-lxqt kicksecure-ci-tiny-do-not-use"
   export dist_build_multi_target_list="qcow2"
   # shellcheck disable=SC1090
   source "${subject}"
   main "$@" 2>/dev/null
}

orchestration="$(capture_orchestration --freshness frozen)"

if [ -z "${orchestration}" ]; then
   fail "no orchestration captured from dm-build-official-one --show-steps; assertions below would prove nothing"
   printf '%s\n' "FAILED: capture" >&2
   exit 1
fi

## The per-flavor sanity passes: '*_sanity-tests' build-step lines. Match the
## UNDERSCORE form ('1100_sanity-tests'), which excludes both the git_sanity_test
## line and the Phase-3 './derivative-maker ... --skip-sanity-tests true' lines
## (hyphen, no underscore) -- otherwise the count is polluted and proves nothing.
sanity_lines="$(printf '%s\n' "${orchestration}" | grep -n -- '_sanity-tests' || true)"
## The up-front explicit git check.
git_lines="$(printf '%s\n' "${orchestration}" | grep -n -- 'git_sanity_test' || true)"

## 1) Exactly one explicit git_sanity_test call, and it is the full '--mode all'.
git_count="$(printf '%s\n' "${git_lines}" | grep -c -- 'git_sanity_test' || true)"
if [ "${git_count}" = "1" ]; then
   pass "git_sanity_test runs exactly once (not per flavor)"
else
   fail "expected exactly 1 git_sanity_test call, got ${git_count}"
fi
if grep --quiet -- '--mode all' <<< "${git_lines}"; then
   pass "the up-front git check is the full '--mode all' verification"
else
   fail "the up-front git_sanity_test is not '--mode all' -- verification weakened"
fi

## 2) The git check precedes every per-flavor sanity pass (the false-green guard).
git_pos="$(printf '%s\n' "${git_lines}" | head -n1 | cut -d: -f1)"
first_sanity_pos="$(printf '%s\n' "${sanity_lines}" | head -n1 | cut -d: -f1)"
if [ -n "${git_pos}" ] && [ -n "${first_sanity_pos}" ] && [ "${git_pos}" -lt "${first_sanity_pos}" ]; then
   pass "git_sanity_test runs BEFORE the first per-flavor sanity pass"
else
   fail "git_sanity_test does not precede the per-flavor sanity passes (git=${git_pos:-none} first_sanity=${first_sanity_pos:-none})"
fi

## 3) Every per-flavor '*_sanity-tests' pass carries '--skip-git-check true'. A
## pass missing it would redundantly re-verify the same tree; a pass present
## without assertion 2 holding would be the dangerous silent-skip.
sanity_total="$(printf '%s\n' "${sanity_lines}" | grep -c -- '_sanity-tests' || true)"
sanity_skipped="$(printf '%s\n' "${sanity_lines}" | grep -c -- '--skip-git-check true' || true)"
if [ "${sanity_total}" -ge 2 ] && [ "${sanity_skipped}" = "${sanity_total}" ]; then
   pass "all ${sanity_total} per-flavor sanity passes carry --skip-git-check true"
else
   fail "expected every per-flavor sanity pass to carry --skip-git-check true (total=${sanity_total}, with-skip=${sanity_skipped})"
fi

## 4) Wiring: 1100_sanity-tests must gate git_sanity_test so SKIP means skip. The
## full behavioral path (parse-cmd via help-steps/pre) needs root and cannot run
## headless, so assert the gate STRUCTURE -- enough to catch the real regressions a
## token-presence check would miss: a DEAD gate (no dist_build_skip_git_check
## test); an INVERTED-branch gate (the check in the skip/then branch); and a
## wrong-POLARITY gate ('!= "true"' with the check in else, which runs
## git_sanity_test only when the skip flag IS set -- backwards). So the trigger line
## must compare with '=' not '!=' (badop), and the git_sanity_test INVOCATION
## ('/git_sanity_test"', not the word in the then-branch skip message) must appear
## ONLY in the run (else) path.
sanity_step="${dm_checkout}/build-steps.d/1100_sanity-tests"
[ -n "${DM_1100_SANITY_TESTS:-}" ] && sanity_step="${DM_1100_SANITY_TESTS}"
if [ ! -r "${sanity_step}" ]; then
   fail "1100_sanity-tests not readable at '${sanity_step}'"
else
   gate_verdict="$(awk '
      /dist_build_skip_git_check/ && /"true"/ { inblock = 1; if ($0 ~ /!=/) { badop = 1 } }
      inblock && /^[[:space:]]*else$/ { section = "else"; next }
      inblock && /^[[:space:]]*fi$/ { inblock = 0 }
      inblock && /\/git_sanity_test"/ { if (section == "else") { elsehit = 1 } else { thenhit = 1 } }
      END { printf "then=%s else=%s badop=%s\n", (thenhit ? 1 : 0), (elsehit ? 1 : 0), (badop ? 1 : 0) }
   ' "${sanity_step}")"
   if [ "${gate_verdict}" = "then=0 else=1 badop=0" ]; then
      pass "1100_sanity-tests runs git_sanity_test only in the non-skip (= \"true\" else) branch"
   else
      fail "1100_sanity-tests git gate is dead, inverted, or wrong-polarity (${gate_verdict}); expected 'then=0 else=1 badop=0'"
   fi
fi

## 5) Wiring: parse-cmd must map --skip-git-check to the env var's VALUE, not a
## constant -- token presence alone would pass a parser that always exported
## 'false'. Driving parse-cmd for real needs the pre+variables (root) bootstrap,
## not headless, so assert the case ARM's structure: it wires BOTH 'true' and
## 'false' and rejects anything else. That defeats the constant-export and the
## missing-validation regressions.
parse_cmd="$(locate_help_step parse-cmd "${DM_PARSE_CMD:-}" "${test_dir}")" || exit 1
## The '--skip-git-check)' case arm: from the label to its terminating ';;'.
arm="$(awk '/--skip-git-check\)/ { grab = 1 } grab { print } grab && /;;/ { exit }' "${parse_cmd}")"
## Reject-invalid must be PROVEN by structure, not by an 'error' token existing
## somewhere: the arm's catch-all 'else' (neither true nor false) must 'exit'
## non-zero. A parser that silently accepted an invalid value would lack it.
arm_rejects_invalid="$(awk '
   /^[[:space:]]*else$/ { inelse = 1 }
   inelse && /exit 1/ { rejected = 1 }
   END { print (rejected ? "yes" : "no") }
' <<< "${arm}")"
if grep --quiet -- 'dist_build_skip_git_check="true"' <<< "${arm}" \
   && grep --quiet -- 'dist_build_skip_git_check="false"' <<< "${arm}" \
   && [ "${arm_rejects_invalid}" = "yes" ]; then
   pass "parse-cmd --skip-git-check wires both true/false values and rejects invalid via else/exit"
else
   fail "parse-cmd --skip-git-check no longer maps true/false to the value and rejects invalid (reject=${arm_rejects_invalid})"
fi

## 6) --skip-sanity-tests true must skip the up-front git check TOO. That flag's
## documented contract (parse-cmd) is "skip build-steps.d/*_sanity-tests (incl.
## git_sanity_test)". Hoisting the git check up front out of 1100_sanity-tests
## must not resurrect it under --skip-sanity-tests: the up-front call is gated on
## dist_build_skip_sanity_tests, so the whole flow runs ZERO git checks here.
orchestration_skip="$(capture_orchestration --skip-sanity-tests true --freshness frozen)"
skip_git_count="$(printf '%s\n' "${orchestration_skip}" | grep -c -- 'git_sanity_test' || true)"
if [ -z "${orchestration_skip}" ]; then
   fail "no orchestration captured with --skip-sanity-tests true; assertion 6 proves nothing"
elif [ "${skip_git_count}" = "0" ]; then
   pass "--skip-sanity-tests true skips the up-front git_sanity_test (honors the flag contract)"
else
   fail "--skip-sanity-tests true still ran git_sanity_test ${skip_git_count} time(s) -- flag contract violated"
fi

if [ "${test_failures}" -ne 0 ]; then
   printf '%s\n' "${test_passes} pass, ${test_failures} fail, 0 skip" >&2
   exit 1
fi
printf '%s\n' "${test_passes} pass, 0 fail, 0 skip"
