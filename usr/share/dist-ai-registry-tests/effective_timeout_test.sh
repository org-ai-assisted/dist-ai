#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## dist-ai-tests-all's effective_timeout() raises a named heavy suite's per-suite
## timeout to a FLOOR (developer-meta-files forks the style gate hundreds of times and
## can exceed the 300s core budget on a smaller / contended sandbox) without a global
## bump that would blind the hang-detector for every other suite. Extracts the REAL
## function from the shipped orchestrator and drives it.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

test_dir="$(cd -- "$(dirname -- "$(readlink --canonicalize -- "$0")")" && pwd)"
orch="${test_dir}/../../bin/dist-ai-tests-all"
if [ ! -r "${orch}" ]; then
   orch='/usr/bin/dist-ai-tests-all'
fi
if [ ! -r "${orch}" ]; then
   printf '%s\n' 'FATAL: effective_timeout_test: dist-ai-tests-all not found' >&2
   exit 1
fi

## Extract the real effective_timeout() -- from its header to the first column-0 '}'.
src="$(awk '
   /^effective_timeout\(\) \{/ { f = 1 }
   f { print }
   f && /^\}$/ { exit }
' "${orch}")"
if [ -z "${src}" ]; then
   printf '%s\n' 'FATAL: could not extract effective_timeout() from dist-ai-tests-all' >&2
   exit 1
fi
eval "${src}"

pass=0
fail=0
check() {
   local label got want
   label="$1"
   got="$2"
   want="$3"
   if [ "${got}" = "${want}" ]; then
      printf '%s\n' "PASS: ${label}"
      pass=$((pass + 1))
   else
      printf '%s\n' "FAIL: ${label} (got '${got}', want '${want}')"
      fail=$((fail + 1))
   fi
}

## The floored suite: the core budget (300) is raised to the 900 floor.
check "dmf: 300 core budget is floored to 900" \
   "$(effective_timeout developer-meta-files-tests 300)" '900'
## A larger operator-set budget is kept (max, not clamped down to the floor).
check "dmf: a larger operator budget (1200) is kept" \
   "$(effective_timeout developer-meta-files-tests 1200)" '1200'
## Exactly at the floor stays at the floor.
check "dmf: exactly 900 stays 900" \
   "$(effective_timeout developer-meta-files-tests 900)" '900'
## 0 would DISABLE timeout(1) -- the floor rescues the named suite from that.
check "dmf: 0 (timeout-disabling) is raised to the floor" \
   "$(effective_timeout developer-meta-files-tests 0)" '900'
## The website-tests delegation suite drives the real website-tests wrapper 4x end to
## end (~400-500s); its 300 core budget is likewise floored to 900.
check "delegation: 300 core budget is floored to 900" \
   "$(effective_timeout website-tests-delegation-test 300)" '900'
## The registry suite is dominated by the whole-tree style check (1200s internal
## backstop) plus ~45 other payloads; its 300 core budget is floored to 1800.
check "registry: 300 core budget is floored to 1800" \
   "$(effective_timeout dist-ai-registry-tests 300)" '1800'
## A larger operator budget is kept (max semantics, not clamped to the floor).
check "registry: a larger operator budget (2400) is kept" \
   "$(effective_timeout dist-ai-registry-tests 2400)" '2400'
## The coverage lane re-runs the ~418-test core lane under a single kcov bash-tracer,
## well past the 300 core cap; its budget is floored to 1800.
check "piac-coverage: 300 core budget is floored to 1800" \
   "$(effective_timeout private-ai-config-tests-coverage 300)" '1800'
## The bgjob resilience battery (serialized fuzz/chaos/soak sims ~530s) is flaky at the
## 600 integration cap; its budget is floored to 1200.
check "piac-resilience: 600 integration cap is floored to 1200" \
   "$(effective_timeout private-ai-config-tests-resilience 600)" '1200'
## The whonix-firewall netns leak battery (29 inject+capture cases ~1319s measured) is
## killed at the 600 integration cap; its budget is floored to 1800.
check "wf-leaktest: 600 integration cap is floored to 1800" \
   "$(effective_timeout whonix-firewall-leaktest-tests 600)" '1800'
## A larger operator budget is kept (max semantics, not clamped to the floor).
check "wf-leaktest: a larger operator budget (2400) is kept" \
   "$(effective_timeout whonix-firewall-leaktest-tests 2400)" '2400'
## An unrelated suite has no floor: its budget passes through unchanged.
check "other suite: 300 passes through unchanged" \
   "$(effective_timeout lockfile-tests 300)" '300'
## A unit-suffixed value is operator-explicit and returned verbatim (no -ge on it).
check "dmf: a unit-suffixed value is left as-is" \
   "$(effective_timeout developer-meta-files-tests 5m)" '5m'

## require_timeout clamps an implausibly large bare-integer timeout (>=10 digits) at the
## arg-parse boundary, so it can never reach effective_timeout's [ -ge ] compare -- which
## ERRORS past INT64_MAX and would otherwise fall through to a timeout-disabling floor.
## Drive the REAL orchestrator: the validator runs during arg parse, before listing.
rt_rc() {
   local value="$1" rc=0
   "${orch}" --timeout-core "${value}" --list-components >/dev/null 2>&1 || rc="$?"
   printf '%s' "${rc}"
}
## 11-digit value: rejected with exit 2 (old code accepted it -> this is the canary).
check "require_timeout: an 11-digit timeout is rejected" \
   "$(rt_rc 99999999999)" '2'
## The rejection is OURS (the magnitude clamp), not some unrelated parse error.
rt_err="$("${orch}" --timeout-core 99999999999 --list-components 2>&1 >/dev/null || true)"
case "${rt_err}" in
   *'implausibly large'*)
      rt_err_named=yes
      ;;
   *)
      rt_err_named=no
      ;;
esac
check "require_timeout: rejection names the implausible magnitude" "${rt_err_named}" 'yes'
## A plausible 9-digit value and a normal budget still pass the validator.
check "require_timeout: a 9-digit timeout is accepted" \
   "$(rt_rc 999999999)" '0'
check "require_timeout: a normal 300 budget is accepted" \
   "$(rt_rc 300)" '0'

printf '%s\n' "" "${pass} pass, ${fail} fail, 0 skip"
if [ "${fail}" -ne 0 ]; then
   printf '%s\n' "FAILED"
   exit 1
fi
printf '%s\n' "OK"
