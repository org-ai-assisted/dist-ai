#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Functional test for R-200 (timeout must carry a kill-after option), both
## sides:
##  (1) pre-push-static FLAGS a 'timeout' in COMMAND position with no kill-after
##      option -- at line start, after a separator, in an 'if', behind a leading
##      assignment, inside '$( ... )', or with a non-kill-after option
##      ('--signal=TERM') -- while SPARING one that carries '--kill-after='/'-k',
##      a 'timeout' inside a string ('x="timeout 5"'), a 'timeout' used as
##      another command's argument, and any file bearing the
##      '## style-ok: allow-bare-timeout' waiver.
##  (2) pre-push-fix INSERTS '--kill-after=<N>' into a bare literal-duration
##      'timeout <N> cmd', LEAVES untouched an option-carrying / expression-
##      duration / string-embedded timeout, a timeout whose wrapped command
##      carries a literal 'timeout <N>' argument, a keyword-as-argument line, and
##      any HEREDOC body or multi-line-quote body (shell DATA), and is idempotent.
##
## Fixture bodies are ASSEMBLED from fragments so no command-position
## 'timeout <N>' appears literally on a source line of THIS tracked file -- the
## gate scans it too, and a waiver would then hide a real hit. The assertions
## match the gate's FAIL line ('FAIL R-200') rather than a bare 'R-200', so the
## rule's own waiver-SKIP note (which also contains 'R-200') is not mistaken for
## a violation. The greps use 'grep --fixed-strings ... >/dev/null' (no quiet
## flag), itself R-161/R-200-compliant.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

if ! test -r /usr/libexec/helper-scripts/has.bsh ; then
   printf '%s\n' "FATAL: helper-scripts has.bsh is not installed (/usr/libexec/helper-scripts/has.bsh)" >&2
   exit 1
fi
# shellcheck source=../../../../helper-scripts/usr/libexec/helper-scripts/has.bsh
source /usr/libexec/helper-scripts/has.bsh

if ! has safe-rm ; then
   printf '%s\n' "FATAL: safe-rm not on PATH" >&2
   exit 1
fi
if ! has git ; then
   printf '%s\n' "FATAL: git not on PATH" >&2
   exit 1
fi

## Resolve the tools RELATIVE to this test file (usr/share/<suite>/ -> usr/bin/)
## so a developer editing the in-tree copies tests those, not the packaged ones.
tool_dir="$(cd -- "$(dirname -- "$(readlink --canonicalize -- "$0")")" && pwd)"
GATE="${tool_dir}/../../bin/dist-ai-style"
if [ ! -x "${GATE}" ]; then
   GATE='/usr/bin/dist-ai-style'
fi
FIX="${tool_dir}/../../bin/dist-ai-style"
if [ ! -x "${FIX}" ]; then
   FIX='/usr/bin/dist-ai-style'
fi

test_dir="$(mktemp --directory)"
cleanup_handler() {
   safe-rm -r -f -- "${test_dir}"
}
trap cleanup_handler EXIT

fail=0

## Each gate assertion builds its own one-file repo and forks the dist-ai-style
## gate -- subprocess-spawn-bound work (~13s apiece), and there are many. The
## assertions are INDEPENDENT (each run_gate_on_body mktemps a uniquely-named
## subdir; the only shared state is read-only), so run them in a BOUNDED pool: the
## wall-clock falls from their serial sum to the slowest single assertion, the
## same win (and pattern) the developer-meta-files-tests runner applies across
## files. Output is captured per job and replayed in REGISTRATION order, so the
## log stays byte-deterministic regardless of finish order. Bounded to
## DMF_R200_JOBS (default nproc -- an empty or unset value both take that
## default via ':-'); only a non-numeric override falls back to serial rather
## than erroring under errexit.
jobs_max="${DMF_R200_JOBS:-"$(nproc)"}"
[ "${jobs_max}" -ge 1 ] 2>/dev/null || jobs_max=1
jobdir="${test_dir}/.jobs"
mkdir --parents -- "${jobdir}"
job_idx=0

## Dispatch one assertion as a background job, capturing its combined output and
## exit status to index-keyed files. Throttle to jobs_max concurrent jobs. The
## assertion runs in the '{ ...; } &' subshell, so its globals (gate_output,
## gate_rc, fix_result) stay local to the job and cannot race a sibling.
dispatch() {
   local idx="${job_idx}"
   job_idx=$(( job_idx + 1 ))
   { "$@" >"${jobdir}/${idx}.out" 2>&1; printf '%s' "$?" >"${jobdir}/${idx}.rc"; } &
   ## '|| true': wait -n must not abort the pool under errexit when a reaped job
   ## exited non-zero (a failing assertion returns 1) or no job is left to reap.
   while [ "$(jobs -r -p | wc -l)" -ge "${jobs_max}" ]; do
      wait -n || true
   done
}

## Replay every dispatched job's output in registration order and fold its status
## into fail -- fail-closed (treat as failure) on a missing status file.
reap_jobs() {
   wait || true
   local i rc
   for (( i = 0; i < job_idx; i++ )); do
      cat -- "${jobdir}/${i}.out"
      rc="$(cat -- "${jobdir}/${i}.rc" 2>/dev/null || printf '%s' 1)"
      [ "${rc}" = "0" ] || fail=1
   done
}

## Fragments, assembled so a command-position 'timeout <N>' never appears
## literally on a source line of this file.
tmo='timeout'
ka='--kill-after'
ks='-k'
sig='--signal=TERM'
sc=';'
hash='#'
dq='"'
bs=$'\\'

fixture_prologue=(
   '#!/bin/bash'
   ''
   'set -o errexit'
   'set -o nounset'
   'set -o pipefail'
   'set -o errtrace'
   'shopt -s inherit_errexit'
   'shopt -s shift_verbose'
   'export LC_ALL=C'
   ## These fixtures probe R-200 (timeout kill-after), not indentation; their
   ## bodies use 3-space house indent, so waive the R-003 added-file indent rule.
   '## style-ok: R-003 R-200 fixture; indentation out of scope'
   ''
)

body_of() {
   printf '%s\n' "${fixture_prologue[@]}" "$@"
}

## Builds a one-file repo around a script body; sets gate_output and gate_rc.
run_gate_on_body() {
   local name body repo base_sha
   name="$1"
   body="$2"
   repo="${test_dir}/gate-${name}"
   mkdir --parents -- "${repo}/usr/bin"
   printf '%s\n' "${body}" >"${repo}/usr/bin/subject"
   chmod 0755 -- "${repo}/usr/bin/subject"
   git -c init.defaultBranch=master -c core.hooksPath=/dev/null init --quiet -- "${repo}"
   git -C "${repo}" -c core.hooksPath=/dev/null \
      -c user.name=test -c user.email=test@example.com \
      commit --quiet --allow-empty --message "base"
   base_sha="$(git -C "${repo}" rev-parse HEAD)"
   git -C "${repo}" -c core.hooksPath=/dev/null add --all
   git -C "${repo}" -c core.hooksPath=/dev/null \
      -c user.name=test -c user.email=test@example.com \
      commit --quiet --message "fixture"
   gate_rc=0
   gate_output="$( cd -- "${repo}" && "${GATE}" --check --range "${base_sha}" 2>&1 )" || gate_rc=$?
}

## assert_flagged <name> <body> -- R-200 must appear AND the gate must actually
## FAIL (non-zero exit), not merely print the message. Checking gate_rc too (like
## assert_spared) closes the decoupling where a refactor prints 'FAIL R-200' but
## still exits 0 -- a push-blocking gate that no longer blocks, invisible to a
## message-only assertion.
## Dispatched via 'dispatch', so it signals pass/fail by RETURN code (reap_jobs
## folds that into fail) rather than touching the shared 'fail' across a subshell.
assert_flagged() {
   run_gate_on_body "$1" "$2"
   if grep --fixed-strings -- "FAIL R-200" <<< "${gate_output}" >/dev/null \
      && [ "${gate_rc}" -ne 0 ]; then
      printf '%s\n' "PASS: R-200 flagged ${1}"
      return 0
   fi
   printf '%s\n' "FAIL: R-200 did NOT block ${1} (gate_rc=${gate_rc})"
   printf '%s\n' "${gate_output}" | tail -5
   return 1
}

## assert_spared <name> <body> -- R-200 must NOT appear and the gate must be
## green (a spared construct is a valid one, so the whole fixture must pass).
## Dispatched via 'dispatch'; signals by RETURN code (see assert_flagged).
assert_spared() {
   run_gate_on_body "$1" "$2"
   if grep --fixed-strings -- "FAIL R-200" <<< "${gate_output}" >/dev/null; then
      printf '%s\n' "FAIL: R-200 wrongly flagged ${1}"
      printf '%s\n' "${gate_output}" | grep --fixed-strings -- 'FAIL R-200' | head -2
      return 1
   fi
   if [ "${gate_rc}" -ne 0 ]; then
      printf '%s\n' "FAIL: gate not green on spared fixture ${1} (rc=${gate_rc})"
      printf '%s\n' "${gate_output}" | tail -5
      return 1
   fi
   printf '%s\n' "PASS: R-200 spared ${1}"
   return 0
}

## --- (1) bare timeout in command position is FLAGGED ---
dispatch assert_flagged "bare"          "$(body_of "${tmo} 5 do_thing")"
dispatch assert_flagged "suffix"        "$(body_of "${tmo} 30s do_thing")"
dispatch assert_flagged "if"            "$(body_of "if ${tmo} 5 do_thing${sc} then" '   true' 'fi')"
dispatch assert_flagged "after-sep"     "$(body_of "seq 5${sc} ${tmo} 5 do_thing")"
dispatch assert_flagged "assign-prefix" "$(body_of "LC_ALL=C ${tmo} 5 do_thing")"
dispatch assert_flagged "signal-no-ka"  "$(body_of "${tmo} ${sig} 5 do_thing")"
dispatch assert_flagged "cmd-subst"     "$(body_of "printf '%s' \"\$(${tmo} 5 do_thing)\"")"

## --- (1) a wrapper-hidden timeout is FLAGGED: sudo/env/command do not bypass.
## CANARY: the pre-effective_call gate keyed on the wrapper basename and MISSED
## every wrapped form, so a 'sudo timeout 5 cmd' with no --kill-after evaded R-200.
dispatch assert_flagged "sudo-wrap"     "$(body_of "sudo ${tmo} 5 do_thing")"
dispatch assert_flagged "sudo-opt-wrap" "$(body_of "sudo -u www-data ${tmo} 5 do_thing")"
dispatch assert_flagged "env-wrap"      "$(body_of "env VAR=1 ${tmo} 5 do_thing")"
dispatch assert_flagged "command-wrap"  "$(body_of "command ${tmo} 5 do_thing")"

## --- (1) a kill-after option, a string, an argument, and the waiver SPARED ---
dispatch assert_spared "ka-long"        "$(body_of "${tmo} ${ka}=5 5 do_thing")"
dispatch assert_spared "ka-short"       "$(body_of "${tmo} ${ks} 5 10 do_thing")"
dispatch assert_spared "ka-after-signal" "$(body_of "${tmo} ${sig} ${ka}=5 5 do_thing")"
## An UNAMBIGUOUS getopt_long abbreviation of '--kill-after' carries the kill-after
## just as the full spelling does, so the timeout is SPARED -- '--kill-af=5' and
## the space form '--kill-af 5' (whose '5' the scan must skip as the option's
## value, not read as the duration/operand). CANARY: the pre-abbrev exact-match
## code missed '--kill-af', wrongly flagging a compliant timeout (a false
## positive).
dispatch assert_spared "ka-abbrev-eq"    "$(body_of "${tmo} --kill-af=5 5 do_thing")"
dispatch assert_spared "ka-abbrev-space" "$(body_of "${tmo} --kill-af 5 5 do_thing")"
## A COMPLIANT wrapped timeout stays spared: peeling the wrapper must not
## invent a false positive on a form that already carries --kill-after.
dispatch assert_spared "sudo-ka"         "$(body_of "sudo ${tmo} ${ka}=5 5 do_thing")"
## GNU-BUNDLED short -k ('-vk 10' = -v -k 10, '-vk5' = -v -k5) carries the
## kill-after, so the timeout is SPARED. CANARY: a first-char-only 'startswith
## -k' test missed the bundled forms, wrongly flagging a VALID command it cannot
## fix. A value-taking 's' before 'k' ('-sk') makes 'k' the signal's value, not
## -k, so that one is (correctly) still flagged as lacking kill-after.
dispatch assert_spared "ka-short-bundled"        "$(body_of "${tmo} -vk 10 5 do_thing")"
dispatch assert_spared "ka-short-bundled-jammed" "$(body_of "${tmo} -vk5 5 do_thing")"
dispatch assert_flagged "sk-signal-not-kill"     "$(body_of "${tmo} -sk 5 do_thing")"
## Valid GNU syntax with SPACE-separated option values, long and short: a
## '--signal TERM'/'-s TERM' before the kill-after must not hide it (the value
## 'TERM' is not the kill-after, but the option run still carries one).
dispatch assert_spared "ka-space"       "$(body_of "${tmo} --signal TERM ${ka} 1 5 do_thing")"
dispatch assert_spared "ka-short-space" "$(body_of "${tmo} -s TERM ${ks} 1 5 do_thing")"
## The deferred 'x="timeout 5"' spelling -- timeout is string data, not a command.
dispatch assert_spared "in-string" \
   "$(body_of "deferred=${dq}${tmo} 5${dq}" "printf '%s' ${dq}\${deferred}${dq}")"
## timeout as another command's argument, not a command word.
dispatch assert_spared "as-argument"    "$(body_of "printf '%s' ${tmo} 5")"
## Per-script waiver exempts an otherwise-flagged bare timeout.
dispatch assert_spared "waiver" \
   "$(body_of "## style-ok: allow-bare-timeout" "${tmo} 5 do_thing")"
## An array ELEMENT: the '(' in 'cmd=(...)' is array syntax, not a command
## separator, so 'timeout' there is DATA, not a bare invocation.
dispatch assert_spared "array-element" \
   "$(body_of "cmd=(${tmo} 5 sleep 10)" "printf '%s' ${dq}\${cmd[@]}${dq}")"
## A timeout whose invocation is CONTINUED to the next line (the options, maybe
## '--kill-after', follow) must not be flagged on the 'timeout \\' line alone.
dispatch assert_spared "multiline" \
   "$(body_of "${tmo} ${bs}" "   ${ka}=5 5 do_thing")"
## Informational runs time no child and need no kill-after.
dispatch assert_spared "help"    "$(body_of "${tmo} --help")"
dispatch assert_spared "version" "$(body_of "${tmo} --version")"
## A function DEFINITION named timeout is not a timeout invocation.
dispatch assert_spared "funcdef" "$(body_of "${tmo} () {" '   true' '}')"
## A ZERO-duration timeout ('timeout 0') is a no-op -- it bounds nothing, so there
## is no SIGTERM to back with a kill-after; flagging it would demand a kill-after
## the fixer (rightly) will not add.
dispatch assert_spared "zero-duration" "$(body_of "${tmo} 0 do_thing")"
## The no-op exemption covers EVERY all-zero GNU duration spelling, not only a
## bare '0': a leading-dot '.0' and a trailing-dot '0.' are zero too. Flagging
## them would demand a kill-after the fixer (rightly) refuses to add.
dispatch assert_spared "zero-leading-dot"  "$(body_of "${tmo} .0 do_thing")"
dispatch assert_spared "zero-trailing-dot" "$(body_of "${tmo} 0. do_thing")"
## A file defining its OWN timeout() function: a BARE 'timeout' call targets that
## function, not coreutils, so R-200 spares it. The wrapper body reaches coreutils
## via 'command timeout' (bypassing the function), so it must itself carry
## --kill-after to stay green -- effective_call now inspects it like any coreutils
## timeout, per the path-qualified canary's principle below.
dispatch assert_spared "local-timeout-def" \
   "$(body_of "${tmo} () { command ${tmo} ${ka}=5 ${dq}\${@}${dq}${sc} }" "${tmo} 5 do_thing")"
## The same self-wrapper WITHOUT --kill-after reaches coreutils just as
## '/usr/bin/timeout' does, so it is FLAGGED. CANARY: the wrapper basename hid
## 'command timeout' from R-200 before effective_call peeled it.
dispatch assert_flagged "funcdef-wrapper-no-ka" \
   "$(body_of "${tmo} () { command ${tmo} ${dq}\${@}${dq}${sc} }")"
## CANARY: a PATH-QUALIFIED '/usr/bin/timeout' bypasses the script's own timeout()
## function (a '/' makes bash skip the function and reach coreutils), so it still
## needs '--kill-after' and MUST be flagged EVEN in a file defining timeout(). The
## former file-wide exemption returned before inspecting any call, letting a
## wedge-prone coreutils invocation evade the gate.
dispatch assert_flagged "path-qualified-funcdef" \
   "$(body_of "${tmo} () { command ${tmo} ${dq}\${@}${dq}${sc} }" "/usr/bin/${tmo} 5 do_thing")"

## Collect every dispatched gate assertion before the (cheap, serial) fixer
## section: print their captured output in registration order and fold failures
## into fail.
reap_jobs

## --- (2) pre-push-fix behaviour ---
run_fix() {
   local name body file
   name="$1"
   body="$2"
   file="${test_dir}/fix-${name}.sh"
   printf '%s\n' '#!/bin/bash' "${body}" >"${file}"
   "${FIX}" --fix "${file}" >/dev/null 2>&1 || true
   fix_result="$(cat -- "${file}")"
}

## A bare literal-duration timeout is expanded with a matching kill-after.
run_fix "expand" "${tmo} 5 do_thing"
if grep --fixed-strings -- "${tmo} ${ka}=5 5 do_thing" <<< "${fix_result}" >/dev/null; then
   printf '%s\n' "PASS: pre-push-fix inserted --kill-after into a bare timeout"
else
   printf '%s\n' "FAIL: pre-push-fix did not insert --kill-after"
   printf '%s\n' "${fix_result}"
   fail=1
fi

## A suffixed duration is copied verbatim into the kill-after option.
run_fix "expand-suffix" "${tmo} 30s do_thing"
if grep --fixed-strings -- "${tmo} ${ka}=30s 30s do_thing" <<< "${fix_result}" >/dev/null; then
   printf '%s\n' "PASS: pre-push-fix expanded a suffixed duration"
else
   printf '%s\n' "FAIL: pre-push-fix did not expand a suffixed duration"
   printf '%s\n' "${fix_result}"
   fail=1
fi

## A leading assignment does not stop the expansion (timeout IS the command).
run_fix "assign-expand" "LC_ALL=C ${tmo} 5 do_thing"
if grep --fixed-strings -- "LC_ALL=C ${tmo} ${ka}=5 5 do_thing" <<< "${fix_result}" >/dev/null; then
   printf '%s\n' "PASS: pre-push-fix expanded behind an assignment"
else
   printf '%s\n' "FAIL: pre-push-fix did not expand behind an assignment"
   printf '%s\n' "${fix_result}"
   fail=1
fi

## Idempotent: a second pass over the fixer's own output changes nothing.
run_fix "idempotent" "${tmo} 5 do_thing"
first="${fix_result}"
"${FIX}" --fix "${test_dir}/fix-idempotent.sh" >/dev/null 2>&1 || true
if [ "${first}" = "$(cat -- "${test_dir}/fix-idempotent.sh")" ]; then
   printf '%s\n' "PASS: pre-push-fix is idempotent"
else
   printf '%s\n' "FAIL: pre-push-fix is not idempotent"
   printf '%s\n' "$(cat -- "${test_dir}/fix-idempotent.sh")"
   fail=1
fi

## A POSITIVE duration in an unusual-but-valid GNU spelling is still expanded: a
## leading zero ('05') and a trailing dot ('5.') are positive, so the fixer must
## add a kill-after -- otherwise the gate flags a line the fixer cannot fix (an
## unresolvable lint loop). Every format the gate flags, the fixer must handle.
run_fix "leading-zero-dur" "${tmo} 05 do_thing"
if grep --fixed-strings -- "${tmo} ${ka}=05 05 do_thing" <<< "${fix_result}" >/dev/null; then
   printf '%s\n' "PASS: pre-push-fix expanded a leading-zero duration"
else
   printf '%s\n' "FAIL: pre-push-fix did not expand a leading-zero duration"
   printf '%s\n' "${fix_result}"
   fail=1
fi

run_fix "trailing-dot-dur" "${tmo} 5. do_thing"
if grep --fixed-strings -- "${tmo} ${ka}=5. 5. do_thing" <<< "${fix_result}" >/dev/null; then
   printf '%s\n' "PASS: pre-push-fix expanded a trailing-dot duration"
else
   printf '%s\n' "FAIL: pre-push-fix did not expand a trailing-dot duration"
   printf '%s\n' "${fix_result}"
   fail=1
fi

## SAFETY: the fixer must never rewrite an option-carrying, expression-duration,
## string-embedded, comment, or argument timeout -- each comes back byte-for-byte.
assert_fix_unchanged() {
   local name body
   name="$1"
   body="$2"
   run_fix "${name}" "${body}"
   if [ "${fix_result}" = "$(printf '%s\n' '#!/bin/bash' "${body}")" ]; then
      printf '%s\n' "PASS: pre-push-fix left ${name} unchanged"
   else
      printf '%s\n' "FAIL: pre-push-fix modified ${name}"
      printf '%s\n' "${fix_result}"
      fail=1
   fi
}
## An option before the duration is NOT a bail case: the AST fixer finds the first
## OPERAND as the duration (command_tokens knows '--signal' takes a value), so it
## inserts the kill-after just as for a bare timeout. detect() FLAGS this exact form
## (assert_flagged 'signal-no-ka'), so the fixer MUST resolve it -- every format the
## gate flags, the fixer handles, or the lint loop is unresolvable.
run_fix "opt-signal" "${tmo} ${sig} 5 do_thing"
if grep --fixed-strings -- "${tmo} ${sig} ${ka}=5 5 do_thing" <<< "${fix_result}" >/dev/null; then
   printf '%s\n' "PASS: pre-push-fix expanded an option-before-duration timeout"
else
   printf '%s\n' "FAIL: pre-push-fix did not expand an option-before-duration timeout"
   printf '%s\n' "${fix_result}"
   fail=1
fi
## An expression duration cannot be copied into a kill-after literal.
assert_fix_unchanged "expr-duration" "${tmo} ${dq}\${T}${dq} do_thing"
## timeout inside a string is data, not a command.
assert_fix_unchanged "instring" "deferred=${dq}${tmo} 5${dq}"
## timeout after a comment is comment text.
assert_fix_unchanged "in-comment" "true ${hash} note${sc} ${tmo} 5 do_thing"
## timeout as an argument to another command.
assert_fix_unchanged "argument" "printf '%s' ${tmo} 5"
## CANARY: timeout as an ARGUMENT after an inline-assignment + separator + command
## ('DEBUG=1;run timeout 5 x' -- timeout is run's arg). A greedy assignment-value
## '\S*' swallowed the ';run' run and mis-read timeout as command-position,
## corrupting run's arguments. The value now stops at ';'/'&'/'|' (lockstep with
## the gate's _pkg_cmd_re), so the argument is left intact.
assert_fix_unchanged "arg-after-inline-assign" "DEBUG=1${sc}run ${tmo} 5 do_thing"
## An ARRAY element -- 'cmd=(timeout 5 x)' is DATA, not a command: the '(' is
## array syntax. The fixer must not rewrite it.
assert_fix_unchanged "array-element" "cmd=(${tmo} 5 sleep 10)"
## A multi-line string that CLOSES one quote and OPENS another on the same line:
## the 'timeout' on the next line is inside the reopened string (DATA). A scanner
## that stopped at the first closing quote would lose the reopened-quote state
## and rewrite the string.
mlquote_reopen="$(printf '%s\n' \
   "a=${dq}one" "two${dq} ${sc} b=${dq}three" "${tmo} 5 inside-b${dq}")"
assert_fix_unchanged "mlquote-reopen" "${mlquote_reopen}"
## A file that WAIVES R-200 keeps its deliberately-bare timeout: the fixer must
## honor '## style-ok: allow-bare-timeout' just as the gate does.
assert_fix_unchanged "waived" \
   "$(printf '%s\n' '## style-ok: allow-bare-timeout' "${tmo} 5 do_thing")"
## A leading-option timeout whose WRAPPED command carries a literal 'timeout <N>'
## argument: the fixer inserts the kill-after at the FIRST operand (the real
## duration) and must NOT wander onto the 'timeout 5' argument of the wrapped
## 'echo'. Expanding it (not bailing) keeps detect and fix in lockstep.
run_fix "opt-then-arg" "${tmo} ${sig} 5 echo ${tmo} 5"
if grep --fixed-strings -- "${tmo} ${sig} ${ka}=5 5 echo ${tmo} 5" <<< "${fix_result}" >/dev/null; then
   printf '%s\n' "PASS: pre-push-fix expanded opt-then-arg without touching the wrapped argument"
else
   printf '%s\n' "FAIL: pre-push-fix mishandled opt-then-arg"
   printf '%s\n' "${fix_result}"
   fail=1
fi
## A control keyword passed as a literal ARGUMENT is not command position.
assert_fix_unchanged "keyword-arg" "echo then ${tmo} 5 x"
## A ZERO-duration timeout is a no-op; the fixer must NOT emit '--kill-after=0'.
assert_fix_unchanged "zero-duration" "${tmo} 0 do_thing"
## ... in EVERY all-zero spelling, so a loosened duration regex can never start
## emitting a disabled '--kill-after=0'.
assert_fix_unchanged "zero-leading-dot"  "${tmo} .0 do_thing"
assert_fix_unchanged "zero-trailing-dot" "${tmo} 0. do_thing"
## A file defining its own timeout(): the fixer DECLINES a BARE call -- it targets
## the function, and rewriting it to '--kill-after=5 5 ...' would corrupt its args.
assert_fix_unchanged "local-timeout-def" \
   "${tmo} () { command ${tmo} ${dq}\${@}${dq}${sc} }"$'\n'"${tmo} 5 do_thing"
## CANARY: in that same file, a PATH-QUALIFIED '/usr/bin/timeout' reaches coreutils
## (the function cannot intercept a '/'-spelled name), so the fixer MUST insert its
## '--kill-after' -- lockstep with detect flagging it. The former file-wide skip
## left this real coreutils call un-fixed (an unresolvable lint loop).
run_fix "path-qualified-funcdef" \
   "${tmo} () { command ${tmo} ${dq}\${@}${dq}${sc} }"$'\n'"/usr/bin/${tmo} 5 do_thing"
if grep --fixed-strings -- "/usr/bin/${tmo} ${ka}=5 5 do_thing" <<< "${fix_result}" >/dev/null; then
   printf '%s\n' "PASS: pre-push-fix inserted --kill-after into a path-qualified timeout in a funcdef file"
else
   printf '%s\n' "FAIL: pre-push-fix did not fix a path-qualified timeout in a funcdef file"
   printf '%s\n' "${fix_result}"
   fail=1
fi

## --- (2b) heredoc / multi-line-quote bodies are shell DATA, never rewritten ---
heredoc_body="$(printf '%s\n' "cat <<EOF" "${tmo} 5 body" "EOF")"
assert_fix_unchanged "heredoc-body" "${heredoc_body}"
## A quoted-delimiter heredoc body is data too.
heredoc_quoted="$(printf '%s\n' "cat <<'EOF'" "${tmo} 5 body" "EOF")"
assert_fix_unchanged "heredoc-quoted" "${heredoc_quoted}"
## A line inside an unterminated multi-line double-quote is data.
mlquote_body="$(printf '%s\n' "msg=${dq}line one" "${tmo} 5 still-in-string${dq}")"
assert_fix_unchanged "mlquote-body" "${mlquote_body}"
## A line CONTINUED from the previous command ('echo \') is that command's
## arguments, not a fresh command word.
continuation="$(printf '%s\n' "echo ${bs}" "${tmo} 5 cmd")"
assert_fix_unchanged "line-continuation" "${continuation}"
## A '<<' bit-shift is ARITHMETIC, not a heredoc: the AST fixer parses it and
## FIXES the real timeout after it. The former regex fixer declined the whole
## file on the bare '<<' -- a blind spot the parser closes.
arith_then_cmd="$(printf '%s\n' "y=\$((x << n))" "${tmo} 5 real")"
run_fix "arith-fixed" "${arith_then_cmd}"
# shellcheck disable=SC2016  # literal fixture text, not an expansion in this script
if grep --fixed-strings -- "${tmo} ${ka}=5 5 real" <<< "${fix_result}" >/dev/null \
   && grep --fixed-strings -- 'y=$((x << n))' <<< "${fix_result}" >/dev/null; then
   printf '%s\n' "PASS: AST fixer fixes a timeout after arithmetic '<<' (arith untouched)"
else
   printf '%s\n' "FAIL: AST fixer wrong on arithmetic '<<' + timeout"
   printf '%s\n' "${fix_result}"
   fail=1
fi
## A heredoc file: the AST fixer leaves the BODY (data) untouched but FIXES a real
## command AFTER the terminator. The former regex fixer declined the whole file
## wholesale, so both were left for a human -- the parser splits data from code.
heredoc_then_cmd="$(printf '%s\n' "cat <<EOF" "${tmo} 5 body" "EOF" "${tmo} 5 real")"
run_fix "heredoc-then-cmd" "${heredoc_then_cmd}"
if grep --fixed-strings -- "${tmo} ${ka}=5 5 real" <<< "${fix_result}" >/dev/null \
   && grep --fixed-strings -- "${tmo} 5 body" <<< "${fix_result}" >/dev/null; then
   printf '%s\n' "PASS: AST fixer fixes a command after a heredoc; body left as data"
else
   printf '%s\n' "FAIL: AST fixer wrong on heredoc + trailing command"
   printf '%s\n' "${fix_result}"
   fail=1
fi
## A backslash in a '#' comment tail is comment TEXT, not a continuation, so the
## file stays SIMPLE and the command on the next line IS fixed.
run_fix "comment-backslash" "$(printf '%s\n' "true ${hash} note ${bs}" "${tmo} 5 cmd")"
if grep --fixed-strings -- "${tmo} ${ka}=5 5 cmd" <<< "${fix_result}" >/dev/null; then
   printf '%s\n' "PASS: a comment-tail backslash keeps the file simple (fixed)"
else
   printf '%s\n' "FAIL: a comment-tail backslash wrongly declined the file"
   printf '%s\n' "${fix_result}"
   fail=1
fi

if [ "${fail}" -ne 0 ]; then
   printf '%s\n' "" "FAILED"
   exit 1
fi
printf '%s\n' "" "OK"
