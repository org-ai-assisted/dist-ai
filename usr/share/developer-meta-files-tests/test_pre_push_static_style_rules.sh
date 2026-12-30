#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Functional test for the pre-push-static single-grep style checks: assert that
## R-070 (';;' trailing a statement), R-074 (';'-chained break/continue/return),
## R-030/R-031 (a newline printf missing its explicit "" data argument),
## R-034 (echo run as a command), R-011 (set +e),
## R-051 (a quoted inline trap), R-090 (command -v), R-103 (a
## process-replacement exec), R-102 (an extensionless
## 'bash script' operand), R-120 (a separator-glued/adjacent rm), and R-010
## (distinct strict-mode directives) actually FLAG a violating shell file and
## SPARE a compliant one. It drives the real, shipped pre-push-static gate
## (dist-ai) as a subprocess against a throwaway git
## repo, so it exercises the check end to end (regex + file selection + reporting),
## not a private copy of the regex.
##
## Every violation snippet is assembled at RUN TIME -- the ';' comes from a
## variable, never a literal -- so neither this test file nor the repository
## carries a ';'-chained keyword that the gate would (correctly) trip over.

## Pure fixture-text suite: nearly every single-quoted $... is literal shell
## payload fed to the tool under test, not an expansion in THIS script.
# shellcheck disable=SC2016

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

## The gate under test (pre-push-static) now ships in dist-ai itself
## (usr/bin/pre-push-static), so this test no longer needs DEVELOPER_META_FILES_DIR.

## Fail closed. A missing prerequisite is an environment defect: staying
## green where the gate cannot run reports success for a test that never
## ran, which is worse than no test at all.
assert_prerequisite() {
   local description

   description="$1"
   shift

   if ! "$@"; then
      printf '%s\n' "FATAL: test_pre_push_static_style_rules: ${description}" >&2
      exit 1
   fi
}

assert_prerequisite \
   'helper-scripts has.bsh is not installed (/usr/libexec/helper-scripts/has.bsh)' \
   test -r '/usr/libexec/helper-scripts/has.bsh'
# shellcheck source=../../../../helper-scripts/usr/libexec/helper-scripts/has.bsh
source /usr/libexec/helper-scripts/has.bsh

assert_prerequisite 'git not on PATH' has git
assert_prerequisite 'safe-rm not on PATH' has safe-rm

## pre-push-static self-skips its ENTIRE pre-commit-hooks tier when check-yaml
## is off PATH, so without these the tier assertions below fail as if the gate
## were broken. Name the absent dependency instead (apt-get install
## pre-commit-hooks).
assert_prerequisite \
   'check-yaml not on PATH (apt-get install pre-commit-hooks)' has check-yaml

## Resolve the gate RELATIVE to this test file (usr/share/<suite>/ -> usr/bin/).
## That path is correct in both layouts -- installed it resolves to
## /usr/bin/pre-push-static, from a checkout to the checkout's own copy -- so it
## must be tried FIRST. Preferring the installed CLI instead silently tests the
## PACKAGED gate while a developer edits the in-tree one: every new rule then
## reads as "does not fire" and every 'absent' assertion passes vacuously.
gate_test_dir="$(cd -- "$(dirname -- "$(readlink --canonicalize -- "$0")")" && pwd)"
## PRE_PUSH_STATIC_BIN override aims the suite at an alternate gate copy (e.g. the
## pre-fix version for a canary run); otherwise the in-tree copy, then the packaged.
subject_resolve="${gate_test_dir}/../dist-ai-tests-common/subject-resolve.bash"
if [ ! -r "${subject_resolve}" ]; then
   subject_resolve='/usr/share/dist-ai-tests-common/subject-resolve.bash'
fi
if [ ! -r "${subject_resolve}" ]; then
   printf '%s\n' "FATAL: subject-resolve.bash not found (checkout or installed)" >&2
   exit 1
fi
# shellcheck source=../dist-ai-tests-common/subject-resolve.bash
source "${subject_resolve}"
## SET (even empty) override honored exactly; only UNSET falls back in-tree then
## installed; result is absolute so a relative/slash-free value is not lost after
## a cd and not PATH-searched.
GATE="$(resolve_test_subject PRE_PUSH_STATIC_BIN dist-ai-style "${gate_test_dir}")" || exit 1

tmp_root="$(mktemp --directory)"
cleanup() {
   ## Checks that still run in the background write below tmp_root.
   wait || true
   safe-rm --recursive --force -- "${tmp_root}"
}
trap cleanup EXIT

failures=0

## Build a throwaway repo whose HEAD adds sample.sh (a shebang + the given body)
## on top of an empty base, run the gate against that base, and echo its combined
## output. The body is untrusted text placed only in a /tmp repo, never committed
## to developer-meta-files, so it cannot self-trip this repo's own gate.
## gate_output <body> [<shebang>] -- run the gate over a one-file fixture.
## The shebang is a parameter because some rules are dialect-dependent: R-090's
## remedies are bash-only, so a POSIX '/bin/sh' fixture must be able to prove the
## rule does NOT fire there.
gate_output() {
   local body repo base shebang
   body="$1"
   shebang="${2:-#!/bin/bash}"
   repo="$(mktemp --directory --tmpdir="${tmp_root}" repo.XXXXXX)"
   git -C "${repo}" init --quiet
   git -C "${repo}" config user.email 'ci-test@example.com'
   git -C "${repo}" config user.name 'ci-test'
   ## '--no-verify' on the throwaway fixture commits: the gate under test reads
   ## commit/worktree content directly, never via git hooks, so any local hook
   ## (e.g. a developer's whitespace/unicode pre-commit guard) must not get a
   ## veto over a fixture that deliberately carries a violation -- otherwise the
   ## trailing-whitespace fixture cannot even be committed on such a machine.
   git -C "${repo}" commit --quiet --no-verify --allow-empty --message base
   base="$(git -C "${repo}" rev-parse HEAD)"
   printf '%s\n' "${shebang}" "${body}" > "${repo}/sample.sh"
   git -C "${repo}" add sample.sh
   git -C "${repo}" commit --quiet --no-verify --message sample
   (
      cd -- "${repo}" || exit 1
      "${GATE}" --check --range "${base}"
   ) 2>&1 || true
}

## py_gate_output <line>...  -- write the lines to sample.py, gate --check the
## commit, echo the output. For the Python waiver tests (tokenize-aware comments).
py_gate_output() {
   local repo base
   repo="$(mktemp --directory --tmpdir="${tmp_root}" py.XXXXXX)"
   git -C "${repo}" init --quiet
   git -C "${repo}" config user.email 'ci-test@example.com'
   git -C "${repo}" config user.name 'ci-test'
   git -C "${repo}" commit --quiet --no-verify --allow-empty --message base
   base="$(git -C "${repo}" rev-parse HEAD)"
   printf '%s\n' "$@" > "${repo}/sample.py"
   git -C "${repo}" add sample.py
   git -C "${repo}" commit --quiet --no-verify --message sample
   (
      cd -- "${repo}" || exit 1
      "${GATE}" --check --range "${base}"
   ) 2>&1 || true
}

## Each expect_rule is one independent gate run and there are hundreds of them, so they run in the
## background, 'rule_jobs' at a time. collect_rules prints their output in source order.
rule_jobs="${DMF_TESTS_JOBS:-"$(nproc)"}"
[ "${rule_jobs}" -ge 1 ] 2>/dev/null || rule_jobs=1
rule_dir="${tmp_root}/rules"
mkdir -- "${rule_dir}"
rule_count=0

## expect_rule <rule-tag> <sample-body> <present|absent> [<shebang>]
## Assert the gate output does / does not carry <rule-tag> for the sample body.
expect_rule() {
   while [ "$(jobs -r -p | wc -l)" -ge "${rule_jobs}" ]; do
      wait -n || true
   done
   rule_count=$((rule_count + 1))
   expect_rule_job "${rule_dir}/${rule_count}" "$@" &
}

## expect_rule_job <result-file> <expect_rule argument>...: ends with a '.ok' or '.bad' file.
expect_rule_job() {
   local result="$1"
   shift
   trap - EXIT
   failures=0
   expect_rule_now "$@" > "${result}.out" 2>&1
   if [ "${failures}" -eq 0 ]; then
      touch -- "${result}.ok"
   else
      touch -- "${result}.bad"
   fi
}

## Wait for every expect_rule so far. One that recorded no pass counts as a failure, so a job
## that was killed cannot go unnoticed.
collect_rules() {
   local index
   wait || true
   for ((index = 1; index <= rule_count; index++)); do
      cat -- "${rule_dir}/${index}.out" || true
      [ ! -e "${rule_dir}/${index}.ok" ] || continue
      failures=$((failures + 1))
      [ -e "${rule_dir}/${index}.bad" ] \
         || printf '%s\n' "FAIL: expect_rule number ${index} recorded no result" >&2
   done
   printf '%s\n' "expect_rule: ${rule_count} assertion(s) collected"
}

expect_rule_now() {
   local tag body want out got shebang
   tag="$1"
   body="$2"
   want="$3"
   shebang="${4:-#!/bin/bash}"
   out="$(gate_output "${body}" "${shebang}")"
   ## Liveness guard: require the gate's TERMINAL verdict line. An early exit
   ## (a crash before the rule, an env error) prints no verdict, so an 'absent'
   ## assertion could otherwise pass spuriously on a real regression.
   if ! grep --quiet --extended-regexp \
      'all static checks passed|[0-9]+ check\(s\) failed' <<< "${out}"; then
      printf '%s\n' \
         "FAIL: gate produced no final verdict for body '${body}'" >&2
      failures=$((failures + 1))
      return 0
   fi
   if grep --quiet --fixed-strings -- "${tag}" <<< "${out}"; then
      got="present"
   else
      got="absent"
   fi
   if [ "${got}" = "${want}" ]; then
      printf '%s\n' \
         "PASS: ${tag} ${want} for body '${body}' (${shebang})"
   else
      printf '%s\n' \
         "FAIL: ${tag} expected ${want} but was ${got} for body '${body}'" >&2
      failures=$((failures + 1))
   fi
}

## Assert a rule/message TAG is ABSENT from a gate OUTPUT while FAILING CLOSED if
## the gate produced no terminal verdict (crashed/killed -> empty output): an
## absence grep over empty output would else pass VACUOUSLY. Same liveness guard
## expect_rule uses; for the raw absence-checks that do not go through it.
assert_gate_tag_absent() {
   local label tag out verdict_out
   label="$1"
   tag="$2"
   out="$3"
   ## Optional 4th arg: the FULL gate output to read the terminal verdict from,
   ## for when the tag-absence (arg 3) is scoped to a FILTERED subset of the
   ## output (e.g. only the R-190 failure lines). Defaults to arg 3 -- absence and
   ## verdict read from the same text.
   verdict_out="${4:-$3}"
   if ! grep --quiet --extended-regexp \
         'all static checks passed|[0-9]+ check\(s\) failed' <<< "${verdict_out}"; then
      printf '%s\n' \
         "FAIL: no gate verdict for '${label}' (absence check would be vacuous)" >&2
      failures=$((failures + 1))
   elif grep --quiet --fixed-strings -- "${tag}" <<< "${out}"; then
      printf '%s\n' "FAIL: ${label} (tag '${tag}' unexpectedly present)" >&2
      failures=$((failures + 1))
   else
      printf '%s\n' "PASS: ${label}"
   fi
}

## CANARY: the liveness guard must treat an EMPTY gate output (a crashed/killed
## gate) as a FAILURE, not a vacuous pass. Capture the probe's OWN output (the
## command substitution isolates its bookkeeping so the real count is untouched)
## and assert it emitted the no-verdict FAIL. FAILS if the verdict guard is
## dropped -- an absence grep over '' would then print a vacuous PASS instead.
liveness_probe="$(assert_gate_tag_absent 'liveness-probe' 'ANY-TAG' '' 2>&1)"
if grep --quiet --fixed-strings -- 'no gate verdict' <<< "${liveness_probe}"; then
   printf '%s\n' 'PASS: assert_gate_tag_absent fails closed on empty gate output'
else
   printf '%s\n' \
      'FAIL: assert_gate_tag_absent passed vacuously on empty gate output' >&2
   failures=$((failures + 1))
fi

## CANARY (filtered-subset form): with a 4th arg the verdict is read from the FULL
## output; an empty full output (crashed/killed gate) must FAIL CLOSED even when
## the filtered hits (arg 3) is non-empty. FAILS if the 4-arg path reads the
## verdict from the wrong text, which would re-open the vacuous-pass hole.
liveness_probe4="$(assert_gate_tag_absent 'liveness-probe-4' 'ANY-TAG' 'some filtered hits' '' 2>&1)"
if grep --quiet --fixed-strings -- 'no gate verdict' <<< "${liveness_probe4}"; then
   printf '%s\n' 'PASS: assert_gate_tag_absent (4-arg) fails closed on empty full output'
else
   printf '%s\n' \
      'FAIL: assert_gate_tag_absent (4-arg) passed vacuously on empty full output' >&2
   failures=$((failures + 1))
fi

## ';' and ';;' assembled here so the literals never appear in tracked source.
sc=';'
dsemi=';;'
## A literal backslash, for the R-192 '-c' value-extraction fixtures (a
## single-quoted literal '\n', a double-quoted '\\' escape). ANSI-C quoted so the
## lone backslash does not read as a quote-escape attempt (SC1003).
bs=$'\\'

## Fragments for the printf-newline assertions, assembled the same way so a
## literal bad-form printf never appears in this tracked file (which the gate
## would, correctly, trip over).
sq="'"
dq='"'
## Literal backslash-n (two chars), single-quoted so it is not interpreted.
nl='\n'
## A literal space and 'rm' as a value, so assertion bodies needing a real
## space-before-'rm' (R-120) or 'command -v' (R-090) do not embed a token
## the gate would flag in THIS tracked file.
sp=' '
del='rm'
## A literal ':' as a value, so the R-130 assertion bodies do not embed a
## token the gate would flag in THIS tracked file.
colon=':'
## Fragments for the R-153 comment-scrape assertions, assembled so the '^##'
## anchor and the '$0' / '${BASH_SOURCE}' self-reference never co-occur as a
## literal on any line of THIS tracked file (which the gate would, correctly,
## flag as a comment-scrape). Combined only inside the assertion bodies, which
## gate_output writes verbatim to the fixture.
caret='^'
hash='#'
dollar='$'
## A real tab, assembled at run time so no literal trailing tab lives in this
## tracked file (which the gate's own trailing-whitespace check would flag).
tab=$'\t'
## A real carriage return, for the CRLF trailing-whitespace cases.
cr=$'\r'
## The hardcoded temp path R-170 forbids, assembled so the literal never
## appears in THIS tracked file (which the gate would, correctly, flag).
tmpp="/$(printf '%s' 'tmp')"
## A real newline, for the multi-line waiver fixture below.
nlreal=$'\n'
## R-026 fragments: the array-all subscript '[@]' and the '+' alternate
## operator, assembled so the flagged sequence '${name[@]+' never appears
## literally in THIS tracked file (which the gate greps too, and would
## correctly trip over).
atall='[@]'
altop='+'
## R-062 end-of-options separator, assembled so the literal 'git
## check-ref-format --' (which the gate correctly flags) never appears in
## THIS tracked file.
dd='--'

## R-074: a ';'-chained break / continue / return must be FLAGGED; the same
## keyword on its own line must be SPARED.
expect_rule "R-074" "hit=1${sc} break"       "present"
expect_rule "R-074" "seen=1${sc} continue"   "present"
expect_rule "R-074" "printf x${sc} return 1" "present"
expect_rule "R-074" "break"                  "absent"

## Whitespace on either side of the ';' is the same violation and must also be
## FLAGGED -- guards against a regex that only anchors on a non-space char
## immediately before the ';'. The bodies below assemble the separator from
## ${sc} at run time, so the literal never appears in this tracked file.
expect_rule "R-074" "hit=1 ${sc} break"      "present"
expect_rule "R-074" "printf y ${sc} return"  "present"

## Word boundary: a keyword that is only a PREFIX of an identifier
## ('return_value', 'continue_calls') must be SPARED, not flagged.
expect_rule "R-074" "x=1${sc}${sp}return_value=1" "absent"

## R-062 negative half: a '--' passed to a tool that rejects it (denylist:
## 'git check-ref-format') must be FLAGGED. A denylisted tool WITHOUT '--',
## a '--' with a tool that accepts it ('git rev-parse'), a non-standalone
## '--flag', and a command-token that is only a suffix ('mygit') must be SPARED.
expect_rule "R-062" "git check-ref-format ${dd} refs/heads/x" "present"
expect_rule "R-062" "out=\$(git check-ref-format ${dd} \"\${ref}\")" "present"
expect_rule "R-062" "git check-ref-format refs/heads/x"       "absent"
expect_rule "R-062" "git rev-parse ${dd} HEAD"                "absent"
expect_rule "R-062" "git check-ref-format ${dd}branch x"      "absent"
expect_rule "R-062" "mygit check-ref-format ${dd} x"          "absent"
## stcat implements the end-of-options marker (it drops a leading '--'), so
## 'stcat -- FILE' correctly reads FILE and must NOT be flagged.
expect_rule "R-062" "value=\$(stcat ${dd} \"\${target_file}\")"  "absent"
expect_rule "R-062" "value=\$(stcat \"\${target_file}\")"        "absent"
## The scan must not cross a command boundary. Here the '--' belongs to grep,
## which accepts one; only a ';'-separated denylisted tool precedes it. Letting
## the intermediate tokens span ';', '|' or '&' turns every legitimate '--'
## later on the line into a false positive.
expect_rule "R-062" "git check-ref-format branch; grep ${dd} \"foo\" bar" "absent"
expect_rule "R-062" "git check-ref-format branch | grep ${dd} foo"        "absent"
expect_rule "R-062" "git check-ref-format branch && grep ${dd} foo"       "absent"
## ...while a '--' in a LATER argument position of the denylisted tool itself,
## with no separator between, is still the real violation.
expect_rule "R-062" "git check-ref-format \"\${ref}\" ${dd} x"            "present"

## R-070: a case ';;' at END-OF-LINE glued to the arm's last command is FLAGGED;
## ';;' on its own line is SPARED, and so is the FULLY-INLINE arm form (real code
## -- 'esac' or the next pattern -- AFTER the ';;' on the same physical line),
## which the style guide exempts. '${dsemi}' assembles ';;' so no literal lives
## in this tracked file; '${nlreal}' is a real newline for the multi-line forms.
## EOL-glued (multi-line arm, ';;' ends the line):
expect_rule "R-070" "case x in${nlreal}a) true${dsemi}${nlreal}esac"           "present"
## ';;' on its OWN line -- spared:
expect_rule "R-070" "case x in${nlreal}a) true${nlreal}${dsemi}${nlreal}esac"  "absent"
## FULLY-INLINE arm ('esac' after ';;' on the same line) -- exempt, spared:
expect_rule "R-070" "case x in a) true${dsemi} esac"                           "absent"
## Regression (dev339): the compact match-or-default guard the style guide shows
## must NOT be flagged -- 'esac' closes the case on the same line.
expect_rule "R-070" "case ${dq}\${p}${dq} in '' | *[!0-9]* | 0* ) p=15 ${dsemi} esac" "absent"
## R-070 targets ';;' ONLY: the ';&' (fallthrough) and ';;&' (continue-testing)
## terminators are DIFFERENT shfmt Op codes, so an EOL-glued ';&'/';;&' is SPARED.
## Guards the self-calibrated case_dblsemi_ops() derivation against a future edit
## that over-broadly swept a fall-through op into the ';;' set.
expect_rule "R-070" "case x in${nlreal}a) true${sc}&${nlreal}b) true${nlreal}${dsemi}${nlreal}esac"  "absent"
expect_rule "R-070" "case x in${nlreal}a) true${dsemi}&${nlreal}b) true${nlreal}${dsemi}${nlreal}esac" "absent"

## Universal per-rule id override: '## style-ok: <R-id>' suppresses THAT rule for
## the file, wired once in Rule.applies() so it reaches even a rule (R-070 here)
## that carries no dedicated waiver_tag.
expect_rule "R-070" "## style-ok: R-070${nlreal}case x in${nlreal}a) true${dsemi}${nlreal}esac" "absent"
## Specificity: a DIFFERENT rule's id must not suppress R-070 (no cross-leakage).
expect_rule "R-070" "## style-ok: R-034${nlreal}case x in${nlreal}a) true${dsemi}${nlreal}esac" "present"
## Boundary: a longer id that merely PREFIX-contains R-070 must not suppress it.
expect_rule "R-070" "## style-ok: R-0700${nlreal}case x in${nlreal}a) true${dsemi}${nlreal}esac" "present"

## AST-aware waivers: a '## style-ok:' line inside a HEREDOC body is DATA, not a
## real comment, so it must NOT waive -- otherwise a fixture heredoc silently
## disables the gate for the whole file (a false-green). Both the per-rule id
## override and the named waiver_tag path honor this.
expect_rule "R-070" "cat <<'EOF'${nlreal}## style-ok: R-070${nlreal}EOF${nlreal}case x in${nlreal}a) true${dsemi}${nlreal}esac" "present"
expect_rule "R-034" "cat <<'EOF'${nlreal}## style-ok: allow-echo${nlreal}EOF${nlreal}echo hi" "present"
## The REAL comment forms still waive (AST change must not break genuine waivers).
expect_rule "R-034" "## style-ok: allow-echo${nlreal}echo hi" "absent"
## A TRAILING inline comment is not a line-leading waiver: the grammar wants the
## waiver on its OWN line, so 'cmd ## style-ok: X' must NOT suppress -- both the
## named-tag path and the id-override path.
expect_rule "R-034" "echo hi ## style-ok: allow-echo" "present"
expect_rule "R-034" "echo hi ## style-ok: R-034"       "present"

## Python is tokenize-aware too: a '## style-ok:' line inside a triple-quoted
## STRING is data, not a comment, so it must not waive; a genuine '#' comment
## still does. A non-ASCII byte (built at runtime so THIS file stays ASCII) trips
## R-001, the rule the spoofed waiver tries to silence.
emdash=$'\342\200\224'
py_spoof_out="$(py_gate_output '#!/usr/bin/python3' 'x = """' '## style-ok: allow-non-ascii' '"""' "y = \"${emdash}\"")"
if grep --quiet --fixed-strings -- 'R-001' <<< "${py_spoof_out}"; then
   printf '%s\n' "PASS: R-001 not waived by a '## style-ok:' inside a Python string"
else
   printf '%s\n' "FAIL: R-001 wrongly waived by a '## style-ok:' inside a Python string" >&2
   failures=$((failures + 1))
fi
py_real_out="$(py_gate_output '#!/usr/bin/python3' '## style-ok: allow-non-ascii' "y = \"${emdash}\"")"
## Liveness guard: an absence assertion must first confirm the gate RAN to its
## verdict -- a crash leaves R-001 absent too, which would falsely PASS.
if ! grep --quiet --extended-regexp \
      'all static checks passed|[0-9]+ check\(s\) failed' <<< "${py_real_out}"; then
   printf '%s\n' "FAIL: gate produced no verdict for the Python real-comment fixture" >&2
   failures=$((failures + 1))
elif grep --quiet --fixed-strings -- 'R-001' <<< "${py_real_out}"; then
   printf '%s\n' "FAIL: R-001 not waived by a genuine Python '#' comment" >&2
   failures=$((failures + 1))
else
   printf '%s\n' "PASS: R-001 waived by a genuine Python '#' comment"
fi

## R-030/R-031: a newline emitted without an explicit '' data argument must be
## FLAGGED -- both 'printf \n' (newline in the format) and a bare 'printf %s\n'
## (data arg omitted). The compliant 'printf %s\n' "" and a normal data printf
## must be SPARED -- 'printf %s\n' "" is the correct newline spelling and is a
## legitimate blank-line output, not a violation.
expect_rule "R-030/R-031" "printf ${sq}${nl}${sq}"              "present"
expect_rule "R-030/R-031" "printf ${sq}%s${nl}${sq}"            "present"
expect_rule "R-030/R-031" "printf ${sq}%s${nl}${sq} ${dq}${dq}" "absent"
expect_rule "R-030/R-031" "printf ${sq}%s${nl}${sq} hello"      "absent"
## '--' is an OPTION, not a data argument -- 'printf -- \n' still needs the explicit
## "" (the old 'len(args) != 2' counted '--' as the data arg and spared it). A
## '-v NAME' target writes to a variable (emits nothing) and is spared.
expect_rule "R-030/R-031" "printf -- ${sq}${nl}${sq}"          "present"
expect_rule "R-030/R-031" "printf -v v ${sq}${nl}${sq}"        "absent"
## A trailing comment does not supply a data argument, so a commented bare
## form is still a violation; the compliant form stays spared even commented.
expect_rule "R-030/R-031" "printf ${sq}%s${nl}${sq} # blank"        "present"
expect_rule "R-030/R-031" "printf ${sq}%s${nl}${sq} ${dq}${dq} # ok" "absent"
## The 'printf-format' waiver now covers R-031 too (the bare newline form), not
## only R-030's format-injection form -- a printf missing its explicit '' arg is
## SPARED when the file carries the waiver.
expect_rule "R-030/R-031" "## style-ok: printf-format${nlreal}printf ${sq}%s${nl}${sq}" "absent"
## The finding is DISPLAYED as the composite 'R-030/R-031'; that exact tag must
## work as a per-rule override (override_ids), so a user copying it from the
## finding does not hit a silent no-op.
expect_rule "R-030/R-031" "## style-ok: R-030/R-031${nlreal}printf ${sq}${nl}${sq}" "absent"

## R-030: a printf inside a single-quoted program handed to ANOTHER interpreter
## (awk here, whose printf takes a comma-separated list and interpolates nothing
## from the shell) is NOT a shell printf. The AST sees it as text inside a
## single-quoted Word argument to 'awk', never a command, so it is not extracted
## -- the cross-line quote walker the former gate needed is gone.
awk_program="awk -v a=\"\${x}\" \\${nl}   ${sq}BEGIN {${nl}      if (a <= 0) { printf \"0.00\"; exit }${nl}      printf \"%.2f\", a / 2;${nl}    }${sq}"
expect_rule "R-030 printf format" "${awk_program}" "absent"
## CANARY: a REAL shell printf on the line AFTER the awk program must still fire
## -- the awk program's inner printfs are data, but the next line is a live call.
expect_rule "R-030 printf format" "${awk_program}${nlreal}printf \"bad \${x}\\n\"" "present"

## R-030 has two checks. INJECTION: a DOUBLE-quoted or UNQUOTED format with a
## '$' or backtick reads '$var' / command substitution INTO the format.
## FIXED FORMAT: any other format than '%s\n' / '%s' / '%s\0' is flagged; text
## goes in the data argument. Exempt from the fixed-format check: 'printf -v'
## (R-041), a '%q'-only format, the numeric probe ('%d' with stdout AND stderr
## on /dev/null), and the file-wide waivers. printf's own options ('-v NAME',
## '--') are skipped so the FORMAT is judged, not the option.
r030fmt="R-030 printf format string"
r030inj="R-030 printf format string must not interpolate"
r030fixed="R-030 printf format string must be"
bt='`'
## CANARY: a text-bearing '%s' format FAILS the fixed-format check (the injection-
## only gate passed it).
expect_rule "${r030fixed}" "printf ${sq}%s: kept %s${nl}${sq} ${dq}\${a}${dq} ${dq}\${b}${dq}" "present"
## Verb / padding formats are flagged in any quoting:
expect_rule "${r030fixed}" "printf ${sq}%d${sq} ${dq}\${1}${dq}"               "present"
expect_rule "${r030fixed}" "printf ${sq}%8d${sq} ${dq}\${1}${dq}"              "present"
expect_rule "${r030fixed}" "printf ${sq}%-12s${sq} ${dq}\${a}${dq}"            "present"
expect_rule "${r030fixed}" "printf %d ${dq}\${1}${dq}"                         "present"
expect_rule "${r030fixed}" "printf ${dq}%02x${dq} ${dq}\${n}${dq}"             "present"
expect_rule "${r030fixed}" "printf ${dq}%(%Y)T${dq} -1"                        "present"
expect_rule "${r030fixed}" "printf ${sq}%s${nl}%s${nl}${sq} a b"               "present"
## The allowed formats, in every quoting that yields the same format string:
expect_rule "${r030fmt}" "printf ${sq}%s${nl}${sq} a"                          "absent"
expect_rule "${r030fmt}" "printf ${dq}%s${nl}${dq} a"                          "absent"
expect_rule "${r030fmt}" "printf %s${bs}${bs}n a"                              "absent"
expect_rule "${r030fmt}" "printf ${sq}%s${sq} a"                               "absent"
expect_rule "${r030fmt}" "printf ${sq}%s${bs}0${sq} a"                         "absent"
## Numeric probe: '%d' with BOTH stdout and stderr on /dev/null is a validator.
## Stdout alone, or '2>&1 >/dev/null' (stderr still on the old stdout), emits.
expect_rule "${r030fmt}" "printf ${sq}%d${sq} ${dq}\${1}${dq} >/dev/null 2>&1 || exit 1" "absent"
expect_rule "${r030fmt}" "printf ${sq}%d${sq} ${dq}\${1}${dq} &>/dev/null || exit 1"     "absent"
expect_rule "${r030fixed}" "printf ${sq}%d${sq} ${dq}\${1}${dq} >/dev/null"              "present"
expect_rule "${r030fixed}" "printf ${sq}%d${sq} ${dq}\${1}${dq} 2>&1 >/dev/null"         "present"
expect_rule "${r030fixed}" "printf ${sq}x %d${sq} ${dq}\${1}${dq} >/dev/null 2>&1"       "present"
## 'printf -v' builds a string (R-041), emits nothing -- spared:
expect_rule "${r030fmt}" "printf -v hex ${dq}%02x${dq} ${dq}\${n}${dq}"        "absent"
expect_rule "${r030fmt}" "printf -v pad ${dq}%05d${dq} ${dq}\${n}${dq}"        "absent"
## '%q'-only formats (shell-escaping) are spared; '%q' with text is not:
expect_rule "${r030fmt}" "printf ${sq}%q${sq} ${dq}\${a}${dq}"                 "absent"
expect_rule "${r030fmt}" "printf ${sq}%q ${sq} ${dq}\$@${dq}"                  "absent"
expect_rule "${r030fixed}" "printf ${sq}source %q${nl}${sq} ${dq}\${a}${dq}"   "present"
## A newline-only format with no data arg is R-031's finding, not a second R-030:
expect_rule "${r030fixed}" "printf ${sq}${nl}${sq}"                            "absent"
## Waivers: the file-wide 'printf-format' tag and the per-rule id override.
expect_rule "${r030fmt}" "## style-ok: printf-format${nlreal}printf ${sq}%-12s|${nl}${sq} a" "absent"
expect_rule "${r030fmt}" "## style-ok: R-030${nlreal}printf ${sq}x %s${nl}${sq} a"           "absent"
## A '$' or backtick in a double/unquoted format DOES interpolate -- FLAGGED:
expect_rule "${r030inj}" "printf ${dq}%d \${x}${dq} ${dq}\${1}${dq}"           "present"
expect_rule "${r030inj}" "printf ${dq}%02x \${y}${dq} ${dq}\${n}${dq}"         "present"
expect_rule "${r030inj}" "printf ${dq}v ${bt}id${bt}${dq}"                     "present"
## CANARY: an apostrophe INSIDE a double-quoted format (any English contraction,
## "don't") is a LITERAL apostrophe, NOT a single-quote opener, so a '$var' AFTER
## it still interpolates INTO the format and must be FLAGGED. FAILS pre-fix: a
## scan blind to double-quote context read the apostrophe as opening a
## single-quoted run and skipped the real '$x' -- a format-injection false
## NEGATIVE in a security rule.
expect_rule "${r030fmt}" "printf ${dq}don${sq}t do \${x}${nl}${dq}"            "present"
expect_rule "${r030fmt}" "printf ${dq}it${sq}s \${HOME}${dq}"                  "present"
## CANARY: a CONCATENATED single-quoted format 'x'$name'y' interpolates $name INTO
## the format (a real %n injection). Its outer chars are both "'", but a bash
## single-quoted string cannot CONTAIN a "'", so this is 'x' . $name . 'y' -- NOT a
## literal -- and must be FLAGGED. FAILS pre-fix (the outer-quote heuristic stamped
## the whole word single_quoted and spared it).
expect_rule "${r030fmt}" "printf ${sq}x${sq}\$name${sq}y${sq} 1 2"             "present"
## CANARY: 'x''$name' is TWO ADJACENT single-quoted segments ('x' . '$name'), so
## $name stays LITERAL (single quotes suppress it) -- SPARED. A naive "inner has a
## quote" heuristic would wrongly flag it; the quote-SEGMENT scan does not.
expect_rule "${r030inj}" "printf ${sq}x${sq}${sq}\$name${sq} 1 2"             "absent"
## a PURE single-quoted '\$name' is a LITERAL dollar (no interpolation) -- not an
## injection (the fixed-format check still flags its text).
expect_rule "${r030inj}" "printf ${sq}\$name${sq}"                            "absent"
expect_rule "${r030fixed}" "printf ${sq}\$name${sq}"                          "present"
## 'printf -v NAME' with NO format string has nothing to judge -- SPARED.
expect_rule "${r030fmt}" "printf -v onlyname"                                 "absent"
## '-v NAME' / '--' options skipped, so the FORMAT is what is judged:
expect_rule "${r030fmt}" "printf -v out ${sq}%s${sq} ${dq}\${1}${dq}"          "absent"
expect_rule "${r030inj}" "printf -v out ${dq}bad \${x}${dq} ${dq}\${1}${dq}"   "present"
expect_rule "${r030fmt}" "printf -- ${dq}bad \${x}${dq}"                       "present"
## a NON-bare '-v' spelling (attached '-vNAME', quoted '"-v"') is STILL the option,
## so the real FORMAT after it is judged -- else a $(...) format smuggles past R-030.
## FAILS pre-fix: the exact word=="-v" match read the spelled -v AS the format.
expect_rule "${r030inj}" "printf -vfoo ${dq}\$(id)${dq}"                       "present"
expect_rule "${r030fmt}" "printf ${dq}-v${dq} foo ${dq}\$(id)${dq}"            "present"
## An allowlisted verb is safe in any quoting.
expect_rule "${r030fmt}" "printf ${sq}%s${nl}${sq} ${dq}\${1}${dq}"            "absent"

## A printf spelled INSIDE another printf's double-quoted DATA argument is a
## payload string, not a command -- e.g. a canary feeding a deliberately malformed
## 'printf %s\n a b c' to a checker. The outer printf is compliant; the nested one
## must NOT be extracted and flagged. The format loop tracks quote depth so only a
## depth-zero printf is judged. FAILS on the pre-fix gate, which flagged the nested
## format.
expect_rule "${r030fmt}" "printf ${sq}%s${nl}${sq} ${dq}note printf ${sq}bad %s here${sq} a b c${dq}" "absent"
## CANARY: quote depth resets per line, so a REAL violation on the NEXT line still
## fires -- a nested-printf line must not fail the rule OPEN for what follows.
expect_rule "${r030fmt}" "printf ${sq}%s${nl}${sq} ${dq}has printf ${sq}x %s${sq}${dq}${nlreal}printf ${dq}real \${bad}${dq}" "present"
## A printf spelled in a trailing '#' comment is documentation, not a call: spared.
expect_rule "${r030fmt}" "printf ${sq}%s${nl}${sq} ${dq}\${v}${dq} ${hash} printf ${sq}%d${sq} ${dq}\${x}${dq}" "absent"
## CANARY: an unquoted backslash escapes ONE character (a literal quote), it does not
## open a string -- so a real violation after '\"' must still be flagged. FAILS on a
## walker that treats '\"' as a string opener (fail-OPEN).
expect_rule "${r030fmt}" "echo \\${dq} ${sc} printf ${dq}bad \${x}${nl}${dq}" "present"
## A '#' inside a substring-removal expansion '${v#/p}' is not a comment, so a real printf
## violation later on the same line is still flagged (not masked by a false comment-truncation).
expect_rule "${r030fmt}" "x=${dollar}{v${hash}/p} ${sc} printf ${dq}bad \${z}${dq}" "present"

## A '#' INSIDE the format is not a comment: a DOUBLE-quoted format with a '#'
## banner still interpolates and is FLAGGED (the AST parses the whole quoted
## word, indent and all -- no comment-glob to mislead it).
hash='#'
indent='   '
banner="${hash}${hash}${hash}"
expect_rule "${r030fmt}" "${indent}printf ${dq}${nl}${banner} \${x} ${banner}${nl}${dq} ${dq}\${1}${dq}" "present"
## A double-quoted violation with a '#' only in a TRAILING comment is still flagged;
## the comment is not part of the format.
expect_rule "${r030fmt}" "${indent}printf ${dq}%d \${x}${dq} ${dq}\${1}${dq} ${hash} count" "present"
## A real comment -- '#' is the first non-blank character -- is prose, not a
## printf CALL, so it is SPARED, indented too (the AST never parses it as a
## command).
expect_rule "${r030fmt}" "${indent}${hash} printf ${dq}%d \${x}${dq} ${dq}\${1}${dq}"    "absent"
expect_rule "${r030fmt}" "${hash} printf ${dq}%d \${x}${dq} ${dq}\${1}${dq}"             "absent"

## 'printf %s\n' "" is the correct newline spelling (R-030/R-031 REQUIRE it) and
## a legitimate blank-line output, so no rule may flag it. Pin that nothing
## tagged R-042 fires on this form: a blank-line-separator check would contradict
## R-030/R-031 and must not exist.
expect_rule "R-042" "printf ${sq}%s${nl}${sq} ${dq}${dq}"       "absent"

## R-034: 'echo' run as a command must be FLAGGED; 'echo' as a bareword inside
## a string or as another command's argument must be SPARED (the command-
## position anchoring that replaced the old '[[:space:]]echo' form).
expect_rule "R-034" "echo hi"                                   "present"
## echo run as a condition command (line-start keyword) must also be FLAGGED.
expect_rule "R-034" "if echo hi${sc} then true${sc} fi"         "present"
expect_rule "R-034" "printf ${sq}%s${nl}${sq} ${dq}a echo b${dq}" "absent"
expect_rule "R-034" "has echo"                                  "absent"
## The per-rule id override coexists with a rule's own named waiver: '## style-ok:
## R-034' suppresses echo just as 'allow-echo' does.
expect_rule "R-034" "## style-ok: R-034${nlreal}echo hi"        "absent"

## R-070: a ';;' at END-OF-LINE glued to the arm command, jammed ('true;;') or
## spaced ('true ;;'), is FLAGGED (here the spaced form, ';;' ending the line).
expect_rule "R-070" "case x in${nlreal}a) true${sp}${dsemi}${nlreal}esac"  "present"

## The DOUBLE-quoted newline form is equally correct and equally unflagged.
expect_rule "R-042" "printf ${dq}%s${nl}${dq} ${dq}${dq}"        "absent"

## R-011: both the long toggle and the short 'set +e' must be FLAGGED.
expect_rule "R-011" "set +o errexit"                             "present"
expect_rule "R-011" "set +e"                                     "present"

## R-013: shell options in long '-o' name, one per line. Short-flag enables of
## errexit/nounset (set -e, set -eu, set -euo pipefail) and >1 option on one
## 'set' line (set -o a -o b) are FLAGGED; a lone 'set -o <name>', 'set --'
## positional-param forms, and a bare 'set -x'/'set -f' (no e/u) are SPARED.
r013='R-013 set options long-form one-per-line'
expect_rule "${r013}" "set -eu"                                  "present"
expect_rule "${r013}" "set -e"                                   "present"
expect_rule "${r013}" "set -euo pipefail"                        "present"
expect_rule "${r013}" "set -o errexit -o nounset"               "present"
expect_rule "${r013}" "set -o errexit"                           "absent"
expect_rule "${r013}" "set -o nounset"                           "absent"
expect_rule "${r013}" "set -- ${dq}\$@${dq}"                     "absent"
## End-of-options makes the rest POSITIONAL, so these enable nothing: SPARED
## (the token skip stops at a bare '--'). Regression for the false positive
## where '--' was scanned through to a following '-e'/'-eu'.
expect_rule "${r013}" "set -- -e"                                "absent"
expect_rule "${r013}" "set -- ${dq}\$@${dq} -eu"                 "absent"
## A trailing '#' comment that mentions 'set -e' is documentation: SPARED (the
## skip stops at the '#' token).
expect_rule "${r013}" "set -o errexit # equivalent to set -e"    "absent"
expect_rule "${r013}" "set -x"                                   "absent"
## Bypass forms (both reviewers caught): e/u in a LATER token, uppercase flags
## in the bundle, and a long-then-short mix -- all FLAGGED.
expect_rule "${r013}" "set -x -e"                                "present"
expect_rule "${r013}" "set -Eeuo pipefail"                       "present"
expect_rule "${r013}" "set -o errexit -u"                        "present"
## 'set -E' (errtrace, no e/u) stays SPARED, like 'set -x'.
expect_rule "${r013}" "set -E"                                   "absent"
## A '## set -eu' comment is documentation, not code: SPARED.
expect_rule "${r013}" "## set -eu"                               "absent"
## Script-wide waiver disables it.
expect_rule "${r013}" "## style-ok: allow-short-set${nlreal}set -eu" "absent"

## R-051: a double-quoted inline trap command is FLAGGED; clearing a trap
## with an empty string is SPARED.
expect_rule "R-051" "trap ${dq}${del} -f x${dq} EXIT"            "present"
expect_rule "R-051" "trap ${dq}${dq} EXIT"                       "absent"
## A trap in a '#' comment is documentation, not a live trap, so it is SPARED
## (the leading '^[^#]*' skips it), mirroring R-070's comment handling.
expect_rule "R-051" "#trap ${dq}${del} -f x${dq} EXIT"           "absent"
## The parameterized named-function form is SPARED in all three spellings of
## the handler: bare, '$name', and the R-020-mandated '${name}'. Missing the
## braced one made R-051 and R-020 contradict each other.
expect_rule "R-051" "trap ${dq}handler \${signal}${dq} ERR"      "absent"
expect_rule "R-051" "trap ${dq}\$handler \${signal}${dq} ERR"    "absent"
expect_rule "R-051" "trap ${dq}\${handler} \${signal}${dq} ERR"  "absent"
## Still FLAGGED with a braced-variable leading token: a LITERAL argument
## means real command logic, not a dispatch to a named handler.
expect_rule "R-051" "trap ${dq}\${cmd} -f x${dq} EXIT"           "present"

## R-130: ':' used as a COMMAND is FLAGGED -- bare, and the truncate idiom
## ('`: > f`', '`if ! : > f`'). The parameter-default idiom and every colon
## that is not in command position are SPARED.
expect_rule "R-130" "${colon}"                                    "present"
expect_rule "R-130" "${colon} > ${dq}\${report}${dq}"            "present"
expect_rule "R-130" "if ! ${colon} > ${dq}\${report}${dq}${sc} then true${sc} fi" "present"
expect_rule "R-130" "${colon} ${dq}\${var:=default}${dq}"        "absent"
expect_rule "R-130" "value=${dq}\${var:-fallback}${dq}"          "absent"
expect_rule "R-130" "PATH=${dq}/a::/b${dq}"                      "absent"
expect_rule "R-130" "url=${dq}https://example.com${dq}"          "absent"
expect_rule "R-130" "## ${colon} > file in a comment"            "absent"

## R-070/R-074 vs '${#var}': the '#' inside a length expansion is CODE, not a
## comment start, so the AST parses it as a parameter expansion and the
## violation after it is still flagged; a REAL '#' comment still spares.
expect_rule "R-070" "case x in${nlreal}0) out=${dq}\${set:0:\${#set}}${dq} ${dsemi}${nlreal}esac" "present"
expect_rule "R-070" "case x in${nlreal}1) out=${dq}\${plain}${dq} ${dsemi}${nlreal}esac"          "present"
expect_rule "R-070" "argc=\${#args[@]}${sp}${sp}## a note about ;;"               "absent"
expect_rule "R-074" "[ ${dq}\${#a[@]}${dq} -eq 0 ]${sc} continue"                "present"

## R-021 / R-022 (local declaration position; local combined with command
## substitution) are GUIDANCE only -- not mechanically gate-enforced (the
## engine implements no such rule; the bash-style-guide tags them
## 'auto-detected: no'). No gate assertion here; a future AST rule would add one.

## R-026: the obsolete pre-4.4 empty-array guard '${arr[@]+"${arr[@]}"}' (a
## nounset workaround unneeded since bash 4.4) must be FLAGGED. The legitimate
## length '${#arr[@]}', a plain '${arr[@]}', and the conditional-substitution
## forms '${arr[@]:-fallback}' / '${arr[@]:+word}' must all be SPARED -- none
## is the '+alternate-directly-on-[@]' guard. Bodies are assembled from
## ${atall}/${altop} so the flagged literal never lives in this tracked file.
guard="\${arr${atall}${altop}\"\${arr${atall}}\"}"
expect_rule "R-026" "x=${guard}"                       "present"
## A COMPLETE loop so the AST parses (the engine rule needs a valid tree; the
## '${arr[@]+' guard is flagged wherever the parameter expansion sits).
expect_rule "R-026" "for x in ${guard}${sc} do :${sc} done" "present"
expect_rule "R-026" "n=\${#arr${atall}}"               "absent"
expect_rule "R-026" "p=\"\${arr${atall}}\""            "absent"
expect_rule "R-026" "f=\${arr${atall}:-fallback}"      "absent"
expect_rule "R-026" "c=\${arr${atall}:${altop}word}"   "absent"

## R-090: 'command -v' in code is FLAGGED; in a comment it is SPARED.
expect_rule "R-090" "if ! command${sp}-v foo${sc} then true${sc} fi" "present"
expect_rule "R-090" "## uses command${sp}-v not has"             "absent"
## ... and it does NOT fire in a POSIX '/bin/sh' script, where 'type -P' is
## undefined (SC3045) and sourcing has.bsh is not an option: 'command -v' is the
## only portable spelling, so flagging it would demand code shellcheck rejects.
expect_rule "R-090" "if ! command${sp}-v foo${sc} then true${sc} fi" "absent"  '#!/bin/sh'

## R-103: a COMMAND-POSITION 'exec <command>' is FLAGGED. An 'exec' that is an
## argument to another command, an fd-redirection exec, and a usage-TEXT line
## describing an 'exec' SUBCOMMAND with bracketed options are all SPARED -- the
## last one is why the trailing class excludes '['.
expect_rule "R-103" "exec${sp}some-command --flag"               "present"
expect_rule "R-103" "exec${sp}${dq}\${impl}${dq} ${dq}\$@${dq}" "present"
expect_rule "R-103" "  exec  [--workdir DIR] [--raw] -- CMD"     "absent"
expect_rule "R-103" "exec${sp}9>${dq}\${lock}${dq}"              "absent"
expect_rule "R-103" "docker${sp}exec${sp}-it name sh"            "absent"

## R-153: scraping the script's OWN comments for help/usage is FLAGGED. The
## '^##'/'^#' anchor plus a real '$0' or '${BASH_SOURCE}' self-reference operand
## on ONE command is the comment-scrape signature. Ported from a line regex to
## the shfmt AST: the discriminator is whether the self-reference is a REAL shell
## expansion operand, so the two structural calls a regex cannot make are pinned
## below -- an awk FIELD '$0' inside a single-quoted program is SPARED (no shell
## operand), and an anchor+self-ref that co-occur only in an inline COMMENT are
## SPARED (not a command's arguments). A plain 'dirname "${BASH_SOURCE[0]}"' or
## 'head "$0"' (no anchor) is spared. Anchor + self-ref assembled from fragments
## so this tracked file does not itself embed the flagged co-occurrence.
anchor="${caret}${hash}${hash}"
self0="${dollar}0"
selfbs="${dollar}{BASH_SOURCE[0]}"
comment="${hash}${hash}"
expect_rule "R-153" "help=${dq}${dollar}(grep ${sq}${anchor}${sq} -- ${dq}${self0}${dq})${dq}" "present"
expect_rule "R-153" "sed -n ${sq}s/${anchor} //p${sq} -- ${dq}${selfbs}${dq}"                  "present"
expect_rule "R-153" "here=${dq}${dollar}(dirname -- ${dq}${selfbs}${dq})${dq}"                  "absent"
expect_rule "R-153" "head --lines 5 -- ${dq}${self0}${dq}"                                      "absent"
expect_rule "R-153" "grep ${sq}${caret}pattern${sq} -- somefile.txt"                            "absent"
## AST-port regressions (each FAILS on a regex version, PASSES on the AST):
## (a) an UNQUOTED '$0' scrape MUST flag -- a real ParamExp operand. The reverted
##     'require quoted "$0"' regex MISSED this (false negative).
expect_rule "R-153" "grep ${sq}${anchor}${sq} -- ${self0}"                                     "present"
## (b) an awk over the SCRIPT ITSELF ('$0' the quoted operand) MUST flag.
expect_rule "R-153" "awk ${sq}/${anchor}/${sq} -- ${dq}${self0}${dq}"                           "present"
## (c) an awk STRING-CONCAT '"^##"$0' -- '$0' is an awk FIELD inside the
##     single-quoted program, NOT a shell operand -- MUST NOT flag. BOTH regex
##     versions flag it (the current one on the bare '$0', the reverted one on the
##     quote-adjacent '"$0'); only the AST tells the awk field from a shell operand.
expect_rule "R-153" "awk ${sq}{print ${dq}${anchor}${dq}${self0}}${sq} -- somefile.txt"        "absent"
## (d) an awk field '$0' over a DATA file (space form) -- MUST NOT flag. The exact
##     false positive the regex revert acknowledged as unavoidable.
expect_rule "R-153" "awk ${sq}/${anchor}/{seen=${self0}}${sq} -- somefile.txt"                 "absent"
## (e) an anchor + self-ref that co-occur only in an INLINE trailing COMMENT on a
##     code line -- MUST NOT flag. The line does not start with '#', so the line
##     regex did not skip it and flagged (false positive); the AST drops comments.
expect_rule "R-153" "true ${comment} grep ${sq}${anchor}${sq} over ${dq}${self0}${dq}"         "absent"
## (f) a scrape reading the script over a stdin REDIRECT -- MUST flag. The self-ref
##     is a redirect operand, not an argument, so an args-only scan missed it.
expect_rule "R-153" "grep ${sq}${anchor}${sq} < ${dq}${self0}${dq}"                            "present"
## (f2) a WRITE redirect to the script (not a read) -- MUST NOT flag; only an
##      input '<' / '<>' redirect reads the file.
expect_rule "R-153" "grep ${sq}${anchor}${sq} > ${dq}${self0}${dq}"                            "absent"
## (f3) a here-STRING feeds the path text, not the file contents -- MUST NOT flag.
expect_rule "R-153" "grep ${sq}${anchor}${sq} <<< ${dq}${self0}${dq}"                          "absent"
## (g) a scrape SPLIT across a pipe (read in the producer, filter in the consumer)
##     -- MUST flag.
expect_rule "R-153" "cat ${dq}${self0}${dq} | grep ${sq}${anchor}${sq}"                        "present"
## (h) an anchor and a self-ref living in UNRELATED nested substitutions of one
##     command (the anchor greps another file; $0 is only interpolated) -- MUST NOT
##     flag. Crossing a '$(...)' boundary paired the two halves (false positive).
selfhash="${dollar}{${hash}0}"
expect_rule "R-153" "echo ${dq}${dollar}(grep ${sq}${anchor}${sq} notes.txt)${dq} ${dq}x=${self0}${dq}" "absent"
## (i) '${#0}' is the script name's LENGTH (an integer), not the script path, so it
##     reads nothing -- MUST NOT flag.
expect_rule "R-153" "grep ${sq}${anchor}${sq} -- ${dq}${selfhash}${dq}"                        "absent"

## R-102: an extensionless but slashed path operand is FLAGGED; a flag or a
## variable operand is SPARED. (Body assembled below via ${sp} so this
## comment carries no literal invocation.)
expect_rule "R-102" "bash${sp}ci/dry-run-start"                  "present"
expect_rule "R-102" "sh${sp}/usr/local/bin/foo"                  "present"
expect_rule "R-102" "bash${sp}--norc script"                     "absent"
expect_rule "R-102" "bash${sp}\${script}"                        "absent"
## A '-n' (syntax-check, noexec) cluster never RUNS the script -> SPARED; a '-x'
## (execution + trace) cluster still runs it -> FLAGGED. Guards the noexec spare.
expect_rule "R-102" "bash${sp}-n${sp}foo.bash"                   "absent"
expect_rule "R-102" "bash${sp}-x${sp}foo.bash"                   "present"
## A short flag ending in 'sh' and a .sh script run AS the command (with a
## path argument) are NOT interpreter prepends; both matched the old '\b'
## anchor ('\b' also fires after '-' and '.'), so pin them SPARED.
expect_rule "R-102" "du${sp}-sh${sp}/home/user/.cache"           "absent"
expect_rule "R-102" "run${sp}wrapper.sh${sp}/etc/config"         "absent"

## R-094: 'ischroot' takes a session with its own mount namespace for a chroot.
expect_rule "R-094" "if ischroot --default-false${sc} then true${sc} fi" "present"
expect_rule "R-094" "ischroot --default-false" "present" '#!/bin/sh'
expect_rule "R-094" "sudo ischroot --default-false" "present"
expect_rule "R-094" "systemd-detect-virt --chroot --quiet" "present"
expect_rule "R-094" "systemd-detect-virt -r" "present"
expect_rule "R-094" "systemd-detect-virt --quiet" "absent"
expect_rule "R-094" "in-chroot-check" "absent"
expect_rule "R-094" "## uses in-chroot-check, not ischroot" "absent"
expect_rule "R-094" "systemd-detect-virt -qr" "present"
expect_rule "R-094" "sudo systemd-detect-virt --chroot" "present"
expect_rule "R-094" "sudo -r role systemd-detect-virt --quiet" "absent"

## R-095: 'pipefail' breaks the config-package-dev snippets.
expect_rule "R-095" $'set -o pipefail\n#DEBHELPER#' "present"
expect_rule "R-095" $'set -o pipefail\nset +o pipefail\n#DEBHELPER#\nset -o pipefail' "absent"
expect_rule "R-095" "#DEBHELPER#" "absent"

## R-120: a separator-glued 'rm', and a real 'rm' next to a safe-rm on one
## line, are both FLAGGED (the invert no longer spares the whole line).
expect_rule "R-120" "true${sc}${del} -rf x"                      "present"
expect_rule "R-120" "safe-${del} -- a${sc}${sp}${del} -rf b"     "present"
## ...but 'git rm' -- a tracked, reversible delete -- is SPARED, INCLUDING with
## git global options between 'git' and 'rm' ('git -C <dir> rm' is the common
## test/CI form). A real 'rm' after a non-'rm' git subcommand is still FLAGGED.
expect_rule "R-120" "git${sp}${del} -f a"                        "absent"
expect_rule "R-120" "git${sp}-C${sp}x${sp}${del} -f a"           "absent"
expect_rule "R-120" "git${sp}-c${sp}k=v${sp}${del} b"            "absent"
expect_rule "R-120" "git${sp}-C${sp}x${sp}log${sp}&&${sp}${del} -rf z" "present"

## R-221: a helper-scripts /usr/bin or /usr/sbin tool invoked through a
## ${HELPER_SCRIPTS_PATH}-prefixed COMMAND WORD is FLAGGED -- an absolute command
## word bypasses PATH so a /usr/local/bin override cannot shadow it; call it bare.
expect_rule "R-221" '"${HELPER_SCRIPTS_PATH:-}"/usr/bin/sanitize-string nolimit x' "present"
expect_rule "R-221" '"${HELPER_SCRIPTS_PATH}"/usr/sbin/anondate --help' "present"
## SPARED: SOURCING a /usr/libexec helper keeps the ${HELPER_SCRIPTS_PATH:-} prefix
## (libexec is off PATH by design); a bare tool name; and an ASSIGNMENT of the path
## to a variable (the run-via-helper-scripts wrapper reference, invoked via the var).
expect_rule "R-221" 'source "${HELPER_SCRIPTS_PATH:-}"/usr/libexec/helper-scripts/has.bsh' "absent"
expect_rule "R-221" 'sanitize-string nolimit x'                 "absent"
expect_rule "R-221" 'w="${HELPER_SCRIPTS_PATH}/usr/bin/run-via-helper-scripts"' "absent"

## R-170: a hardcoded temp path must be FLAGGED, including the inline
## '${TMPDIR:-/tmp}' fallback idiom the rule exists to retire.
expect_rule "R-170" "work=${dq}${tmpp}/covwork${dq}"             "present"
expect_rule "R-170" "d=\$(mktemp -- ${dq}${tmpp}/x.XXXXXX${dq})" "present"
expect_rule "R-170" "d=${dq}\${TMPDIR:-${tmpp}}/x${dq}"          "present"
expect_rule "R-170" "cp -- foo ${tmpp}"                          "present"
## ... and the temp-dir variable INITIALISATIONS must be SPARED: they are the
## one place the literal belongs. Both the canonical guarded form and the
## bare/exported/bwrap spellings.
expect_rule "R-170" "[ -v TMP ] || TMP=${tmpp}"                  "absent"
expect_rule "R-170" "TMPDIR=${tmpp}"                             "absent"
expect_rule "R-170" "export TEMP=${tmpp}"                        "absent"
expect_rule "R-170" "readonly TEMPDIR=${tmpp}"                   "absent"
expect_rule "R-170" "bw+=(--setenv TMPDIR ${tmpp})"              "absent"
## Neither a different path that merely ENDS in '/tmp', nor a longer name
## that merely STARTS with '/tmp', is the hardcode.
expect_rule "R-170" "d=${dq}debian${tmpp}/usr${dq}"              "absent"
expect_rule "R-170" "d=${dq}/var${tmpp}/persist${dq}"            "absent"
expect_rule "R-170" "d=${dq}${tmpp}fs/thing${dq}"                "absent"
expect_rule "R-170" "d=${dq}\${TMP}/mine${dq}"                   "absent"
## A '/tmp' rooted in an expansion or in HOME is a subdirectory named tmp,
## not the absolute system path, so it must be SPARED.
expect_rule "R-170" "d=${dq}\${build_dir}/tmp/x${dq}"            "absent"
expect_rule "R-170" "d=${dq}\$(pwd)/tmp${dq}"                    "absent"
expect_rule "R-170" "d=~/tmp"                                    "absent"
## The initialisation is spared QUOTED as well as bare -- both quote styles,
## and the bwrap form.
expect_rule "R-170" "TMP=${dq}${tmpp}${dq}"                      "absent"
expect_rule "R-170" "export TMPDIR=${sq}${tmpp}${sq}"            "absent"
expect_rule "R-170" "readonly TEMP=${dq}${tmpp}${dq}"            "absent"
expect_rule "R-170" "bw+=(--setenv TMPDIR ${dq}${tmpp}${dq})"    "absent"
## ... but a temp-dir var assigned a SUBPATH of /tmp is still a hardcode:
## only the bare '<VAR>=/tmp' initialisation is spared.
expect_rule "R-170" "TMPDIR=${tmpp}/wrong"                       "present"
## A script-wide waiver disables the rule for the whole file.
expect_rule "R-170" "## style-ok: no-tmp-hardcode${nlreal}w=${dq}${tmpp}/x${dq}" "absent"

## R-171: a temp-dir fallback guarded by '-v' (set-ness) must be FLAGGED -- an
## exported-empty value passes '[ -v TMP ]', so the fallback is skipped and a later
## mktemp targets '/'. The fixtures carry the literal '[ -v' only inside a quoted
## expect_rule ARGUMENT; R-171's start boundary excludes a preceding quote, so they
## never self-trip the rule on this tracked file (the quoted form is spared).
expect_rule "R-171" "[ -v TMP ] || TMP=${tmpp}"                  "present"
expect_rule "R-171" "[ -v TMPDIR ] || TMPDIR=${tmpp}"            "present"
expect_rule "R-171" "[[ -v TEMP ]] || TEMP=${tmpp}"              "present"
expect_rule "R-171" "[ -v TEMPDIR ] || export TEMPDIR=${tmpp}"   "present"
## SPARED: the safe non-empty form; a non-temp set-check (where empty is a real
## distinct state); a '-v' temp check with NO '|| <same var>=' fallback; a fallback
## assigning a DIFFERENT var; and the file-wide waiver.
expect_rule "R-171" "[ -n ${dq}${dollar}{TMP:-}${dq} ] || TMP=${tmpp}" "absent"
expect_rule "R-171" "[ -v MSGCOLLECTOR_REPO ] || MSGCOLLECTOR_REPO=${dq}${dq}" "absent"
expect_rule "R-171" "[ -v TMP ] && use_tmp"                      "absent"
expect_rule "R-171" "[ -v TMP ] || OTHER=${tmpp}"                "absent"
expect_rule "R-171" "## style-ok: R-171${nlreal}[ -v TMP ] || TMP=${tmpp}" "absent"

## R-172: a 'mkdir' creating a temp dir must set the mode ATOMICALLY with
## '--mode='. The command word and the '$TMPDIR' operand are assembled at run
## time so neither the literal 'mkdir ... $TMPDIR' nor a bare '$TMP' ever
## appears in THIS tracked file (which the gate greps and would, correctly,
## flag as an R-172 violation).
mkd='mkdir'
tv="${dollar}TMPDIR"
tvbrace="${dollar}{TMP}"
tvalias="${dollar}TMP"
## The missing-mode form -- the exact regression: perms dropped entirely FLAGS
## the mkdir line. The split-into-a-following-'chmod' form is now R-173's domain
## (it carries a concrete 'install -d -m' fix); R-172 DEFERS it so the two do not
## double-report, so there R-172 is ABSENT and R-173 PRESENT (see the R-173 block).
expect_rule "R-172" "${mkd}${sp}--parents${sp}--${sp}${dq}${tv}${dq}"                                  "present"
expect_rule "R-172" "${mkd}${sp}--parents${sp}--${sp}${dq}${tv}${dq}${nlreal}chmod${sp}700${sp}--${sp}${dq}${tv}${dq}" "absent"
expect_rule "R-173" "${mkd}${sp}--parents${sp}--${sp}${dq}${tv}${dq}${nlreal}chmod${sp}700${sp}--${sp}${dq}${tv}${dq}" "present"
## ...but WAIVING R-173 must NOT also disable R-172's TOCTOU finding (the deferral
## is gated on R-173 actually applying): with the R-173 waiver, R-173 is absent yet
## R-172 fires -- else the security check is silently dropped by a style waiver.
expect_rule "R-173" "## style-ok: allow-mkdir-then-chmod${nlreal}${mkd}${sp}--parents${sp}--${sp}${dq}${tv}${dq}${nlreal}chmod${sp}700${sp}--${sp}${dq}${tv}${dq}" "absent"
expect_rule "R-172" "## style-ok: allow-mkdir-then-chmod${nlreal}${mkd}${sp}--parents${sp}--${sp}${dq}${tv}${dq}${nlreal}chmod${sp}700${sp}--${sp}${dq}${tv}${dq}" "present"
## The '$TMP' alias operand (e.g. 'TMP=\"\$TMPDIR\"; mkdir ... \"\$TMP\"').
expect_rule "R-172" "${mkd}${sp}--parents${sp}--${sp}${dq}${tvalias}${dq}"                             "present"
## The short '-m' is atomic but must be the long '--mode=' -- standalone,
## attached, and bundled ('-pm700') spellings all FLAG.
expect_rule "R-172" "${mkd}${sp}-m${sp}700${sp}--${sp}${dq}${tv}${dq}"                                 "present"
expect_rule "R-172" "${mkd}${sp}-m700${sp}--${sp}${dq}${tv}${dq}"                                      "present"
expect_rule "R-172" "${mkd}${sp}-pm700${sp}--${sp}${dq}${tv}${dq}"                                     "present"
## A wrapper (sudo/env/command) does not bypass R-172: the real mkdir is peeled.
## CANARY: the pre-effective_call gate keyed on the wrapper basename and MISSED
## 'sudo mkdir ... $TMPDIR' / 'env VAR=1 mkdir ... $TMPDIR'.
expect_rule "R-172" "sudo${sp}${mkd}${sp}--parents${sp}--${sp}${dq}${tv}${dq}"                          "present"
expect_rule "R-172" "env${sp}VAR=1${sp}${mkd}${sp}--parents${sp}--${sp}${dq}${tv}${dq}"                 "present"
## The compliant atomic long form is SPARED -- both '--mode=700' and
## '--mode 700', and the '${TMP}' brace operand.
expect_rule "R-172" "${mkd}${sp}--parents${sp}--mode=700${sp}--${sp}${dq}${tv}${dq}"                   "absent"
expect_rule "R-172" "${mkd}${sp}--mode${sp}700${sp}--${sp}${dq}${tv}${dq}"                             "absent"
expect_rule "R-172" "${mkd}${sp}--mode=700${sp}--${sp}${dq}${tvbrace}${dq}"                            "absent"
## A COMPLIANT wrapped mkdir stays spared -- the peel must not invent a false positive.
expect_rule "R-172" "sudo${sp}${mkd}${sp}--mode=700${sp}--${sp}${dq}${tv}${dq}"                         "absent"
## An UNAMBIGUOUS getopt_long abbreviation of '--mode' is atomic too, so it is
## SPARED just like the full spelling -- '--mod=700' and the space form
## '--mod 700' (whose '700' the scan must skip as the option's value, not read as
## an operand). CANARY: the pre-abbrev exact-match code missed '--mod', flagging
## a compliant mkdir (a false positive).
expect_rule "R-172" "${mkd}${sp}--parents${sp}--mod=700${sp}--${sp}${dq}${tv}${dq}"                    "absent"
expect_rule "R-172" "${mkd}${sp}--mod${sp}700${sp}--${sp}${dq}${tv}${dq}"                              "absent"
## A mkdir NOT creating a temp dir is none of R-172's business, and a name that
## merely STARTS with a temp prefix ('$TMPFILE') is not the temp DIR family.
expect_rule "R-172" "${mkd}${sp}--parents${sp}--${sp}${dq}${dollar}dir${dq}"                           "absent"
expect_rule "R-172" "${mkd}${sp}--parents${sp}--${sp}${dq}${dollar}TMPFILE${dq}"                       "absent"
## A script-wide waiver disables the rule for the whole file.
expect_rule "R-172" "## style-ok: allow-mkdir-no-mode${nlreal}${mkd}${sp}--parents${sp}--${sp}${dq}${tv}${dq}" "absent"
## The mode is judged on the mkdir COMMAND, not the whole line: a '--mode' in a
## trailing comment or a SECOND command on the line must NOT mask a mode the
## mkdir itself lacks (the whole-line-grep bypass).
expect_rule "R-172" "${mkd}${sp}--${sp}${dq}${tv}${dq}${sc}${sp}foo${sp}--mode=700"                  "present"
expect_rule "R-172" "${mkd}${sp}--parents${sp}--${sp}${dq}${tv}${dq}${sp}${sp}${hash}${sp}--mode=700" "present"
expect_rule "R-172" "foo${sp}--mode=700${sc}${sp}${mkd}${sp}--parents${sp}--${sp}${dq}${tv}${dq}"     "present"
## ... but a COMPLIANT mkdir followed by another command on the line is SPARED:
## the '&& cd' must not read as ambiguous and false-positive.
expect_rule "R-172" "${mkd}${sp}--parents${sp}--mode=700${sp}--${sp}${dq}${tv}${dq}${sp}&&${sp}cd${sp}--${sp}${dq}${tv}${dq}" "absent"
## A backtick command substitution is COMMAND position -> a temp mkdir there is
## still checked. And a name that merely STARTS with a temp prefix followed by a
## word char ('$TMPDIR_SUFFIX') is a DIFFERENT variable, not the temp dir.
btick='`'
expect_rule "R-172" "foo=${btick}${mkd}${sp}--parents${sp}--${sp}${dq}${tv}${dq}${btick}"    "present"
expect_rule "R-172" "${mkd}${sp}--parents${sp}--${sp}${dq}${dollar}TMPDIR_SUFFIX${dq}"        "absent"

## R-173: 'mkdir DIR' immediately followed by a same-dir 'chmod MODE DIR' must be
## one atomic 'install -d -m MODE -- DIR'. 'mkdir'/'chmod' and the operand are
## assembled from fragments so no real command-position 'mkdir ...; chmod ...'
## ever appears in THIS tracked file (which the gate would, correctly, flag).
chm='chmod'
## 'dir173' not 'dd' -- 'dd' is the file-wide '--' fragment (R-062/R-192 cases);
## reusing it here would shadow it below this point and break those.
dir173="${dollar}d"
## PRESENT -- the anti-pattern, all adjacency spellings:
## newline-separated, ';'-separated on one line, and the '&&' form.
expect_rule "R-173" "${mkd}${sp}-p${sp}${dir173}${nlreal}${chm}${sp}0755${sp}${dir173}"                "present"
expect_rule "R-173" "${mkd}${sp}${dir173}${sc}${sp}${chm}${sp}700${sp}${dir173}"                       "present"
expect_rule "R-173" "${mkd}${sp}-p${sp}${dir173}${sp}&&${sp}${chm}${sp}700${sp}${dir173}"              "present"
## A quoted-expansion operand matched textually on both sides.
expect_rule "R-173" "${mkd}${sp}--parents${sp}--${sp}${dq}${dir173}${dq}${nlreal}${chm}${sp}0700${sp}--${sp}${dq}${dir173}${dq}" "present"
## Detect-only (fires, but the fixer leaves them -- see the fix suite): a
## symbolic mode, and a wrapped 'sudo mkdir; sudo chmod'.
expect_rule "R-173" "${mkd}${sp}${dir173}${nlreal}${chm}${sp}u+rwx${sp}${dir173}"                      "present"
expect_rule "R-173" "sudo${sp}${mkd}${sp}-p${sp}${dir173}${nlreal}sudo${sp}${chm}${sp}700${sp}${dir173}" "present"
## ABSENT -- not the anti-pattern:
## the compliant atomic form itself.
expect_rule "R-173" "install${sp}-d${sp}-m${sp}0755${sp}--${sp}${dq}${dir173}${dq}"                "absent"
## different directories (textually not the same operand).
expect_rule "R-173" "${mkd}${sp}a${nlreal}${chm}${sp}700${sp}b"                                "absent"
## a command between the two -- not 'immediately followed'.
expect_rule "R-173" "${mkd}${sp}${dir173}${nlreal}echo${sp}x${nlreal}${chm}${sp}700${sp}${dir173}"     "absent"
## a RECURSIVE chmod -- 'install -d -m' modes only the dir, so not equivalent.
expect_rule "R-173" "${mkd}${sp}${dir173}${nlreal}${chm}${sp}-R${sp}700${sp}${dir173}"                 "absent"
## mkdir with no following chmod is not a pair.
expect_rule "R-173" "${mkd}${sp}-p${sp}${dir173}"                                                  "absent"
## a script-wide waiver disables the rule for the whole file.
expect_rule "R-173" "## style-ok: allow-mkdir-then-chmod${nlreal}${mkd}${sp}-p${sp}${dir173}${nlreal}${chm}${sp}700${sp}${dir173}" "absent"
## Detect-only, MODE classification edge cases:
## a dash-led mode is the chmod MODE, not an option (chmod's mode alphabet is
## disjoint from its flag letters) -- still a pair, still flagged. The REMOVE
## symbolic form ('-w', '-r'), the octal dash form ('-700'), and REPEATED dash
## modes ('-w -x', which chmod folds into one mode) are all covered.
expect_rule "R-173" "${mkd}${sp}${dir173}${nlreal}${chm}${sp}-w${sp}${dir173}"                         "present"
expect_rule "R-173" "${mkd}${sp}${dir173}${nlreal}${chm}${sp}-r${sp}${dir173}"                         "present"
expect_rule "R-173" "${mkd}${sp}${dir173}${nlreal}${chm}${sp}-700${sp}${dir173}"                       "present"
expect_rule "R-173" "${mkd}${sp}${dir173}${nlreal}${chm}${sp}-w${sp}-x${sp}${dir173}"                  "present"
## an env-assignment prefix ('UMASK=077 mkdir') is still the anti-pattern, so it is
## flagged -- but NOT auto-fixed (the fixer would drop the assignment; see fix suite).
expect_rule "R-173" "UMASK=077${sp}${mkd}${sp}-p${sp}${dir173}${sc}${sp}${chm}${sp}700${sp}${dir173}" "present"
## a leading non-mkdir command in an '&&' chain must not hide the later pair (the
## chain is left-associative, so the pair is never one BinaryCmd's X/Y).
expect_rule "R-173" "cd${sp}x${sp}&&${sp}${mkd}${sp}${dir173}${sp}&&${sp}${chm}${sp}700${sp}${dir173}" "present"
## ABSENT -- 'chmod --reference ...' sets the mode FROM a file: there is no mode
## operand, so it is never the 'install -d -m MODE' shape, in ANY spelling and
## whatever follows it (a lone dir, a second file, or the '=' form with a stray word).
expect_rule "R-173" "${mkd}${sp}${dir173}${nlreal}${chm}${sp}--reference${sp}ref${sp}${dir173}"        "absent"
expect_rule "R-173" "${mkd}${sp}${dir173}${nlreal}${chm}${sp}--reference${sp}ref${sp}f${sp}${dir173}" "absent"
expect_rule "R-173" "${mkd}${sp}${dir173}${nlreal}${chm}${sp}--reference=ref${sp}755${sp}${dir173}"    "absent"
## ... including a PERMUTED '--reference' past the mode word (GNU permutes options),
## which must not be misread as 'mode=700, target=--reference=ref'.
expect_rule "R-173" "${mkd}${sp}-p${sp}--${sp}--reference=ref${nlreal}${chm}${sp}700${sp}--reference=ref" "absent"
## a real FLAG, even abbreviated ('--s' = '--silent'), leaves a numeric mode and
## dir, so that IS a pair -- it must NOT be mis-read as a dash mode and dropped; an
## invalid who-only dash form ('-a', which chmod rejects) is not a real mode.
expect_rule "R-173" "${mkd}${sp}${dir173}${nlreal}${chm}${sp}--s${sp}700${sp}${dir173}"                "present"
expect_rule "R-173" "${mkd}${sp}${dir173}${nlreal}${chm}${sp}-a${sp}${dir173}"                         "absent"
## R-173 CLUSTER parents flag: a bundled short-option '-p' ('-pv', '-vp', '-pm700')
## is still a '--parents' create, so it must get the 'install -d -m' guidance, NOT
## the plain-mkdir lock-dir 'mkdir --mode=' message. The cluster is detect-only (the
## extra option declines the autofix), so assert the MESSAGE text, not fix content.
expect_rule "install -d -m MODE -- DIR" "${mkd}${sp}-pv${sp}--${sp}${dq}${dir173}${dq}${nlreal}${chm}${sp}0700${sp}--${sp}${dq}${dir173}${dq}" "present"
expect_rule "mkdir --mode=MODE -- DIR"  "${mkd}${sp}-pv${sp}--${sp}${dq}${dir173}${dq}${nlreal}${chm}${sp}0700${sp}--${sp}${dq}${dir173}${dq}" "absent"
## order-independent cluster, and the bundled-mode cluster, both carry parents.
expect_rule "install -d -m MODE -- DIR" "${mkd}${sp}-vp${sp}--${sp}${dq}${dir173}${dq}${nlreal}${chm}${sp}0700${sp}--${sp}${dq}${dir173}${dq}" "present"
expect_rule "install -d -m MODE -- DIR" "${mkd}${sp}-pm700${sp}--${sp}${dq}${dir173}${dq}${nlreal}${chm}${sp}0700${sp}--${sp}${dq}${dir173}${dq}" "present"
## PRECISE-scan lock-in: '-mp700' is '-m' with mode 'p700' (NO parents -- '-m' consumes
## the cluster remainder), so it KEEPS the lock-dir message; guards against a naive
## '"p" in text[1:]' simplification that would misread the mode value as a parents flag.
expect_rule "mkdir --mode=MODE -- DIR" "${mkd}${sp}-mp700${sp}--${sp}${dq}${dir173}${dq}${nlreal}${chm}${sp}0700${sp}--${sp}${dq}${dir173}${dq}" "present"
## A NON-LITERAL option word whose 'p' lives INSIDE an expansion ('-$opt', the 'p' is
## in the var NAME) is NOT the parents flag -- the cluster scan reads only the word's
## LITERAL PREFIX ('-'), so it falls through to the lock-dir default.
expect_rule "mkdir --mode=MODE -- DIR" "${mkd}${sp}-${dollar}opt${sp}--${sp}${dq}${dir173}${dq}${nlreal}${chm}${sp}0700${sp}--${sp}${dq}${dir173}${dq}" "present"
expect_rule "install -d -m MODE -- DIR" "${mkd}${sp}-${dollar}opt${sp}--${sp}${dq}${dir173}${dq}${nlreal}${chm}${sp}0700${sp}--${sp}${dq}${dir173}${dq}" "absent"
## ...but a LITERAL '-p' prefix FOLLOWED by an expansion ('-p"$x"', '-pm"$mode"') DOES
## carry the parents flag (the 'p' is a literal flag letter), so it gets 'install -d -m'.
expect_rule "install -d -m MODE -- DIR" "${mkd}${sp}-p${dq}${dollar}suffix${dq}${sp}--${sp}${dq}${dir173}${dq}${nlreal}${chm}${sp}0700${sp}--${sp}${dq}${dir173}${dq}" "present"
expect_rule "install -d -m MODE -- DIR" "${mkd}${sp}-pm${dq}${dollar}mode${dq}${sp}--${sp}${dq}${dir173}${dq}${nlreal}${chm}${sp}0700${sp}--${sp}${dq}${dir173}${dq}" "present"
## R-173 CLUSTER recursive flag: the chmod '-R' classifier (_chmod_is_recursive)
## scans the option word's LITERAL prefix, never raw source. A real recursive
## cluster ('-vR'/'-Rv', or a literal '-R' before an expanded value '-R"$x"') is
## NOT the 'install -d -m' shape (install -d modes only the dir itself), so the
## pair is NOT matched -- R-173 absent.
expect_rule "R-173" "${mkd}${sp}${dir173}${nlreal}${chm}${sp}-vR${sp}700${sp}${dir173}"              "absent"
expect_rule "R-173" "${mkd}${sp}${dir173}${nlreal}${chm}${sp}-Rv${sp}700${sp}${dir173}"              "absent"
expect_rule "R-173" "${mkd}${sp}${dir173}${nlreal}${chm}${sp}-R${dq}${dollar}x${dq}${sp}700${sp}${dir173}" "absent"
## ...but an 'R' living INSIDE an expansion NAME ('-$Ropt', the 'R' is in the var
## name, the runtime flag unknown) must NOT read as recursive -- the scan sees
## only the literal prefix ('-'), so the pair is still DETECTED (R-173 present).
## Canary: a raw '"R" in text[1:]' scan would misread it and DROP the finding.
expect_rule "R-173" "${mkd}${sp}${dir173}${nlreal}${chm}${sp}-${dollar}Ropt${sp}0700${sp}--${sp}${dir173}" "present"
## R-172 short '-m' cluster: the scan reads the option word's LITERAL prefix. An
## 'm' inside an expansion NAME ('-$mopt') is NOT the -m mode flag, so the 'use
## --mode not -m' message must NOT fire (the temp mkdir still lacks a mode, so the
## generic missing--mode TOCTOU finding stands). Canary: a raw '"m" in text[1:]'
## scan would misread the var name and emit the wrong '-m' message.
expect_rule "use --mode not -m" "${mkd}${sp}-${dollar}mopt${sp}--${sp}${dq}${tv}${dq}" "absent"
expect_rule "R-172 mkdir temp dir missing --mode" "${mkd}${sp}-${dollar}mopt${sp}--${sp}${dq}${tv}${dq}" "present"
## R-161 grep short '-q': the short-quiet scan reads the option word's LITERAL
## prefix. A 'q' inside an expansion NAME ('-$qopt') is NOT the -q flag, so R-161
## (grep short quiet flag) must NOT fire. Canary: a raw 'text[1:]' scan misreads it.
expect_rule "R-161" "grep${sp}-${dollar}qopt${sp}foo${sp}${dir173}" "absent"
## R-120 'command -v/-V' describe detection (lpe_sinks) reads the option word's
## LITERAL prefix. A 'v' inside an expansion NAME ('command -$vopt rm') is NOT the
## describe flag, so the command still RUNS rm and MUST flag R-120. Canary: a raw
## 'set(text[1:]) & set("vV")' scan would read the var name and wrongly spare it.
expect_rule "R-120" "command${sp}-${dollar}vopt${sp}${del}${sp}-rf${sp}/x" "present"
## R-200 timeout '-k' (--kill-after) detection reads the option word's LITERAL
## prefix. A 'k' inside an expansion NAME ('timeout -$kopt 5 cmd') is NOT -k, so
## the bare timeout still lacks a kill-after and MUST flag R-200. Canary: a raw
## cluster scan reads the var name's 'k' and wrongly suppresses the finding.
expect_rule "R-200" "timeout${sp}-${dollar}kopt${sp}5${sp}cmd" "present"
## R-193 python '-c'/-m mode detection (_helpers) reads the option word's LITERAL
## prefix. A 'c' inside an expansion NAME ('python -$copts script.py') is NOT -c,
## so the call runs a SCRIPT, not embedded code: the '-c' message must be ABSENT
## and the script message PRESENT. Canary: a raw 'text[1:]' scan reads the var
## name's 'c' and emits the wrong '-c' guidance.
expect_rule "embedded python program (-c)" "python3${sp}-${dollar}copts${sp}s.py" "absent"
expect_rule "run the +x script directly"  "python3${sp}-${dollar}copts${sp}s.py" "present"
## A literal flag letter AFTER an interpolated value ('-v"$x"R') is still a flag:
## the cluster scan reads ALL literal letters (word_literal_letters), not just the
## leading prefix, so a flag is not lost when a value interpolates mid-word. These
## guard against a leading-prefix-only cut (which misreads '-v"$x"R' as non-recursive
## '-v', emitting wrong advice / a corrupting fix).
## chmod '-v"$x"R' is recursive ('-vR') -> NOT the install-d shape -> R-173 absent.
expect_rule "R-173" "${mkd}${sp}${dir173}${nlreal}${chm}${sp}-v${dq}${dollar}x${dq}R${sp}700${sp}${dir173}" "absent"
## timeout '-v"$x"k 5 10' carries -k ('-vk') -> R-200 must NOT fire.
expect_rule "R-200" "timeout${sp}-v${dq}${dollar}x${dq}k${sp}5${sp}10${sp}cmd" "absent"
## mkdir '-p"$x"m 750' passes a mode via -m -> the 'use --mode not -m' message fires.
expect_rule "use --mode not -m" "${mkd}${sp}-p${dq}${dollar}x${dq}m${sp}750${sp}--${sp}${dq}${tv}${dq}" "present"
## grep '-v"$x"q' is quiet ('-vq') -> R-161 fires.
expect_rule "R-161" "grep${sp}-v${dq}${dollar}x${dq}q${sp}foo${sp}${dir173}" "present"
## An EMPTY quote ('-u""' -> '-u') must NOT read as an inline value: the wrapper's
## value-taking '-u' still consumes the NEXT word, so 'env -u"" PATH rm' runs rm
## (PATH is -u's value) and the rm sink is flagged (R-120). Guards word_ends_literal
## against treating a trailing empty quote as a trailing expansion.
expect_rule "R-120" "env${sp}-u${dq}${dq}${sp}PATH${sp}${del}${sp}-rf${sp}/x" "present"

## R-010: seven COPIES of one directive must NOT satisfy the block (DISTINCT
## directives are counted); the seven distinct directives pass.
sevensame=$'set -o errexit\nset -o errexit\nset -o errexit\nset -o errexit\nset -o errexit\nset -o errexit\nset -o errexit'
sevendistinct=$'set -o errexit\nset -o nounset\nset -o pipefail\nset -o errtrace\nshopt -s inherit_errexit\nshopt -s shift_verbose\nexport LC_ALL=C'
expect_rule "R-010" "${sevensame}"                               "present"
expect_rule "R-010" "${sevendistinct}"                           "absent"
## The six set/shopt lines WITHOUT 'export LC_ALL=C' are 6/7 -- flagged. This
## is the LC_ALL regression: the old gate (six required) passed this body, the
## new gate (seven required) must flag it.
sixmissing_lcall=$'set -o errexit\nset -o nounset\nset -o pipefail\nset -o errtrace\nshopt -s inherit_errexit\nshopt -s shift_verbose'
expect_rule "R-010" "${sixmissing_lcall}"                        "present"
## 'export LC_ALL=C' is whole-line exact: a 'C.UTF-8' global does NOT satisfy
## the requirement (a multibyte need is a per-command override, not the block
## default), so six lines + 'export LC_ALL=C.UTF-8' is still 6/7 -- flagged.
sixplus_utf8=$'set -o errexit\nset -o nounset\nset -o pipefail\nset -o errtrace\nshopt -s inherit_errexit\nshopt -s shift_verbose\nexport LC_ALL=C.UTF-8'
expect_rule "R-010" "${sixplus_utf8}"                            "present"
## A COLUMN-ZERO 'enable_lc_all_c' call (helper-scripts manage_lc_all_c.bsh exports
## LC_ALL=C) satisfies the LC_ALL directive WHEN manage_lc_all_c.bsh is sourced,
## so source + six lines + 'enable_lc_all_c' is 7/7 -- SPARED. The old gate knew
## only the literal 'export LC_ALL=C' and flagged this 6/7 (the pwchange family +
## uwt scripts adopted the helper and reddened).
sixplus_enable_lcall=$'source /x/manage_lc_all_c.bsh\nset -o errexit\nset -o nounset\nset -o pipefail\nset -o errtrace\nshopt -s inherit_errexit\nshopt -s shift_verbose\nenable_lc_all_c'
expect_rule "R-010" "${sixplus_enable_lcall}"                    "absent"
## enable_lc_all_c is the ONE directive whose presence != effect: UNSOURCED it is
## 'command not found' and LC_ALL stays unpinned. Six lines + a column-0
## 'enable_lc_all_c' but NO manage_lc_all_c.bsh source => 6/7, FLAGGED. (The first
## raw-match fix spared this real accident; the source co-presence check catches it.)
sixplus_enable_nosrc=$'set -o errexit\nset -o nounset\nset -o pipefail\nset -o errtrace\nshopt -s inherit_errexit\nshopt -s shift_verbose\nenable_lc_all_c'
expect_rule "R-010" "${sixplus_enable_nosrc}"                    "present"
## The co-presence check matches the SOURCED FILE, not the helper name anywhere on a
## source line: sourcing an unrelated file with the name only in a trailing comment
## does NOT credit the call. Six lines + 'enable_lc_all_c' + a decoy
## 'source /dev/null # manage_lc_all_c.bsh' => still 6/7, FLAGGED. (A looser regex
## credited this; the first-token match rejects it.)
sixplus_enable_fakesrc=$'source /dev/null # manage_lc_all_c.bsh\nset -o errexit\nset -o nounset\nset -o pipefail\nset -o errtrace\nshopt -s inherit_errexit\nshopt -s shift_verbose\nenable_lc_all_c'
expect_rule "R-010" "${sixplus_enable_fakesrc}"                 "present"
## OPERATOR-JOINED trailing comment: 'source /dev/null;#manage_lc_all_c.bsh' sources
## /dev/null and puts the name in a ';#' comment -- NOT sourced, so still 6/7, FLAGGED.
## (A '\S*' operand crossed the ';#' and falsely credited this; the operator-stopping
## operand class rejects it. Gate-lies direction: a false credit would be a false green.)
sixplus_enable_semicomment=$'source /dev/null;#manage_lc_all_c.bsh\nset -o errexit\nset -o nounset\nset -o pipefail\nset -o errtrace\nshopt -s inherit_errexit\nshopt -s shift_verbose\nenable_lc_all_c'
expect_rule "R-010" "${sixplus_enable_semicomment}"             "present"
## REAL source with an immediate redirect: 'source /x/manage_lc_all_c.bsh>/dev/null'
## DOES source the helper, so 'enable_lc_all_c' is credited => 7/7, SPARED. (The
## boundary lookahead now accepts a redirect right after the name; it previously
## demanded whitespace/EOL and under-credited this legitimate spelling.)
sixplus_enable_redirsrc=$'source /x/manage_lc_all_c.bsh>/dev/null\nset -o errexit\nset -o nounset\nset -o pipefail\nset -o errtrace\nshopt -s inherit_errexit\nshopt -s shift_verbose\nenable_lc_all_c'
expect_rule "R-010" "${sixplus_enable_redirsrc}"                "absent"
## INDENTED 'enable_lc_all_c' does NOT satisfy the COLUMN-ZERO header count (it is
## not a top-level directive, same as any indented strict line) -- six column-0
## lines + an indented 'enable_lc_all_c' is still 6/7, FLAGGED. Locks the
## indentation distinction: the all-seven header path accepts only a column-0 call,
## while the dual-mode path below accepts the indented in-main() form.
sixplus_indented_enable=$'set -o errexit\nset -o nounset\nset -o pipefail\nset -o errtrace\nshopt -s inherit_errexit\nshopt -s shift_verbose\n   enable_lc_all_c'
expect_rule "R-010" "${sixplus_indented_enable}"                 "present"

## R-010 source-able exemption (present==0 AND a was_executed/was_sourced
## GUARD CALL) must fire ONLY for a real command-position call, not for an
## assignment or a string/param mention -- else a strict-mode-less script
## self-exempts. The tag is the FULL fail label so it distinguishes a real
## FAIL from the 'R-010 skipped' note (both contain 'R-010'). Present =>
## R-010 enforced (not exempted); absent => exemption applied.
guard_fail='R-010 strict-mode block'
## Assignment 'was_executed=1' is an ordinary flag var, NOT a guard: enforce.
expect_rule "${guard_fail}" "was_executed=1"                     "present"
## A string mention of the token is NOT a guard call: enforce.
expect_rule "${guard_fail}" "printf ${sq}%s${nl}${sq} ${dq}was_sourced${dq}" "present"
## A SPACE-surrounded mention inside a string ('echo "usage: was_executed "')
## is not a call either: the old substring regex matched it and silently
## disabled the whole strict-mode requirement.
expect_rule "${guard_fail}" "printf ${sq}%s${nl}${sq} ${dq}usage: was_executed ${dq}" "present"
## A real command-position guard call still exempts.
expect_rule "${guard_fail}" "was_sourced && main"               "absent"

## R-010 shopt sub-check: a source-able guarded script whose guarded block
## ENABLES errexit must carry the shopt half of the strict block too
## ('shopt -s inherit_errexit' + 'shopt -s shift_verbose'). The column-0
## count is 0 (block indented inside the guard), so this shape is exempt
## from the all-7 top-level rule -- but forgetting the shopt lines (or the
## guarded 'export LC_ALL=C') is the exact gap this catches. Fail tag
## 'R-010 shopt block' is distinct from 'R-010 strict-mode block', so it
## does not collide with the guard tests.
shopt_fail='R-010 shopt block'
guarded_no_shopt=$'if was_executed "${BASH_SOURCE[0]}"; then\n   set -o errexit\n   set -o nounset\n   set -o pipefail\n   set -o errtrace\nfi'
guarded_only_inherit=$'if was_executed "${BASH_SOURCE[0]}"; then\n   set -o errexit\n   set -o nounset\n   shopt -s inherit_errexit\nfi'
## Both shopt lines present but 'export LC_ALL=C' still missing: the guarded
## LC_ALL regression -- the old gate spared this, the new gate must flag it.
guarded_no_lcall=$'if was_executed "${BASH_SOURCE[0]}"; then\n   set -o errexit\n   set -o nounset\n   set -o pipefail\n   set -o errtrace\n   shopt -s inherit_errexit\n   shopt -s shift_verbose\nfi'
guarded_full_shopt=$'if was_executed "${BASH_SOURCE[0]}"; then\n   set -o errexit\n   set -o nounset\n   set -o pipefail\n   set -o errtrace\n   shopt -s inherit_errexit\n   shopt -s shift_verbose\n   export LC_ALL=C\nfi'
## errexit enabled, both shopt lines missing => FLAGGED.
expect_rule "${shopt_fail}" "${guarded_no_shopt}"               "present"
## errexit enabled, only shift_verbose missing (the make-helper-one.bsh
## case: inherit_errexit present) => still FLAGGED.
expect_rule "${shopt_fail}" "${guarded_only_inherit}"           "present"
## errexit enabled, shopt half present but guarded 'export LC_ALL=C' missing
## => FLAGGED.
expect_rule "${shopt_fail}" "${guarded_no_lcall}"              "present"
## errexit enabled, both shopt lines AND guarded 'export LC_ALL=C' present
## => SPARED.
expect_rule "${shopt_fail}" "${guarded_full_shopt}"             "absent"
## errexit + full shopt + an INDENTED 'enable_lc_all_c' (in place of the literal
## 'export LC_ALL=C'), WITH manage_lc_all_c.bsh sourced at top level => SPARED: the
## sourced helper call satisfies the LC_ALL half of the guarded block. The old gate
## flagged this (shopt block missing export LC_ALL=C) -- the uwt ricochet.anondist /
## uwtwrapper regression. '#!/bin/bash -e' so the top-level source does not itself
## trip the sourceable-shebang rule (the real wrappers' exact shape).
guarded_enable_lcall=$'source /x/manage_lc_all_c.bsh\nif was_executed "${BASH_SOURCE[0]}"; then\n   set -o errexit\n   set -o nounset\n   set -o pipefail\n   set -o errtrace\n   shopt -s inherit_errexit\n   shopt -s shift_verbose\n   enable_lc_all_c\nfi'
expect_rule "${shopt_fail}" "${guarded_enable_lcall}"           "absent" "#!/bin/bash -e"
## Same guarded block with an indented 'enable_lc_all_c' but NO helper source =>
## FLAGGED: an unsourced call does not pin LC_ALL, so the shopt block is still
## missing it. The dual-mode half of the source co-presence fix.
guarded_enable_nosrc=$'if was_executed "${BASH_SOURCE[0]}"; then\n   set -o errexit\n   set -o nounset\n   set -o pipefail\n   set -o errtrace\n   shopt -s inherit_errexit\n   shopt -s shift_verbose\n   enable_lc_all_c\nfi'
expect_rule "${shopt_fail}" "${guarded_enable_nosrc}"          "present"
## The set -o trio (nounset/pipefail/errtrace) inside the guarded block is
## enforced too: errexit + full shopt + LC_ALL present but ONE trio directive
## missing => FLAGGED. The old residual checked only the shopt half + LC_ALL and
## spared these; this is the trio regression.
guarded_no_nounset=$'if was_executed "${BASH_SOURCE[0]}"; then\n   set -o errexit\n   set -o pipefail\n   set -o errtrace\n   shopt -s inherit_errexit\n   shopt -s shift_verbose\n   export LC_ALL=C\nfi'
guarded_no_pipefail=$'if was_executed "${BASH_SOURCE[0]}"; then\n   set -o errexit\n   set -o nounset\n   set -o errtrace\n   shopt -s inherit_errexit\n   shopt -s shift_verbose\n   export LC_ALL=C\nfi'
guarded_no_errtrace=$'if was_executed "${BASH_SOURCE[0]}"; then\n   set -o errexit\n   set -o nounset\n   set -o pipefail\n   shopt -s inherit_errexit\n   shopt -s shift_verbose\n   export LC_ALL=C\nfi'
expect_rule "${shopt_fail}" "${guarded_no_nounset}"             "present"
expect_rule "${shopt_fail}" "${guarded_no_pipefail}"            "present"
expect_rule "${shopt_fail}" "${guarded_no_errtrace}"            "present"
## A guarded script that enables NO strict-mode (just calls main) has
## nothing for inherit_errexit to complete => SPARED.
expect_rule "${shopt_fail}" $'if was_executed "${BASH_SOURCE[0]}"; then\n   main "$@"\nfi' "absent"
## The 'no-strict' waiver exempts a guarded errexit block from the shopt
## sub-check too (onion-time-pre-script's deliberate minimal-strict shape).
expect_rule "${shopt_fail}" $'## style-ok: no-strict\nif was_executed "${BASH_SOURCE[0]}"; then\n   set -o errexit\n   set -o pipefail\nfi' "absent"

## R-010 sourceable shebang: a strict-in-main source-able script (strict block
## inside main(), so top-level errexit is OFF) with an UNGUARDED top-level
## 'source' must carry '#!/bin/bash -e' -- else a failed top-level source falls
## through to main() and runs its side effects (the repair-torrc authdir bug).
## Bare '#!/bin/bash' FAILS; '#!/bin/bash -e' PASSES. A script whose ONLY
## top-level source is the '|| true'-guarded check_runtime is NOT required to
## carry -e (no false positive -- that source cannot fall through).
sheb_fail='R-010 sourceable shebang'
src_unguarded=$'source "${HELPER_SCRIPTS_PATH:-}"/usr/libexec/helper-scripts/check_runtime.bsh || true\nif ! declare -F was_executed >/dev/null; then\n   exit 1\nfi\nsource "${HELPER_SCRIPTS_PATH:-}"/usr/libexec/helper-scripts/strings.bsh\nmain() {\n   set -o errexit\n   set -o nounset\n   set -o pipefail\n   set -o errtrace\n   shopt -s inherit_errexit\n   shopt -s shift_verbose\n   export LC_ALL=C\n   true\n}\nif was_executed "${BASH_SOURCE[0]}"; then\n   main "$@"\nfi'
expect_rule "${sheb_fail}" "${src_unguarded}" "present" "#!/bin/bash"
expect_rule "${sheb_fail}" "${src_unguarded}" "absent"  "#!/bin/bash -e"
## No false positive: only the guarded check_runtime at top level -> -e not required.
src_guarded_only=$'source "${HELPER_SCRIPTS_PATH:-}"/usr/libexec/helper-scripts/check_runtime.bsh || true\nif ! declare -F was_executed >/dev/null; then\n   exit 1\nfi\nmain() {\n   set -o errexit\n   set -o nounset\n   set -o pipefail\n   set -o errtrace\n   shopt -s inherit_errexit\n   shopt -s shift_verbose\n   export LC_ALL=C\n   true\n}\nif was_executed "${BASH_SOURCE[0]}"; then\n   main "$@"\nfi'
expect_rule "${sheb_fail}" "${src_guarded_only}" "absent" "#!/bin/bash"

## R-010 sourceable shebang -- AST SCOPE. The top-level set/source scan must count
## only calls that run UNCONDITIONALLY at sourcing time: a 'set -o errexit' or a
## 'source' nested in a compound statement (if/for/while/case body, subshell,
## '&&'/'||' branch) does not. The old scan excluded only function bodies, so a
## was_executed guard block WITHOUT a main() wrapper fooled it.
full_main=$'main() {\n   set -o errexit\n   set -o nounset\n   set -o pipefail\n   set -o errtrace\n   shopt -s inherit_errexit\n   shopt -s shift_verbose\n   export LC_ALL=C\n   true\n}\nif was_executed "${BASH_SOURCE[0]}"; then\n   main "$@"\nfi'
## (a) BYPASS: an unguarded top-level source + 'set -o errexit' INSIDE the guard
## block (no main()). Old: the in-if errexit read as top-level suppressed the scan
## -> MISSED. New: the errexit is conditional, so the top-level source is flagged.
bypass_errexit_in_guard=$'source /nonexistent/optional_library.bsh\nif ! declare -F was_executed >/dev/null; then\n   exit 1\nfi\nif was_executed "${BASH_SOURCE[0]}"; then\n   set -o errexit\n   set -o nounset\n   set -o pipefail\n   set -o errtrace\n   shopt -s inherit_errexit\n   shopt -s shift_verbose\n   export LC_ALL=C\nfi'
expect_rule "${sheb_fail}" "${bypass_errexit_in_guard}" "present" "#!/bin/bash"
## (b) FALSE POSITIVE: a 'source' INSIDE the guard block runs only on execution,
## never at sourcing time. Old: flagged as an unguarded top-level source. New:
## spared. No 'set -o errexit', so the (a) bypass path does not also mask it on old
## code -- the false positive shows in isolation.
fp_source_in_guard=$'if ! declare -F was_executed >/dev/null; then\n   exit 1\nfi\nif was_executed "${BASH_SOURCE[0]}"; then\n   source /usr/libexec/helper-scripts/strings.bsh\n   echo "Executed directly"\nfi'
expect_rule "${sheb_fail}" "${fp_source_in_guard}" "absent" "#!/bin/bash"
## A source in a NON-guard conditional ('[ -f x ] && source x', 'if [ -f x ]; then
## source x; fi') still runs in the parent shell on exec and falls through to main()
## on failure -- no handler, not the was_executed guard body -- so it STAYS flagged.
## Only the errexit scan excludes all conditionals; the source scan excludes just
## the guard body.
cond_source_and=$'[ -f /etc/foo.conf ] && source /etc/foo.conf\n'"${full_main}"
expect_rule "${sheb_fail}" "${cond_source_and}" "present" "#!/bin/bash"
cond_source_if=$'if [ -f /etc/foo.conf ]; then\n   source /etc/foo.conf\nfi\n'"${full_main}"
expect_rule "${sheb_fail}" "${cond_source_if}" "present" "#!/bin/bash"
## F3: a was_executed guard in an ELIF cond. shfmt nests elif inside the outer if's
## Else dict with no Type, so scanning only the OUTER cond missed it and flagged the
## safe elif-body source. A source there runs only in the executed branch, beside the
## gated code, so the TERMINAL guarded if (nothing runs after it) is SPARED.
fp_elif_guard=$'if [ -n "${DEBUG:-}" ]; then\n   echo debug\nelif was_executed "${BASH_SOURCE[0]}"; then\n   source /usr/libexec/helper-scripts/strings.bsh\nfi'
expect_rule "${sheb_fail}" "${fp_elif_guard}" "absent" "#!/bin/bash"
## ...but the same elif guard with main() running AFTER the block: the elif source
## falls through to main() on a failed execute, so it STAYS flagged (a guard body is
## excluded only for a terminal guarded if, not when top-level code follows).
haz_elif_guard_main=$'main() {\n   set -o errexit\n   true\n}\nif [ -n "${DEBUG:-}" ]; then\n   echo debug\nelif was_executed "${BASH_SOURCE[0]}"; then\n   source /usr/lib/nonexistent.bsh\nfi\nmain "$@"'
expect_rule "${sheb_fail}" "${haz_elif_guard_main}" "present" "#!/bin/bash"
## F4: a was_sourced guard with an ELSE that sources, and main() called AFTER the if.
## was_sourced is FALSE on direct execution, so the else runs and a failed source
## there falls THROUGH to the unconditional main() -- the hazard. The guard does NOT
## gate main() from within (main runs after the block), so the else is NOT excluded:
## FLAGGED. Blanket-excluding every guard-body branch missed this.
fn_sourced_else_main=$'main() {\n   set -o errexit\n   true\n}\nif was_sourced "${BASH_SOURCE[0]}"; then\n   true\nelse\n   source /usr/lib/nonexistent.bsh\nfi\nmain "$@"'
expect_rule "${sheb_fail}" "${fn_sourced_else_main}" "present" "#!/bin/bash"
## The same shape with NOTHING after the if is SPARED: the else source cannot fall
## through to a main() (there is none), so the terminal guarded if stays excluded.
fp_sourced_else_terminal=$'if was_sourced "${BASH_SOURCE[0]}"; then\n   true\nelse\n   source /usr/lib/nonexistent.bsh\nfi'
expect_rule "${sheb_fail}" "${fp_sourced_else_terminal}" "absent" "#!/bin/bash"
## Symmetric was_executed case (same root): a source in the then-branch with main()
## called AFTER the if falls through on a failed execute -> FLAGGED. The canonical
## 'if was_executed; then main "$@"; fi' (main INSIDE, nothing after) stays spared.
fn_executed_then_main=$'main() {\n   set -o errexit\n   true\n}\nif was_executed "${BASH_SOURCE[0]}"; then\n   source /usr/lib/nonexistent.bsh\nfi\nmain "$@"'
expect_rule "${sheb_fail}" "${fn_executed_then_main}" "present" "#!/bin/bash"
## A top-level brace group '{ ...; }' runs unconditionally in the parent shell, so a
## guarded if inside it is top-level for this scan: a TERMINAL one (no code after) is
## still SPARED (its body cannot fall through), but one with main() AFTER the group
## STAYS flagged -- the brace wrapper must not hide the fall-through.
fp_brace_terminal_guard=$'{\n   if was_executed "${BASH_SOURCE[0]}"; then\n      source /usr/lib/nonexistent.bsh\n   fi\n}'
expect_rule "${sheb_fail}" "${fp_brace_terminal_guard}" "absent" "#!/bin/bash"
haz_brace_guard_main=$'main() {\n   set -o errexit\n   true\n}\n{\n   if was_executed "${BASH_SOURCE[0]}"; then\n      source /usr/lib/nonexistent.bsh\n   fi\n}\nmain "$@"'
expect_rule "${sheb_fail}" "${haz_brace_guard_main}" "present" "#!/bin/bash"
## F2: the '|| <handler>' guard is read off the AST (left operand of '||' whose
## right operand is true/:/exit/return), not a single-line '|| true$' regex -- so a
## trailing comment, a line-continuation, and an aborting '|| exit 1' are all
## recognised (none flagged).
expect_rule "${sheb_fail}" $'source lib.bsh || true ## optional\n'"${full_main}" "absent" "#!/bin/bash"
expect_rule "${sheb_fail}" $'source lib.bsh || exit 1\n'"${full_main}"           "absent" "#!/bin/bash"
expect_rule "${sheb_fail}" $'source lib.bsh \\\n   || true\n'"${full_main}"      "absent" "#!/bin/bash"
## '|| echo warn' is NOT a guard: a failed source still falls through to main(), so
## it stays FLAGGED (the handler set must not over-spare an arbitrary '|| cmd').
expect_rule "${sheb_fail}" $'source lib.bsh || echo warn\n'"${full_main}"        "present" "#!/bin/bash"
## The handler must see the source's STATUS: a brace group ending in another command
## ('{ source x; true; } || exit 1') masks the source failure (group returns true),
## so '|| exit 1' never fires -- NOT a guard, stays FLAGGED. An '&&' chain propagates
## the failure ('[ -f x ] && source x || true'), so it IS a guard -- spared.
expect_rule "${sheb_fail}" $'{ source lib.bsh; true; } || exit 1\n'"${full_main}"      "present" "#!/bin/bash"
expect_rule "${sheb_fail}" $'[ -f /etc/foo.conf ] && source /etc/foo.conf || true\n'"${full_main}" "absent" "#!/bin/bash"
## Only a SIMPLE-command handler is recognized (matches every in-tree guard). A
## compound '|| { ...; }' is conservatively flagged; a subshell '|| ( exit )' MUST
## be flagged -- the subshell exit does not abort the parent, so the source falls
## through to main() anyway.
expect_rule "${sheb_fail}" $'source lib.bsh || { exit 1; }\n'"${full_main}"           "present" "#!/bin/bash"
expect_rule "${sheb_fail}" $'source lib.bsh || (exit 1)\n'"${full_main}"              "present" "#!/bin/bash"
## A failed source's STATUS must REACH the '|| <handler>'. These forms MASK it, so the
## handler never aborts and the source falls through to main() -- each STAYS flagged
## (verified against real bash: every one runs main() with the source failed):
##   '|| echo warn || exit 1' -- echo succeeds, so the outer '|| exit' never fires
##   '! source ...        '   -- '!' flips the source failure to success
##   'source ... | true'      -- the pipeline status is 'true' (no pipefail)
##   'source ... || return 1' -- top-level 'return' in an EXECUTED script warns and
##                               CONTINUES (it aborts only a function / sourced file)
##   'source ... || ! true'   -- a negated handler does not abort
expect_rule "${sheb_fail}" $'source lib.bsh || echo warn || exit 1\n'"${full_main}"  "present" "#!/bin/bash"
expect_rule "${sheb_fail}" $'! source lib.bsh || exit 1\n'"${full_main}"             "present" "#!/bin/bash"
expect_rule "${sheb_fail}" $'source lib.bsh | true || exit 1\n'"${full_main}"        "present" "#!/bin/bash"
expect_rule "${sheb_fail}" $'source lib.bsh || return 1\n'"${full_main}"             "present" "#!/bin/bash"
expect_rule "${sheb_fail}" $'source lib.bsh || ! true\n'"${full_main}"               "present" "#!/bin/bash"
## '&&'-chains of simple commands DO propagate a failure to the handler, so they stay
## spared (no false positive from the masking fix above). A non-CallExpr test on either
## side of the '&&' ('[[ ]]', '(( ))') is fine -- it holds no source to mask -- and a
## '||' whose source is the LAST operand propagates (its status is the list status).
expect_rule "${sheb_fail}" $'true && source lib.bsh || exit 1\n'"${full_main}"             "absent"  "#!/bin/bash"
expect_rule "${sheb_fail}" $'[[ -f /e/f ]] && source lib.bsh || exit 1\n'"${full_main}"    "absent"  "#!/bin/bash"
expect_rule "${sheb_fail}" $'(( 1 )) && source lib.bsh || exit 1\n'"${full_main}"          "absent"  "#!/bin/bash"
expect_rule "${sheb_fail}" $'source lib.bsh && [[ -n x ]] || exit 1\n'"${full_main}"       "absent"  "#!/bin/bash"
expect_rule "${sheb_fail}" $'false || source lib.bsh || exit 1\n'"${full_main}"            "absent"  "#!/bin/bash"
## A NEGATED handler never counts: '! exit 1 2' hits "too many arguments" and RETURNS,
## then '!' flips that to success (and no real guard is negated). An 'exit' with more
## than one argument is "too many arguments" and RETURNS without terminating, so it is
## not a guard either; a plain 'exit 1' still aborts. A redirection on the handler can
## fail to open before the handler runs, so it is NOT trusted.
expect_rule "${sheb_fail}" $'source lib.bsh || ! exit 1\n'"${full_main}"                   "present" "#!/bin/bash"
expect_rule "${sheb_fail}" $'source lib.bsh || ! exit 1 2\n'"${full_main}"                 "present" "#!/bin/bash"
expect_rule "${sheb_fail}" $'source lib.bsh || exit 1 2\n'"${full_main}"                   "present" "#!/bin/bash"
expect_rule "${sheb_fail}" $'source lib.bsh || exit 1 >&9\n'"${full_main}"                 "present" "#!/bin/bash"
## A backgrounded guard list ('&') runs the source in a subshell -- 'exit' cannot abort
## the parent and the source never loads into it -- so it is NOT a guard, stays FLAGGED.
expect_rule "${sheb_fail}" $'source lib.bsh || exit 1 &\n'"${full_main}"                   "present" "#!/bin/bash"
## A '!' masks only when it negates the SOURCE; a sourceless negation ('! false') does
## not swallow a later source failure, so these propagating guards stay SPARED.
expect_rule "${sheb_fail}" $'! false && source lib.bsh || exit 1\n'"${full_main}"          "absent"  "#!/bin/bash"
expect_rule "${sheb_fail}" $'source lib.bsh && ! false || exit 1\n'"${full_main}"          "absent"  "#!/bin/bash"
## 'cond || source || handler' is a deliberate conditional load: the source runs only
## when cond fails, and its own failure then reaches the handler -- SPARED.
expect_rule "${sheb_fail}" $'[ -f /e/f ] || source lib.bsh || exit 1\n'"${full_main}"      "absent"  "#!/bin/bash"
## Shebang errexit: ONLY a combined short-flag bundle ('-e', '-eu') directly on the
## bash interpreter enables errexit via a Linux shebang (the kernel passes the
## post-interpreter tail as ONE argv word). A split '-u -e', a long '-o errexit', or
## '#!/usr/bin/env bash -e' (env is the interpreter, 'bash -e' its broken arg) is a
## BROKEN shebang that does not set errexit, so an unguarded top-level source under
## it is NOT safe and STAYS flagged -- locks against a mistaken "recognise split/
## long/env shebangs" change and against the 'bash -e' substring false match.
src_unguarded_plain=$'source strings.bsh\n'"${full_main}"
expect_rule "${sheb_fail}" "${src_unguarded_plain}" "absent"  "#!/bin/bash -eu"
expect_rule "${sheb_fail}" "${src_unguarded_plain}" "present" "#!/bin/bash -u -e"
expect_rule "${sheb_fail}" "${src_unguarded_plain}" "present" "#!/bin/bash -o errexit"
expect_rule "${sheb_fail}" "${src_unguarded_plain}" "present" "#!/usr/bin/env bash -e"
expect_rule "${sheb_fail}" "${src_unguarded_plain}" "present" "#!/bin/bash"
## A SPACE after '#!' is valid -- the kernel skips leading whitespace -- so
## '#! /bin/bash -e' DOES enable errexit and the source is safe: NOT flagged (locks the
## space-after-'#!' false positive). Trailing junk ('-e extra') or a multi-word bundle
## ('-euo pipefail') is ONE broken argv word bash rejects ("invalid option"), errexit
## never set, so the source STAYS flagged.
expect_rule "${sheb_fail}" "${src_unguarded_plain}" "absent"  "#! /bin/bash -e"
expect_rule "${sheb_fail}" "${src_unguarded_plain}" "present" "#!/bin/bash -euo pipefail"
expect_rule "${sheb_fail}" "${src_unguarded_plain}" "present" "#!/bin/bash -e extra"
## '-euo' (no pipefail) and '-eo' contain 'o': in a one-word shebang arg '-o' consumes the
## absent next word, so bash aborts 'invalid option' and errexit is never set -- FLAGGED.
expect_rule "${sheb_fail}" "${src_unguarded_plain}" "present" "#!/bin/bash -euo"
## A CRLF shebang ('#!/bin/bash -e\r') passes '-e\r' (CR not stripped) -- bash rejects it,
## errexit never set, so the source STAYS flagged (no false pass from a stray CR).
expect_rule "${sheb_fail}" "${src_unguarded_plain}" "present" $'#!/bin/bash -e\r'

## R-080: a 'shellcheck source=' path must be relative, anchored with ./ or
## ../ (start with '.'). An absolute path OR a bare name (no ./) is FLAGGED.
expect_rule "R-080" "# shellcheck source=get_colors.sh"          "present"
expect_rule "R-080" "# shellcheck source=/usr/lib/foo.sh"        "present"
expect_rule "R-080" "# shellcheck source=./get_colors.sh"        "absent"
expect_rule "R-080" "# shellcheck source=../../foo.sh"           "absent"

## R-081: 'shellcheck source=/dev/null' silences SC1091 without following the
## real file -- FLAGGED (and, being absolute, R-080 flags it too). A relative
## source= is not this rule.
expect_rule "R-081" "# shellcheck source=/dev/null"              "present"
expect_rule "R-081" "# shellcheck source=./helper.sh"            "absent"

## trailing-whitespace: a space OR tab immediately before end-of-line must be
## FLAGGED (the always-on native floor, independent of pre-commit-hooks); a
## clean line must be SPARED. Separators assembled from ${sp}/${tab} so no
## literal trailing whitespace lives in this tracked file.
expect_rule "trailing-whitespace" "true${sp}"  "present"
expect_rule "trailing-whitespace" "true${tab}" "present"
expect_rule "trailing-whitespace" "true"       "absent"
## CRLF: a blank BEFORE the carriage return is still trailing whitespace and
## must be FLAGGED (the CR sits between the blank and end-of-line); a clean
## CRLF line (bare CR, no preceding blank) must be SPARED.
expect_rule "trailing-whitespace" "true${sp}${cr}" "present"
expect_rule "trailing-whitespace" "true${cr}"      "absent"
## a blank before a MID-FILE bare CR (old-Mac line end, not the last line) must be
## FLAGGED too -- a '\r?\n'-only lookahead missed it (ai-review).
expect_rule "trailing-whitespace" "a${sp}${cr}b=1" "present"

## is_shell_file must detect a CRLF-terminated shebang. Regression for a '\r'
## left on the first line by 'read', which defeated the end-anchored
## interpreter globs and silently dropped the file from the ENTIRE shell tier
## (bash -n, shellcheck, every R-check). Use an EXTENSIONLESS file so
## detection relies on the shebang, not the name; give it a CRLF shebang and
## an R-120 'rm -rf' violation. With the fix the shell tier runs and flags
## R-120; without it R-120 never fires.
crlf_repo="$(mktemp --directory --tmpdir="${tmp_root}" crlf.XXXXXX)"
git -C "${crlf_repo}" init --quiet
git -C "${crlf_repo}" config user.email 'ci-test@example.com'
git -C "${crlf_repo}" config user.name 'ci-test'
git -C "${crlf_repo}" commit --quiet --no-verify --allow-empty --message base
crlf_base="$(git -C "${crlf_repo}" rev-parse HEAD)"
## CRLF shebang line; the violation line is plain LF so only the shebang
## exercises the CRLF path. 'deploy' has no extension on purpose.
printf '%s\n' "#!/bin/bash${cr}" "true${sc}${del} -rf x" > "${crlf_repo}/deploy"
git -C "${crlf_repo}" add deploy
git -C "${crlf_repo}" commit --quiet --no-verify --message crlf
# shellcheck disable=SC2015  # guarded capture: trailing || true is the intended fallthrough
crlf_out="$( cd -- "${crlf_repo}" && "${GATE}" --check --range "${crlf_base}" 2>&1 || true )"
if grep --quiet --fixed-strings -- "R-120" <<< "${crlf_out}"; then
   printf '%s\n' 'PASS: is_shell_file detects a CRLF shebang (shell tier ran, R-120 flagged)'
else
   printf '%s\n' 'FAIL: CRLF-shebang file was NOT shell-checked (R-120 missing)' >&2
   failures=$((failures + 1))
fi

## double-quote-string-fixer is DISABLED in the gate (pre-commit/pre-commit-hooks#889: it
## rewrites Python strings to SINGLE quotes, fighting black's DOUBLE-quote normalisation in an
## unresolvable revert loop). A double-quoted Python string must therefore be left ALONE: the
## gate must neither run the fixer nor otherwise reference it.
dq_repo="$(mktemp --directory --tmpdir="${tmp_root}" dq.XXXXXX)"
git -C "${dq_repo}" init --quiet
git -C "${dq_repo}" config user.email 'ci-test@example.com'
git -C "${dq_repo}" config user.name 'ci-test'
git -C "${dq_repo}" commit --quiet --no-verify --allow-empty --message base
dq_base="$(git -C "${dq_repo}" rev-parse HEAD)"
printf '%s\n' 'x = "double quoted"' > "${dq_repo}/probe.py"
git -C "${dq_repo}" add --all
git -C "${dq_repo}" commit --quiet --no-verify --message probe
# shellcheck disable=SC2015  # guarded capture: trailing || true is the intended fallthrough
dq_out="$( cd -- "${dq_repo}" && "${GATE}" --check --range "${dq_base}" 2>&1 || true )"
if ! grep --quiet --extended-regexp \
      'all static checks passed|[0-9]+ check\(s\) failed' <<< "${dq_out}"; then
   ## No verdict -> the gate crashed/was killed; an absence-only grep would read PASS.
   printf '%s\n' 'FAIL: gate produced no final verdict for the double-quote-string-fixer check' >&2
   failures=$((failures + 1))
elif grep --quiet --fixed-strings -- 'double-quote-string-fixer' <<< "${dq_out}"; then
   printf '%s\n' 'FAIL: the gate still references double-quote-string-fixer (should be disabled)' >&2
   failures=$((failures + 1))
else
   printf '%s\n' 'PASS: double-quote-string-fixer is disabled -- double quotes are left alone'
fi

## A Python file inside an installed package directory is imported, never run.
## Debian ships those 0644, so the shebang-plus-executable rules must not fire
## on them -- and must still fire on an ordinary script.
module_probe() {
   local rel repo base out
   rel="$1"
   repo="$(mktemp --directory --tmpdir="${tmp_root}" mod.XXXXXX)"
   git -C "${repo}" init --quiet
   git -C "${repo}" config user.email 'ci-test@example.com'
   git -C "${repo}" config user.name 'ci-test'
   git -C "${repo}" commit --quiet --no-verify --allow-empty --message base
   base="$(git -C "${repo}" rev-parse HEAD)"
   mkdir --parents -- "${repo}/$(dirname -- "${rel}")"
   ## A shebang with no +x: what an imported module in a Debian package looks
   ## like, and what an ordinary script must not look like.
   printf '%s\n' '#!/usr/bin/python3 -su' 'x = 1' > "${repo}/${rel}"
   chmod 0644 -- "${repo}/${rel}"
   git -C "${repo}" add --all
   git -C "${repo}" commit --quiet --no-verify --message probe
   # shellcheck disable=SC2015  # guarded capture: trailing || true is the intended fallthrough
   out="$( cd -- "${repo}" && "${GATE}" --check --range "${base}" 2>&1 || true )"
   printf '%s' "${out}"
}

if grep --quiet --fixed-strings -- 'is an imported package module' <<< "$(module_probe 'usr/lib/python3/dist-packages/probe/mod.py')"; then
   printf '%s\n' 'PASS: an imported package module is exempt from the shebang/+x rules'
else
   printf '%s\n' 'FAIL: an imported package module was held to the shebang/+x rules' >&2
   failures=$((failures + 1))
fi

if grep --quiet --fixed-strings -- 'check-shebang-scripts-are-executable' <<< "$(module_probe 'usr/bin/probe-tool.py')"; then
   printf '%s\n' 'PASS: an ordinary script with a shebang still needs +x'
else
   printf '%s\n' 'FAIL: the shebang/+x rule stopped firing for ordinary scripts' >&2
   failures=$((failures + 1))
fi

## A directory merely NAMED dist-packages is not a Python library path. An
## unanchored exemption would let any script opt out of the rule by sitting in
## one.
if grep --quiet --fixed-strings -- 'check-shebang-scripts-are-executable' <<< "$(module_probe 'usr/bin/dist-packages/probe-tool.py')"; then
   printf '%s\n' 'PASS: a directory merely named dist-packages is not exempt'
else
   printf '%s\n' 'FAIL: a script escaped the shebang/+x rule via a dist-packages directory name' >&2
   failures=$((failures + 1))
fi

## check-added-large-files must not choke on a path that exists at HEAD but is
## absent from the WORKING TREE (an uncommitted deletion, e.g. gating a staged
## 'git revert --no-commit'). Such a path is a changed file and is absent from
## the base ref, so it reaches the added-file list -- but there is nothing on
## disk to stat, and the hook died with FileNotFoundError, failing a changeset
## that is otherwise fine. A committed deletion does NOT reproduce it: the file
## then leaves the base..HEAD diff entirely.
addel_repo="$(mktemp --directory --tmpdir="${tmp_root}" addel.XXXXXX)"
git -C "${addel_repo}" init --quiet
git -C "${addel_repo}" config user.email 'ci-test@example.com'
git -C "${addel_repo}" config user.name 'ci-test'
printf '%s\n' 'seed' > "${addel_repo}/seed.txt"
git -C "${addel_repo}" add seed.txt
git -C "${addel_repo}" commit --quiet --no-verify --message base
addel_base="$(git -C "${addel_repo}" rev-parse HEAD)"
printf '%s\n' 'transient' > "${addel_repo}/transient.txt"
git -C "${addel_repo}" add transient.txt
git -C "${addel_repo}" commit --quiet --no-verify --message add
## delete it WITHOUT committing: present at HEAD, gone from the working tree
safe-rm --force -- "${addel_repo}/transient.txt"
# shellcheck disable=SC2015  # guarded capture: trailing || true is the intended fallthrough
addel_out="$( cd -- "${addel_repo}" && "${GATE}" --check --range "${addel_base}" 2>&1 || true )"
## Assert the real success predicate -- the gate ran to its clean verdict -- not
## merely the absence of one exception name: a DIFFERENT crash (any other
## exception, or no verdict at all) would slip past a FileNotFoundError-only
## grep but is caught here.
if grep --quiet --fixed-strings -- 'all static checks passed' <<< "${addel_out}"; then
   printf '%s\n' 'PASS: uncommitted deletion runs the large-files hook to a clean verdict'
else
   printf '%s\n' \
      "FAIL: uncommitted deletion did not reach a clean gate verdict; output: ${addel_out}" >&2
   failures=$((failures + 1))
fi

## check-added-large-files, staged mode, no upstream: a large file already
## tracked at HEAD that a staged change merely TOUCHES must not be flagged as
## newly added. In staged mode the base is HEAD (the index is diffed against
## it), so the "already tracked" exclusion must resolve against HEAD -- not the
## push-mode default '@{u}', which is unresolvable on a branch with no upstream
## and made the exclusion silently fail, so a pre-existing large file failed the
## gate on every changeset that so much as appended to it. A genuinely NEW large
## staged file must still be flagged (the fix must not disable the check).
bigstaged_repo="$(mktemp --directory --tmpdir="${tmp_root}" bigstaged.XXXXXX)"
git -C "${bigstaged_repo}" init --quiet
git -C "${bigstaged_repo}" config user.email 'ci-test@example.com'
git -C "${bigstaged_repo}" config user.name 'ci-test'
## >500 KB: the check-added-large-files default maxkb threshold.
head --bytes=600000 /dev/zero | tr '\0' 'x' > "${bigstaged_repo}/big.txt"
git -C "${bigstaged_repo}" add big.txt
git -C "${bigstaged_repo}" commit --quiet --no-verify --message base
## touch it and stage the change: present at HEAD, modified in the index.
printf '%s\n' 'appended' >> "${bigstaged_repo}/big.txt"
git -C "${bigstaged_repo}" add big.txt
# shellcheck disable=SC2015  # guarded capture: trailing || true is the intended fallthrough
bigstaged_out="$( cd -- "${bigstaged_repo}" && "${GATE}" --check --staged 2>&1 || true )"
if ! grep --quiet --extended-regexp \
      'all static checks passed|[0-9]+ check\(s\) failed' <<< "${bigstaged_out}"; then
   ## No verdict -> the gate crashed/was killed; an absence-only grep would read PASS.
   printf '%s\n' 'FAIL: gate produced no final verdict for the staged large-file check' >&2
   failures=$((failures + 1))
elif grep --quiet --fixed-strings -- 'FAIL check-added-large-files' <<< "${bigstaged_out}"; then
   printf '%s\n' 'FAIL: a pre-existing large file was flagged as newly added in staged mode (no upstream)' >&2
   failures=$((failures + 1))
else
   printf '%s\n' 'PASS: a pre-existing large file is exempt from check-added-large-files in staged mode'
fi

bignew_repo="$(mktemp --directory --tmpdir="${tmp_root}" bignew.XXXXXX)"
git -C "${bignew_repo}" init --quiet
git -C "${bignew_repo}" config user.email 'ci-test@example.com'
git -C "${bignew_repo}" config user.name 'ci-test'
git -C "${bignew_repo}" commit --quiet --no-verify --allow-empty --message base
head --bytes=600000 /dev/zero | tr '\0' 'y' > "${bignew_repo}/bignew.txt"
git -C "${bignew_repo}" add bignew.txt
# shellcheck disable=SC2015  # guarded capture: trailing || true is the intended fallthrough
bignew_out="$( cd -- "${bignew_repo}" && "${GATE}" --check --staged 2>&1 || true )"
if grep --quiet --fixed-strings -- 'FAIL check-added-large-files' <<< "${bignew_out}"; then
   printf '%s\n' 'PASS: a genuinely new large staged file is still flagged'
else
   printf '%s\n' 'FAIL: the staged-mode base fix disabled check-added-large-files for new large files' >&2
   failures=$((failures + 1))
fi

## R-180: a python file must carry a shebang (and, via the pre-commit hooks,
## be executable). A file with NEITHER a shebang nor '+x' slips past both
## check-shebang-scripts-are-executable and check-executables-have-shebangs,
## which is the gap R-180 closes. An EMPTY '__init__.py' is exempt.
py_repo="$(mktemp --directory --tmpdir="${tmp_root}" py.XXXXXX)"
git -C "${py_repo}" init --quiet
git -C "${py_repo}" config user.email 'ci-test@example.com'
git -C "${py_repo}" config user.name 'ci-test'
git -C "${py_repo}" commit --quiet --no-verify --allow-empty --message base
py_base="$(git -C "${py_repo}" rev-parse HEAD)"
printf '%s\n' 'x = 1' > "${py_repo}/noshebang.py"
printf '%s\n' '#!/usr/bin/python3 -Bsu' 'y = 2' > "${py_repo}/withshebang.py"
true > "${py_repo}/__init__.py"
chmod 0755 -- "${py_repo}/withshebang.py"
git -C "${py_repo}" add --all
git -C "${py_repo}" commit --quiet --no-verify --message py
# shellcheck disable=SC2015  # guarded capture: trailing || true is the intended fallthrough
py_out="$( cd -- "${py_repo}" && "${GATE}" --check --range "${py_base}" 2>&1 || true )"
if grep --quiet --fixed-strings -- 'R-180' <<< "${py_out}"; then
   printf '%s\n' 'PASS: R-180 flags a python file with no shebang'
else
   printf '%s\n' 'FAIL: R-180 did not flag a shebang-less python file' >&2
   failures=$((failures + 1))
fi
assert_gate_tag_absent 'R-180 spares a shebang+executable python file' \
   'withshebang.py' "${py_out}"
assert_gate_tag_absent 'R-180 exempts an empty __init__.py' \
   '__init__.py' "${py_out}"

## R-190: a substantial interpreter program does not belong in a shell
## heredoc. Same defect as R-100 for workflow YAML -- ruff and pyrefly only see
## real '*.py' files, coverage.py cannot measure a heredoc, and no unit test can
## import a function that has no file. Short glue is fine; a substantial program
## (like R-100's inline-shell block) must live in its own file.
inline_repo="$(mktemp --directory --tmpdir="${tmp_root}" inline.XXXXXX)"
git -C "${inline_repo}" init --quiet
git -C "${inline_repo}" config user.email 'ci-test@example.com'
git -C "${inline_repo}" config user.name 'ci-test'
git -C "${inline_repo}" commit --quiet --no-verify --allow-empty --message base
inline_base="$(git -C "${inline_repo}" rev-parse HEAD)"

## perl is the R-190 interpreter under test: python is owned by R-193 (any size),
## so a python heredoc no longer double-flags R-190. The heredoc-parsing edges
## (spacing, '#'-delimiter, commented opener, doc-body) are interpreter-agnostic.
printf '%s\n' \
   '#!/bin/bash' \
   'perl - "$1" <<'"'"'PL'"'"'' \
   '$a = 1;' \
   '$b = 2;' \
   '$c = 3;' \
   '$d = 4;' \
   '$e = 5;' \
   'print "$a $b $c $d $e";' \
   'PL' > "${inline_repo}/longinline.sh"
printf '%s\n' \
   '#!/bin/bash' \
   'perl <<'"'"'PL'"'"'' \
   'print "hi";' \
   'PL' > "${inline_repo}/shortglue.sh"
## A heredoc that feeds a NON-interpreter must never be flagged, however long.
printf '%s\n' \
   '#!/bin/bash' \
   'cat > /dev/null <<'"'"'EOF'"'"'' \
   'one' \
   'two' \
   'three' \
   'four' \
   'five' \
   'six' \
   'seven' \
   'EOF' > "${inline_repo}/plaindoc.sh"
printf '%s\n' \
   '#!/bin/bash' \
   '## style-ok: allow-inline-interpreter' \
   'perl <<'"'"'PL'"'"'' \
   '$a = 1;' \
   '$b = 2;' \
   '$c = 3;' \
   '$d = 4;' \
   '$e = 5;' \
   '$f = 6;' \
   'print "$a $b $c $d $e $f";' \
   'PL' > "${inline_repo}/waived.sh"
## A DOCUMENTATION heredoc whose body demonstrates an inline program is not
## itself one. Flagging it blocks a valid push, which is worse than a miss.
printf '%s\n' \
   '#!/bin/bash' \
   'cat > /dev/null <<'"'"'DOC'"'"'' \
   'perl <<'"'"'PL'"'"'' \
   '$a = 1;' \
   '$b = 2;' \
   '$c = 3;' \
   '$d = 4;' \
   '$e = 5;' \
   '$f = 6;' \
   'PL' \
   'DOC' > "${inline_repo}/docexample.sh"
## A commented opener must not open a phantom body: on the way through it would
## swallow a REAL inline program later in the same file.
printf '%s\n' \
   '#!/bin/bash' \
   '## e.g. perl <<'"'"'PL'"'"'' \
   '## $a = 1;' \
   'true' \
   'perl <<'"'"'REAL'"'"'' \
   '$x = 1;' \
   '$y = 2;' \
   '$z = 3;' \
   '$w = 4;' \
   '$v = 5;' \
   '$u = 6;' \
   'REAL' > "${inline_repo}/masked.sh"
## Bash allows whitespace after the operator, so this is a real violation.
printf '%s\n' \
   '#!/bin/bash' \
   'perl << '"'"'PL'"'"'' \
   '$a = 1;' \
   '$b = 2;' \
   '$c = 3;' \
   '$d = 4;' \
   '$e = 5;' \
   '$f = 6;' \
   'PL' > "${inline_repo}/spaced.sh"
## A '#'-bearing heredoc delimiter must not swallow a REAL inline interpreter that
## follows it: `<<EOF#x` has delimiter EOF#x, and mis-recording it as EOF (breaking
## the delimiter word at '#') never matches the EOF#x terminator, so the body would
## run on and mask the perl heredoc below.
printf '%s\n' \
   '#!/bin/bash' \
   'cat > /dev/null <<EOF#x' \
   'one' \
   'two' \
   'EOF#x' \
   'perl <<'"'"'PL'"'"'' \
   '$a = 1;' \
   '$b = 2;' \
   '$c = 3;' \
   '$d = 4;' \
   '$e = 5;' \
   '$f = 6;' \
   'print "$a $b $c $d $e $f";' \
   'PL' > "${inline_repo}/hashdelim.sh"
chmod 0755 -- "${inline_repo}"/*.sh
git -C "${inline_repo}" add --all
git -C "${inline_repo}" commit --quiet --no-verify --message inline
# shellcheck disable=SC2015  # guarded capture: trailing || true is the intended fallthrough
inline_out="$( cd -- "${inline_repo}" && "${GATE}" --check --range "${inline_base}" 2>&1 || true )"
## Scope every assertion to R-190 FAILURES. The fixtures deliberately lack a
## strict preamble and a copyright header, so other rules name them too.
## Match the FAILURE text, not the bare rule id: the gate also emits an
## 'R-190 skipped: ... waiver in <file>' note, which names the very file the
## waiver spared and would read as a violation.
inline_hits="$( printf '%s\n' "${inline_out}" \
   | grep --fixed-strings -- 'R-190 inline interpreter program' || true )"
if grep --quiet --fixed-strings -- 'longinline.sh' <<< "${inline_hits}"; then
   printf '%s\n' 'PASS: R-190 flags a long inline interpreter program'
else
   printf '%s\n' 'FAIL: R-190 did not flag a long inline interpreter program' >&2
   failures=$((failures + 1))
fi
assert_gate_tag_absent 'R-190 spares a short inline one-liner' \
   'shortglue.sh' "${inline_hits}" "${inline_out}"
assert_gate_tag_absent 'R-190 ignores a heredoc feeding a non-interpreter' \
   'plaindoc.sh' "${inline_hits}" "${inline_out}"
assert_gate_tag_absent 'R-190 ignores an interpreter example inside a doc heredoc' \
   'docexample.sh' "${inline_hits}" "${inline_out}"
if grep --quiet --fixed-strings -- 'masked.sh' <<< "${inline_hits}"; then
   printf '%s\n' 'PASS: R-190 still sees a violation after a commented opener'
else
   printf '%s\n' 'FAIL: a commented opener masked a real inline program' >&2
   failures=$((failures + 1))
fi
if grep --quiet --fixed-strings -- 'spaced.sh' <<< "${inline_hits}"; then
   printf '%s\n' 'PASS: R-190 catches whitespace after the heredoc operator'
else
   printf '%s\n' 'FAIL: R-190 missed "<< DELIM" with whitespace' >&2
   failures=$((failures + 1))
fi
if grep --quiet --fixed-strings -- 'hashdelim.sh' <<< "${inline_hits}"; then
   printf '%s\n' 'PASS: a "#"-bearing heredoc delimiter does not mask a later inline program'
else
   printf '%s\n' 'FAIL: "<<EOF#x" delimiter swallowed a real inline interpreter' >&2
   failures=$((failures + 1))
fi
assert_gate_tag_absent 'R-190 honours the allow-inline-interpreter waiver' \
   'waived.sh' "${inline_hits}" "${inline_out}"

## R-193: NO explicit python interpreter in command position. Run an in-repo +x
## script via its shebang, not through 'python3 ...'; move an embedded program
## ('-c', a stdin/heredoc program) into its own file. The only exception is an
## UNPINNED 'python3 -m MODULE'. Fragments keep the flagged sequence from
## appearing literally in THIS tracked file. The FAIL messages ARE the tags: no
## R-193 NOTE exists, but matching a form-specific message keeps each case exact.
py='foo.py'
r193_script='R-193 run the +x script'
r193_c='R-193 move the embedded python program'
r193_stdin='R-193 move the python program read from stdin'
r193_bare='R-193 do not invoke the python interpreter directly'
r193_pin='R-193 do not pin a python version'
## SCRIPT-through-interpreter forms are all flagged: '--' prefix, a bare path, a
## quoted/expanded path, a version pin, a path-qualified or quoted interpreter.
expect_rule "${r193_script}" "python3 ${dd} ${dq}\${dir}/${py}${dq} arg" "present"
expect_rule "${r193_script}" "python3 ${dq}\${dir}/${py}${dq} arg"       "present"
expect_rule "${r193_script}" "python3 ${py}"                             "present"
expect_rule "${r193_script}" "python3 -Bsu ${py}"                        "present"
expect_rule "${r193_script}" "python2 ${py}"                             "present"
expect_rule "${r193_script}" "/usr/bin/python3 ${py}"                    "present"
expect_rule "${r193_script}" "${dq}python3${dq} ${py}"                   "present"
## The direct call (shebang honoured) is SPARED.
expect_rule "${r193_script}" "${dq}\${dir}/${py}${dq} arg"              "absent"
## A generic dispatcher ('python3 -- "$@"') now runs its args through the
## interpreter too -- the stricter rule flags it (it was previously spared).
expect_rule "${r193_script}" "python3 ${dd} ${dq}\$@${dq}"              "present"
## Any operand is a script: extension no longer matters ('x.py.txt', 'foo.py/bar').
expect_rule "${r193_script}" "python3 ${dd} script.py.txt"             "present"
expect_rule "${r193_script}" "python3 ${dd} ${py}/bar"                 "present"
## EMBEDDED code ('-c') is flagged, pinned or not.
expect_rule "${r193_c}" "python3 -c ${sq}import sys${sq}"       "present"
expect_rule "${r193_c}" "python3.8 -c ${sq}x=1${sq}"           "present"
## A program read from STDIN ('-') is flagged.
expect_rule "${r193_stdin}" "python3 -"                        "present"
## A BARE interpreter (a REPL / '--version', reading stdin) is flagged.
expect_rule "${r193_bare}" "python3 --version"                 "present"
## '-m MODULE' is the carve-out: UNPINNED is spared, a version PIN is flagged.
expect_rule "R-193" "python3 -m venv .venv"                    "absent"
expect_rule "${r193_pin}" "python3.11 -m pytest"              "present"
## The '-c'/'-m' classification keys on the FIRST value-taking cluster letter,
## not a substring: '-W'/'-X' take the rest of the cluster as a VALUE, so a 'c'/'m'
## in it is not an option. '-Wmymodule script.py' runs the script (flag), and
## '-mc' is '-m' with module 'c' (spared).
expect_rule "${r193_script}" "python3 -Wmymodule script.py"    "present"
expect_rule "${r193_script}" "python3 -X importtime script.py" "present"
expect_rule "R-193" "python3 -mc"                              "absent"
## A COMMENT that merely spells the pattern must not self-trip.
expect_rule "R-193" "${hash}${hash} example python3 -c bar"    "absent"
## The renamed per-file waiver (a deliberate PATH/venv python) is honoured.
expect_rule "R-193" "${hash}${hash} style-ok: allow-python-interpreter${nlreal}python3 ${py}" "absent"
## The 'python' token is whole-word: a command that merely ENDS in 'python' is spared.
expect_rule "R-193" "run_python ${dd} ${dq}\${dir}/${py}${dq}"  "absent"
## A 'python3 ...' spelled INSIDE a quoted string is data, not a call: spared.
expect_rule "R-193" "echo ${sq}python3 ${py}${sq}"             "absent"
## A trailing inline comment that merely spells the call is documentation: spared.
expect_rule "R-193" "run something ${hash} python3 ${py}"      "absent"
## A '#' inside a word (substring-removal '${var#pre}') is NOT a comment, so a real call
## LATER on the same line is still scanned and flagged.
expect_rule "${r193_script}" "run ${dollar}{var${hash}pre} && python3 real.py" "present"
## A benign quoted occurrence before a real call on the same line does not mask the call.
expect_rule "${r193_script}" "echo ${dq}python3 ${py}${dq} ${sc} python3 real.py" "present"

## check-shebang-scripts-are-executable gains a per-file waiver. A SOURCED fragment
## carries a shebang for shellcheck dialect detection yet must stay non-executable:
## run standalone it fails on helpers only its sourcing context defines. Without the
## waiver the only way to green is chmod +x, which is a lie.
shebang_repo="$(mktemp --directory --tmpdir="${tmp_root}" shebang.XXXXXX)"
git -C "${shebang_repo}" init --quiet
git -C "${shebang_repo}" config user.email 'ci-test@example.com'
git -C "${shebang_repo}" config user.name 'ci-test'
git -C "${shebang_repo}" commit --quiet --no-verify --allow-empty --message base
shebang_base="$(git -C "${shebang_repo}" rev-parse HEAD)"
printf '%s\n' '#!/bin/bash' 'bar=1' > "${shebang_repo}/plain.conf"
printf '%s\n' \
   '#!/bin/bash' \
   '## style-ok: sourced-fragment -- fixture' \
   'foo=1' \
   > "${shebang_repo}/waived.conf"
chmod 0644 -- "${shebang_repo}/plain.conf" "${shebang_repo}/waived.conf"
git -C "${shebang_repo}" add --all
git -C "${shebang_repo}" commit --quiet --no-verify --message shebang
# shellcheck disable=SC2015  # guarded capture: trailing || true is the intended fallthrough
shebang_out="$( cd -- "${shebang_repo}" && "${GATE}" --check --range "${shebang_base}" 2>&1 || true )"
## Anchor on the hook's own verdict line, not the filename: the gate's SKIP note
## names the waived file too, so a bare filename match would confirm itself.
if grep --quiet --fixed-strings -- 'plain.conf: has a shebang but is not marked executable' <<< "${shebang_out}"; then
   printf '%s\n' 'PASS: shebang check still fires without the waiver'
else
   printf '%s\n' 'FAIL: shebang check missed an unwaived non-executable shebang file' >&2
   failures=$((failures + 1))
fi
if grep --quiet --fixed-strings -- 'waived.conf: has a shebang but is not marked executable' <<< "${shebang_out}"; then
   printf '%s\n' 'FAIL: shebang check ignored its sourced-fragment waiver' >&2
   failures=$((failures + 1))
else
   printf '%s\n' 'PASS: shebang check honours the sourced-fragment waiver'
fi

## A submodule gitlink is a DIRECTORY in the work tree. The waiver scan must not
## grep it: grep exits "Is a directory" and the noise lands in the gate output.
gitlink_repo="$(mktemp --directory --tmpdir="${tmp_root}" gitlink.XXXXXX)"
gitlink_inner="$(mktemp --directory --tmpdir="${tmp_root}" inner.XXXXXX)"
git -C "${gitlink_inner}" init --quiet
git -C "${gitlink_inner}" config user.email 'ci-test@example.com'
git -C "${gitlink_inner}" config user.name 'ci-test'
git -C "${gitlink_inner}" commit --quiet --no-verify --allow-empty --message inner
git -C "${gitlink_repo}" init --quiet
git -C "${gitlink_repo}" config user.email 'ci-test@example.com'
git -C "${gitlink_repo}" config user.name 'ci-test'
git -C "${gitlink_repo}" commit --quiet --no-verify --allow-empty --message base
gitlink_base="$(git -C "${gitlink_repo}" rev-parse HEAD)"
git -C "${gitlink_repo}" -c protocol.file.allow=always \
   submodule add --quiet -- "${gitlink_inner}" sub >/dev/null 2>&1
git -C "${gitlink_repo}" add --all
git -C "${gitlink_repo}" commit --quiet --no-verify --message gitlink
# shellcheck disable=SC2015  # guarded capture: trailing || true is the intended fallthrough
gitlink_out="$( cd -- "${gitlink_repo}" && "${GATE}" --check --range "${gitlink_base}" 2>&1 || true )"
assert_gate_tag_absent "gate does not grep a submodule gitlink" \
   'Is a directory' "${gitlink_out}"
## forbid-new-submodules diffs '--staged' unless the range env vars are set, so
## in push mode it inspected an empty diff and passed unconditionally.
if grep --quiet --fixed-strings -- 'new submodule introduced' <<< "${gitlink_out}"; then
   printf '%s\n' 'PASS: forbid-new-submodules sees the push-mode diff range'
else
   printf '%s\n' 'FAIL: forbid-new-submodules missed a newly added submodule' >&2
   failures=$((failures + 1))
fi

## R-001 gains a per-file waiver. A suite testing a SANITIZER has to contain
## the non-ASCII bytes it asserts are stripped, so the fixture is not a slip.
## The waiver must be opt-in per file, and absent it the rule must still fire.
ascii_repo="$(mktemp --directory --tmpdir="${tmp_root}" ascii.XXXXXX)"
git -C "${ascii_repo}" init --quiet
git -C "${ascii_repo}" config user.email 'ci-test@example.com'
git -C "${ascii_repo}" config user.name 'ci-test'
git -C "${ascii_repo}" commit --quiet --no-verify --allow-empty --message base
ascii_base="$(git -C "${ascii_repo}" rev-parse HEAD)"
## a non-ASCII byte (U+00D6) assembled so THIS file stays pure ASCII
non_ascii=$'\303\226'
printf '%s\n' \
   '#!/usr/bin/python3 -Bsu' \
   "x = ${dq}${non_ascii}${dq}" \
   > "${ascii_repo}/plain.py"
printf '%s\n' \
   '#!/usr/bin/python3 -Bsu' \
   '## style-ok: allow-non-ascii -- fixture' \
   "y = ${dq}${non_ascii}${dq}" \
   > "${ascii_repo}/waived.py"
chmod 0755 -- "${ascii_repo}/plain.py" "${ascii_repo}/waived.py"
git -C "${ascii_repo}" add --all
git -C "${ascii_repo}" commit --quiet --no-verify --message ascii
# shellcheck disable=SC2015  # guarded capture: trailing || true is the intended fallthrough
ascii_out="$( cd -- "${ascii_repo}" && "${GATE}" --check --range "${ascii_base}" 2>&1 || true )"
if grep --quiet --fixed-strings -- "R-001 non-ASCII character(s): 'plain.py:" <<< "${ascii_out}"; then
   printf '%s\n' 'PASS: R-001 still flags non-ASCII without the waiver'
else
   printf '%s\n' 'FAIL: R-001 did not flag non-ASCII -- the waiver is too broad' >&2
   failures=$((failures + 1))
fi
if grep --quiet --fixed-strings -- "R-001 non-ASCII character(s): 'waived.py:" <<< "${ascii_out}"; then
   printf '%s\n' 'FAIL: R-001 waiver did not take effect' >&2
   failures=$((failures + 1))
else
   printf '%s\n' 'PASS: R-001 waiver exempts the marked file'
fi

## An UNTRACKED shell file must be named in the output. 'git diff' cannot see
## one, so it contributes no changed file and every check skips it -- while the
## gate still prints "all static checks passed". Read as "my new script passed",
## that is a false green: the gate never opened the file.
untracked_repo="$(mktemp --directory --tmpdir="${tmp_root}" untracked.XXXXXX)"
git -C "${untracked_repo}" init --quiet
git -C "${untracked_repo}" config user.email 'ci-test@example.com'
git -C "${untracked_repo}" config user.name 'ci-test'
## A genuinely TRACKED shell file, committed at base. The tracked-vs-untracked
## assertion below tests against a name that actually exists in this fixture, so
## a regression that listed tracked files as untracked would flip it -- the old
## 'sample.sh' probe was vacuous (no such file could ever appear).
printf '%s\n' '#!/bin/bash' 'true' > "${untracked_repo}/tracked-tool.sh"
git -C "${untracked_repo}" add tracked-tool.sh
git -C "${untracked_repo}" commit --quiet --no-verify --message base
untracked_base="$(git -C "${untracked_repo}" rev-parse HEAD)"
## Never added: that is the whole point of the case.
printf '%s\n' '#!/bin/bash' 'true' > "${untracked_repo}/brand-new-tool"
# shellcheck disable=SC2015  # guarded capture: trailing || true is the intended fallthrough
untracked_out="$( cd -- "${untracked_repo}" && "${GATE}" --check --range "${untracked_base}" 2>&1 || true )"
if grep --quiet --fixed-strings 'brand-new-tool' <<< "${untracked_out}"; then
   printf '%s\n' 'PASS: an untracked shell file is named as NOT checked'
else
   printf '%s\n' \
      "FAIL: an untracked shell file was silently unchecked; output: ${untracked_out}" >&2
   failures=$((failures + 1))
fi

## The tracked, committed shell file must NOT be reported as untracked, or the
## notice would fire on every run and stop meaning anything.
if grep --quiet --fixed-strings 'tracked-tool.sh' <<< "${untracked_out}"; then
   printf '%s\n' 'FAIL: a tracked file was reported as untracked' >&2
   failures=$((failures + 1))
else
   printf '%s\n' 'PASS: the untracked notice does not fire for tracked files'
fi

## An untracked EXTENSIONLESS shell file whose NAME carries a non-UTF-8 byte: the
## shebang open() must see the REAL path, so decoding the name lossily
## (errors='replace') corrupts it, the open fails, and the advisory silently
## drops -- the exact gap it exists to close. The 0xFF byte comes from a run-time
## octal escape, so no non-UTF-8 byte lives in THIS tracked file.
nonutf_name=$'untr8-\377-marker'
printf '%s\n' '#!/bin/bash' 'true' > "${untracked_repo}/${nonutf_name}"
# shellcheck disable=SC2015  # guarded capture: trailing || true is the intended fallthrough
nonutf_out="$( cd -- "${untracked_repo}" && "${GATE}" --check --range "${untracked_base}" 2>&1 || true )"
if grep --quiet --fixed-strings 'untr8-' <<< "${nonutf_out}"; then
   printf '%s\n' 'PASS: an untracked shell file with a non-UTF-8 name is still named'
else
   printf '%s\n' 'FAIL: a non-UTF-8-named untracked shell file was silently unchecked' >&2
   failures=$((failures + 1))
fi

## R-191: a systemd unit must not embed a multi-statement shell script in an
## 'Exec*=' directive. A multi-statement 'bash -c' (';', '&&', pipe, keyword, or
## a line continuation) is FLAGGED; a single-command wrapper and a plain
## non-shell Exec are SPARED; the file-wide waiver exempts the unit.
unit_repo="$(mktemp --directory --tmpdir="${tmp_root}" unit.XXXXXX)"
git -C "${unit_repo}" init --quiet
git -C "${unit_repo}" config user.email 'ci-test@example.com'
git -C "${unit_repo}" config user.name 'ci-test'
git -C "${unit_repo}" commit --quiet --no-verify --allow-empty --message base
unit_base="$(git -C "${unit_repo}" rev-parse HEAD)"
## '&&' and the ';' come from run-time text (${sc}) so no multi-statement
## 'bash -c' literal lives in THIS tracked file for R-191 to trip on -- and the
## leading quote before 'ExecStart' keeps the membership grep from reading these
## fixture-authoring lines as a unit in the first place.
printf '%s\n' \
   '[Service]' \
   "ExecStart=/bin/bash -c 'a && b'" \
   > "${unit_repo}/bad-amp.service"
printf '%s\n' \
   '[Service]' \
   "ExecStart=/bin/bash -c 'a${sc} b'" \
   > "${unit_repo}/bad-semi.service"
## A multi-line Exec (backslash continuation) is itself the multi-statement
## signal even without a separator on any single physical line. The trailing
## '\' is assembled from an octal escape so no literal backslash-before-quote
## lives in THIS tracked file (which shellcheck would flag SC1003).
bslash=$'\134'
printf '%s\n' \
   '[Service]' \
   "ExecStart=/bin/bash -c ${bslash}" \
   "   'true'" \
   > "${unit_repo}/bad-continued.service"
## Option clusters ('-lc', '-ec') and a command attached to the flag with no
## space ('-c'a...'') all still invoke a shell with -c and must be flagged. The
## '&&' is a literal here (fine); the leading quote before 'ExecStart' keeps
## R-191's own membership grep from reading these fixture lines as a unit.
printf '%s\n' \
   '[Service]' \
   "ExecStart=/bin/bash -lc 'a && b'" \
   > "${unit_repo}/bad-lc.service"
printf '%s\n' \
   '[Service]' \
   "ExecStart=/bin/bash -ec 'a && b'" \
   > "${unit_repo}/bad-ec.service"
printf '%s\n' \
   '[Service]' \
   "ExecStart=/bin/bash -c'a && b'" \
   > "${unit_repo}/bad-attached.service"
## Attached '-c' BEHIND A WRAPPER ('timeout'/'sudo' ... bash -c'...'): the
## separate-form-only wrapper gate dropped the attached program, so a
## multi-statement payload slipped. Still an inline program -- must be flagged.
printf '%s\n' \
   '[Service]' \
   "ExecStart=/usr/bin/timeout 5 bash -c'a${sc} b'" \
   > "${unit_repo}/bad-wrapped-attached.service"
## A standalone '&' background separator is multi-statement too. 'worker &
## runner' carries no control keyword and no ';'/'&&'/pipe, so only the
## '&'-background check -- not the keyword or separator checks -- flags this
## unit. (Both commands are placeholders; a real 'echo' here would trip R-034.)
printf '%s\n' \
   '[Service]' \
   "ExecStart=/bin/bash -c 'worker & runner'" \
   > "${unit_repo}/bad-bg.service"
## A single-command wrapper and a plain non-shell Exec are glue, not a program.
printf '%s\n' \
   '[Service]' \
   "ExecStartPre=/bin/bash -c 'touch /run/x'" \
   'ExecStart=/usr/bin/foo --bar' \
   > "${unit_repo}/good.service"
## A '>&2' redirection is NOT backgrounding: the '&' is not space-flanked, so
## R-191 must spare this single-command wrapper (guards the '&'-background check
## against firing on '>&'/'2>&1').
printf '%s\n' \
   '[Service]' \
   "ExecStart=/bin/bash -c 'foo >&2'" \
   > "${unit_repo}/good-redir.service"
printf '%s\n' \
   '[Service]' \
   '# style-ok: allow-embedded-script' \
   "ExecStart=/bin/bash -c 'a && b'" \
   > "${unit_repo}/waived.service"
## A markdown doc is documentation, never a systemd unit: a rule doc (the bash
## style guide itself) carries an example 'Exec*=' multi-statement line that
## R-191 must NOT flag. The leading quote before 'ExecStart' keeps R-191's own
## membership grep from reading THIS authoring line as a unit.
printf '%s\n' \
   '# Example unit (documentation)' \
   '' \
   "    ExecStart=/bin/bash -c 'a && b'" \
   > "${unit_repo}/doc.md"
git -C "${unit_repo}" add --all
git -C "${unit_repo}" commit --quiet --no-verify --message unit
# shellcheck disable=SC2015  # guarded capture: trailing || true is the intended fallthrough
unit_out="$( cd -- "${unit_repo}" && "${GATE}" --check --range "${unit_base}" 2>&1 || true )"
## Scope to the R-191 FAILURE text: the gate also emits an 'R-191 skipped: ...
## waiver in <file>' note that names the waived file, which a bare rule-id match
## would misread as a violation.
unit_hits="$( printf '%s\n' "${unit_out}" \
   | grep --fixed-strings -- 'R-191 systemd unit embeds' || true )"
if grep --quiet --fixed-strings -- 'bad-amp.service' <<< "${unit_hits}"; then
   printf '%s\n' 'PASS: R-191 flags a "&&"-chained embedded script'
else
   printf '%s\n' 'FAIL: R-191 did not flag a "&&"-chained embedded script' >&2
   failures=$((failures + 1))
fi
if grep --quiet --fixed-strings -- 'bad-semi.service' <<< "${unit_hits}"; then
   printf '%s\n' 'PASS: R-191 flags a ";"-separated embedded script'
else
   printf '%s\n' 'FAIL: R-191 did not flag a ";"-separated embedded script' >&2
   failures=$((failures + 1))
fi
if grep --quiet --fixed-strings -- 'bad-continued.service' <<< "${unit_hits}"; then
   printf '%s\n' 'PASS: R-191 flags a line-continued embedded script'
else
   printf '%s\n' 'FAIL: R-191 did not flag a line-continued embedded script' >&2
   failures=$((failures + 1))
fi
if grep --quiet --fixed-strings -- 'bad-lc.service' <<< "${unit_hits}"; then
   printf '%s\n' 'PASS: R-191 flags a "-lc" option-cluster embedded script'
else
   printf '%s\n' 'FAIL: R-191 did not flag a "-lc" option-cluster embedded script' >&2
   failures=$((failures + 1))
fi
if grep --quiet --fixed-strings -- 'bad-ec.service' <<< "${unit_hits}"; then
   printf '%s\n' 'PASS: R-191 flags a "-ec" option-cluster embedded script'
else
   printf '%s\n' 'FAIL: R-191 did not flag a "-ec" option-cluster embedded script' >&2
   failures=$((failures + 1))
fi
if grep --quiet --fixed-strings -- 'bad-attached.service' <<< "${unit_hits}"; then
   printf '%s\n' 'PASS: R-191 flags a command attached to -c with no space'
else
   printf '%s\n' 'FAIL: R-191 did not flag a command attached to -c with no space' >&2
   failures=$((failures + 1))
fi
if grep --quiet --fixed-strings -- 'bad-wrapped-attached.service' <<< "${unit_hits}"; then
   printf '%s\n' 'PASS: R-191 flags an attached -c behind a wrapper'
else
   printf '%s\n' 'FAIL: R-191 did not flag an attached -c behind a wrapper' >&2
   failures=$((failures + 1))
fi
if grep --quiet --fixed-strings -- 'bad-bg.service' <<< "${unit_hits}"; then
   printf '%s\n' 'PASS: R-191 flags a standalone "&" background separator'
else
   printf '%s\n' 'FAIL: R-191 did not flag a standalone "&" background separator' >&2
   failures=$((failures + 1))
fi
assert_gate_tag_absent 'R-191 spares a ">&2" redirection (not a "&" background)' \
   'good-redir.service' "${unit_hits}" "${unit_out}"
assert_gate_tag_absent 'R-191 spares a single-command wrapper and a plain Exec' \
   'good.service' "${unit_hits}" "${unit_out}"
assert_gate_tag_absent 'R-191 honours the allow-embedded-script waiver' \
   'waived.service' "${unit_hits}" "${unit_out}"
assert_gate_tag_absent 'R-191 spares a markdown doc carrying an example Exec= line' \
   'doc.md' "${unit_hits}" "${unit_out}"

## R-192: an inline 'sh'/'bash'/'dash -c' program in a shell SCRIPT that is
## multi-statement (strict: ';', a pipe, '&&'/'||', a control keyword) OR
## substantial (>5 lines) is flagged -- the shell-script sibling of R-191. A
## SHORT multi-statement payload is the gap the >5-line-ONLY predicate left open
## (a dist-ai test shipped exactly this; a human, not the gate, caught it). A
## single-command wrapper, direct or behind an allowlisted wrapper, is glue and is
## SPARED. Each 'bash -c' body below is an expect_rule string ARGUMENT (data), not
## command position, so the gate never reads THIS file as an inline program.
expect_rule "R-192" "bash -c 'a && b'"            present
expect_rule "R-192" "bash -c 'a ; b'"             present
expect_rule "R-192" "bash -c 'a | b'"             present
expect_rule "R-192" "bash -c 'if x; then y; fi'"  present
## Wrapped: a shell '-c' reached through an allowlisted wrapper is still inline.
expect_rule "R-192" "timeout 5 bash -c 'a && b'"  present
## The long-form (>5-line) program is still caught (kept from the original
## predicate); the body carries embedded newlines.
expect_rule "R-192" $'bash -c "a\nb\nc\nd\ne\nf\ng"' present
## Concatenated-quote value ('echo AA'"; echo BB" joins to 'echo AA; echo BB',
## two statements) -- the single-outer-quote strip missed it; the value
## extractor (word_string) catches it. The '..'"'"'..' quote-escape idiom is one
## command and stays spared.
expect_rule "R-192" "bash -c 'echo AA'\"; echo BB\"" present
expect_rule "R-192" "bash -c 'it'\"'\"'s one'"        absent
## Value extraction decodes the double-quote escapes, so the resolved program is
## byte-identical to what the inner shell runs (bodies assembled from fragments so
## no literal bad-form printf lives in this tracked file):
##  - A single-quoted literal backslash ('printf "%s\n" foo') is kept, so a
##    concatenated 2nd statement IS seen -- the false negative this closes.
##  - The same program alone stays ONE statement -- plain printf is NOT false-flagged.
##  - A double-quoted '\\' escape ("a\\;b" -> inner 'a\;b', one word) is decoded,
##    so its ';' is NOT misread as a separator -- the false positive this closes.
expect_rule "R-192" "bash -c ${sq}printf ${dq}%s${nl}${dq} foo${sq}${dq}${sc} echo bar${dq}" present
expect_rule "R-192" "bash -c ${sq}printf ${dq}%s${nl}${dq} foo${sq}"                          absent
expect_rule "R-192" "bash -c ${dq}a${bs}${bs}${sc}b${dq}"                                     absent
## ANSI-C $'...' is NOT decoded (out of scope), so a $'...' carrying a backslash
## escape is declined (raw-source fallback keeps it one word) rather than
## re-parsed with a spurious separator -- a false positive. A $'...' WITHOUT a
## backslash is already byte-identical, so a real concatenated 2nd statement is
## still flagged.
expect_rule "R-192" "bash -c ${dollar}${sq}echo ${bs}${bs}${sc} foo${sq}"       absent
expect_rule "R-192" "bash -c ${dollar}${sq}echo a${sq}${dq}${sc} echo b${dq}"   present
## Glue is SPARED: a single-command '-c' (direct AND behind a wrapper) -- the
## false-positive the inject warned about ('bwrap/timeout bash -c <single>').
expect_rule "R-192" "bash -c 'touch /run/x'"      absent
expect_rule "R-192" "timeout 5 bash -c 'foo bar'" absent
## WRAPPED + ATTACHED '-c' (glued '-c"prog"'/'-lc"prog"', NO space, behind a
## wrapper): the separate-form-only wrapper gate dropped the attached program, so a
## multi-statement payload slipped -- now caught like command position. The
## single-command attached form behind a wrapper stays SPARED.
expect_rule "R-192" "timeout 5 bash -lc${dq}a${sc} b${dq}"  present
expect_rule "R-192" "sudo bash -c${dq}foo bar${dq}"         absent
## A script OPERAND or a '--' behind a wrapper ENDS bash's own options: a later
## '-c"a;b"' is then the SCRIPT's argument, not bash's inline program, so the
## wrapper scan must STOP there (it previously skipped the operand and misread the
## script's '-c' as bash's -- a false positive). A non-'c' option before the real
## '-c' is still skipped and the later '-c' still caught.
expect_rule "R-192" "timeout 5 bash foo.sh -c${dq}a${sc} b${dq}"  absent
expect_rule "R-192" "timeout 5 bash ${dd} -c${dq}a${sc} b${dq}"   absent
expect_rule "R-192" "timeout 5 bash -x -c${dq}a${sc} b${dq}"      present
## A value-taking option's ARGUMENT ('pipefail' after -o) is not the script operand:
## the real '-c' after it is still a bash inline program, still caught.
expect_rule "R-192" "timeout 5 bash -o pipefail -c${dq}a${sc} b${dq}"  present
expect_rule "R-192" "timeout 5 bash -O extglob -c${dq}a${sc} b${dq}"   present
## The file-wide named waiver and the id override each exempt the script.
expect_rule "R-192" "## style-ok: allow-embedded-script${nlreal}bash -c 'a && b'" absent
expect_rule "R-192" "## style-ok: R-192${nlreal}bash -c 'a && b'" absent

## R-193 (config hosts): an explicit python interpreter in a systemd 'Exec*='
## directive or a workflow 'run:' step. A script run through the interpreter and
## an embedded '-c' are FLAGGED; a DIRECT +x '.py' Exec and an unpinned
## 'python3 -m MODULE' are SPARED; the per-rule '## style-ok: R-193' override
## exempts the file.
pycfg_repo="$(mktemp --directory --tmpdir="${tmp_root}" pycfg.XXXXXX)"
git -C "${pycfg_repo}" init --quiet
git -C "${pycfg_repo}" config user.email 'ci-test@example.com'
git -C "${pycfg_repo}" config user.name 'ci-test'
git -C "${pycfg_repo}" commit --quiet --no-verify --allow-empty --message base
pycfg_base="$(git -C "${pycfg_repo}" rev-parse HEAD)"
mkdir -p -- "${pycfg_repo}/.github/workflows"
## Two FLAGGED directives (script through python3, embedded -c) and two SPARED
## (a direct +x '.py' Exec, an unpinned '-m MODULE').
printf '%s\n' \
   '[Service]' \
   'ExecStartPre=/usr/bin/python3 /usr/libexec/x/ensure.py' \
   "ExecStopPost=/usr/bin/python3 -c 'import shutil'" \
   'ExecStart=/usr/libexec/x/run.py' \
   'ExecReload=/usr/bin/python3 -m mymod' \
   > "${pycfg_repo}/pyexec.service"
printf '%s\n' \
   '## style-ok: R-193' \
   '[Service]' \
   'ExecStartPre=/usr/bin/python3 /usr/libexec/x/ensure.py' \
   > "${pycfg_repo}/pyexec-waived.service"
## Workflow 'run:' steps: '-c' and a script are flagged; '-m' is spared.
printf '%s\n' \
   'jobs:' \
   '  t:' \
   '    steps:' \
   "      - run: python3 -c 'import sys'" \
   '      - run: python3 tools/gen.py' \
   '      - run: python3 -m pytest -q' \
   > "${pycfg_repo}/.github/workflows/py.yml"
git -C "${pycfg_repo}" add --all
git -C "${pycfg_repo}" commit --quiet --no-verify --message pycfg
# shellcheck disable=SC2015  # guarded capture: trailing || true is the intended fallthrough
pycfg_out="$( cd -- "${pycfg_repo}" && "${GATE}" --check --range "${pycfg_base}" 2>&1 || true )"
pycfg_hits="$( printf '%s\n' "${pycfg_out}" | grep --fixed-strings -- 'R-193' || true )"
## Exactly the two flagged Exec directives (script + '-c'), not the direct '.py'
## Exec or the '-m' one.
pyexec_count="$( printf '%s\n' "${pycfg_hits}" \
   | grep --count --fixed-strings -- 'pyexec.service' || true )"
if [ "${pyexec_count}" = "2" ]; then
   printf '%s\n' 'PASS: R-193 flags exactly the script + -c systemd Exec directives'
else
   printf '%s\n' "FAIL: R-193 systemd Exec count was ${pyexec_count}, expected 2" >&2
   failures=$((failures + 1))
fi
assert_gate_tag_absent 'R-193 honours the per-rule override in a systemd unit' \
   'pyexec-waived.service' "${pycfg_hits}" "${pycfg_out}"
## Exactly the two flagged run: steps (-c + script), not the '-m' one.
pyworkflow_count="$( printf '%s\n' "${pycfg_hits}" \
   | grep --count --fixed-strings -- 'py.yml' || true )"
if [ "${pyworkflow_count}" = "2" ]; then
   printf '%s\n' 'PASS: R-193 flags exactly the -c + script workflow run: steps'
else
   printf '%s\n' "FAIL: R-193 workflow run: count was ${pyworkflow_count}, expected 2" >&2
   failures=$((failures + 1))
fi

## R-194: an apt config hook must not embed a multi-statement shell command in
## its quoted value. A ';'-separated or piped value is FLAGGED; a '|| true' /
## single-command value and a non-hook path setting are SPARED; the file-wide
## waiver exempts the file. Fixtures live under 'apt.conf.d/' because R-194
## scopes to that path. The multi-statement ';' comes from run-time text (${sc})
## so no literal lives in THIS tracked file.
apt_repo="$(mktemp --directory --tmpdir="${tmp_root}" apt.XXXXXX)"
git -C "${apt_repo}" init --quiet
git -C "${apt_repo}" config user.email 'ci-test@example.com'
git -C "${apt_repo}" config user.name 'ci-test'
git -C "${apt_repo}" commit --quiet --no-verify --allow-empty --message base
apt_base="$(git -C "${apt_repo}" rev-parse HEAD)"
mkdir -p -- "${apt_repo}/etc/apt/apt.conf.d"
printf '%s\n' \
   "DPkg::Post-Invoke {\"/usr/bin/a${sc} /usr/bin/b\"}${sc}" \
   > "${apt_repo}/etc/apt/apt.conf.d/10bad-semi"
printf '%s\n' \
   'DPkg::Post-Invoke {"/usr/bin/a | /usr/bin/b"};' \
   > "${apt_repo}/etc/apt/apt.conf.d/11bad-pipe"
## Bare (brace-less) quoted value: the embedded ';' sits at brace depth 0, so a
## depth-only region scan would end the directive AT that ';' and never see the
## closing quote -- hiding the multi-statement value. The quoted-region scan must
## treat the ';' as literal data. apt accepts this exact form.
printf '%s\n' \
   "DPkg::Pre-Invoke \"/usr/bin/a${sc} /usr/bin/b\"${sc}" \
   > "${apt_repo}/etc/apt/apt.conf.d/12bad-semi-bareval"
## No SPACE between the keyword and its value: apt runs 'Pre-Invoke{"..."}' and
## 'Pre-Invoke"..."' identically to the spaced form, but the keyword regex used to
## CONSUME that first '{'/'"' as its trailing boundary, so the value scan began one
## char late and truncated at the first embedded ';'. The brace form hides a whole
## second command; the quote form hides the multi-statement inside one value.
printf '%s\n' \
   "DPkg::Pre-Invoke{\"true\"${sc} \"/usr/bin/a${sc} /usr/bin/b\"}${sc}" \
   > "${apt_repo}/etc/apt/apt.conf.d/13bad-nospace-brace"
## apt '::' list-append and an UNQUOTED value are both real hook forms apt runs;
## parsing via apt_pkg catches them where a quoted-only scanner did not.
printf '%s\n' \
   "DPkg::Pre-Install-Pkgs:: \"echo a${sc} echo b\"${sc}" \
   > "${apt_repo}/etc/apt/apt.conf.d/23bad-list-append"
printf '%s\n' \
   "DPkg::Pre-Invoke {echo|rm${sc}}${sc}" \
   > "${apt_repo}/etc/apt/apt.conf.d/24bad-unquoted"
## Post-Invoke-Success is an executed hook too ('-' is part of the name).
printf '%s\n' \
   "APT::Update::Post-Invoke-Success {\"echo a${sc} echo b\"}${sc}" \
   > "${apt_repo}/etc/apt/apt.conf.d/25bad-invoke-success"
## An '#include' in an UNTRUSTED apt.conf must be NEUTERED (apt_pkg would follow
## it against the host: /dev/zero pegs a CPU, a fifo hangs, a dir reads host
## config). The real hook below must still be flagged, and the gate must not hang.
printf '%s\n' \
   "#include \"/dev/zero\"" \
   "DPkg::Pre-Invoke {\"echo a${sc} echo b\"}${sc}" \
   > "${apt_repo}/etc/apt/apt.conf.d/26bad-include-neutered"
## The neuter must be COMMENT-blind too: a '//' comment holding an unmatched '\"'
## precedes a '#include \"/dev/zero\"'. A quote-AWARE neuter would let the comment
## quote flip its in-quote state and leave this '#include' LIVE -> apt follows
## /dev/zero and the gate HANGS. The unconditional neuter has no such hole; the
## real hook below must still be flagged (and the CPU-time bound below proves no hang).
printf '%s\n' \
   "// note with an unmatched \" quote" \
   "#include \"/dev/zero\"" \
   "DPkg::Pre-Invoke {\"echo x${sc} echo y\"}${sc}" \
   > "${apt_repo}/etc/apt/apt.conf.d/27bad-include-after-comment"
## A trailing INLINE '//' comment (apt honours it from any column, not just a
## whole-line comment) carrying a '}' desyncs the brace-depth scan: the ';' after
## the benign entry is then read as the directive terminator, hiding the later
## multi-statement entry. Stripping inline comments first must keep R-194 seeing it.
printf '%s\n' \
   'APT::Update::Pre-Invoke {' \
   "\"echo one\"${sc} // stray brace } in a comment" \
   "\"benign\"${sc}" \
   "\"echo two${sc} echo three\"${sc}" \
   "}${sc}" \
   > "${apt_repo}/etc/apt/apt.conf.d/15bad-inline-comment"
## apt.conf option names are case-INSENSITIVE, so a lower/mixed-case hook runs
## its multi-statement value just the same; a case-sensitive match missed it.
printf '%s\n' \
   "dpkg::pre-invoke {\"echo one${sc} echo two\"}${sc}" \
   > "${apt_repo}/etc/apt/apt.conf.d/16bad-lowercase"
## apt CONCATENATES adjacent double-quoted spans (C-string style) into one value,
## so a multi-statement command split across two touching "..." spans is one sh -c
## command; checking each span independently missed it.
printf '%s\n' \
   "DPkg::Pre-Invoke {\"echo a${sc}\"\"echo b\"}${sc}" \
   > "${apt_repo}/etc/apt/apt.conf.d/17bad-concat"
## A SUBSHELL/brace-group holding multiple statements is multi-statement embedded logic
## that belongs in a script; wrapping the payload in '( ... )' must NOT hide it from
## R-194. (ai-review claude.)
printf '%s\n' \
   "DPkg::Post-Invoke {\"(cd /s${sc} ./p.sh${sc} systemctl restart a)\"}${sc}" \
   > "${apt_repo}/etc/apt/apt.conf.d/18bad-subshell"
## A COMMAND SUBSTITUTION '$( ... )' shares the same multi-statement Stmts shape and must
## not hide the payload either (backtick and process-substitution '<(...)' likewise).
## (ai-review grok.)
printf '%s\n' \
   "DPkg::Post-Invoke {\"\$(cd /s${sc} ./p.sh${sc} systemctl restart a)\"}${sc}" \
   > "${apt_repo}/etc/apt/apt.conf.d/19bad-cmdsubst"
## '#clear'/'#include' are apt DIRECTIVES, not comments -- apt keeps parsing the
## rest of the line, so a hook after a '#clear' must still be seen.
printf '%s\n' \
   "DPkg::Pre-Invoke {\"true\"}${sc} #clear APT::Foo${sc} DPkg::Post-Invoke {\"echo a${sc} echo b\"}${sc}" \
   > "${apt_repo}/etc/apt/apt.conf.d/19bad-hash-directive"
## '|| true' error-suppression and a single command are glue, not a program.
printf '%s\n' \
   'DPkg::Pre-Install-Pkgs {"/usr/sbin/dpkg-preconfigure --apt || true"};' \
   > "${apt_repo}/etc/apt/apt.conf.d/20good-ortrue"
## A non-hook setting whose quoted value is a path must never be scanned.
printf '%s\n' \
   'Dir::Cache "/var/cache/apt";' \
   > "${apt_repo}/etc/apt/apt.conf.d/30good-setting"
## A '#' comment (line-leading OR inline) is NOT installed by apt, so a hook it
## comments out must be SPARED -- '#' is a comment except a '#include'/'#clear'
## directive. Guards against the fail-closed over-blocking a commented-out hook.
printf '%s\n' \
   "# DPkg::Pre-Invoke {\"echo a${sc} echo b\"}${sc}" \
   > "${apt_repo}/etc/apt/apt.conf.d/31good-hash-comment"
printf '%s\n' \
   "DPkg::Post-Invoke {\"/usr/bin/a\"}${sc} # inline note" \
   > "${apt_repo}/etc/apt/apt.conf.d/32good-inline-hash"
printf '%s\n' \
   '// style-ok: allow-embedded-script' \
   "DPkg::Post-Invoke {\"a${sc} b\"}${sc}" \
   > "${apt_repo}/etc/apt/apt.conf.d/40waived"
## A '|' that is DATA inside a quoted grep pattern, plus '|| true' glue, is a
## single command -- the defang must keep R-194 from over-blocking it.
printf '%s\n' \
   "DPkg::Post-Invoke {\"grep -E 'foo|bar' /etc/x || true\"}${sc}" \
   > "${apt_repo}/etc/apt/apt.conf.d/50good-quoted-pipe"
## A non-hook setting whose quoted VALUE merely mentions a hook keyword (and a
## ';') must not be read as a hook -- the directive detect defangs the line first,
## so the keyword inside the value does not count.
printf '%s\n' \
   "Acquire::http::User-Agent \"mentions Post-Invoke and a${sc} b\"${sc}" \
   > "${apt_repo}/etc/apt/apt.conf.d/60good-keyword-in-value"
git -C "${apt_repo}" add --all
git -C "${apt_repo}" commit --quiet --no-verify --message apt
## Anti-hang guard for the '#include "/dev/zero"' neuter regression: a LIVE
## include pegs a CPU (comment above), so bound CPU TIME, not wall-clock. A
## '/dev/zero' spin accrues CPU fast and SIGXCPU-kills at the limit; a run merely
## CPU-STARVED under this suite's nproc-parallel pool accrues little CPU and is
## NEVER killed. CPU time (unlike wall-clock) does not inflate under contention,
## so this cannot false-fail "no final verdict" when the box is loaded. 300s is
## ~35x a real '--check --range' run (~8.5 CPU-s), so only an unbounded spin reaches it.
# shellcheck disable=SC2015  # guarded capture: trailing || true is the intended fallthrough
apt_out="$( ulimit -t 300; cd -- "${apt_repo}" && "${GATE}" --check --range "${apt_base}" 2>&1 || true )"
## Scope to the R-194 FAILURE text: the 'R-194 skipped: ... waiver' note names
## the waived file, which a bare rule-id match would misread as a violation.
apt_hits="$( printf '%s\n' "${apt_out}" \
   | grep --fixed-strings -- 'R-194 apt hook embeds' || true )"
## Liveness: the gate run above (`|| true`) could crash or be SIGXCPU-killed (a
## neuter regression pegging a CPU), leaving apt_out empty -- which would make
## every ABSENCE ('good' fixture) assertion below PASS spuriously. Require the
## gate's final verdict first.
if ! grep --quiet --extended-regexp \
   'all static checks passed|[0-9]+ check\(s\) failed' <<< "${apt_out}"; then
   printf '%s\n' 'FAIL: R-194 apt gate run produced no final verdict (crashed or killed)' >&2
   failures=$((failures + 1))
fi
if grep --quiet --fixed-strings -- '10bad-semi' <<< "${apt_hits}"; then
   printf '%s\n' 'PASS: R-194 flags a ";"-separated apt hook command'
else
   printf '%s\n' 'FAIL: R-194 did not flag a ";"-separated apt hook command' >&2
   failures=$((failures + 1))
fi
if grep --quiet --fixed-strings -- '11bad-pipe' <<< "${apt_hits}"; then
   printf '%s\n' 'PASS: R-194 flags a piped apt hook command'
else
   printf '%s\n' 'FAIL: R-194 did not flag a piped apt hook command' >&2
   failures=$((failures + 1))
fi
if grep --quiet --fixed-strings -- '12bad-semi-bareval' <<< "${apt_hits}"; then
   printf '%s\n' 'PASS: R-194 flags a ";"-separated bare-quoted (brace-less) apt hook command'
else
   printf '%s\n' 'FAIL: R-194 did not flag a ";"-separated bare-quoted apt hook command' >&2
   failures=$((failures + 1))
fi
if grep --quiet --fixed-strings -- '13bad-nospace-brace' <<< "${apt_hits}"; then
   printf '%s\n' 'PASS: R-194 flags a no-space brace apt hook (keyword glued to value)'
else
   printf '%s\n' 'FAIL: R-194 did not flag a no-space brace apt hook' >&2
   failures=$((failures + 1))
fi
if grep --quiet --fixed-strings -- '23bad-list-append' <<< "${apt_hits}"; then
   printf '%s\n' 'PASS: R-194 flags a "::" list-append multi-statement hook'
else
   printf '%s\n' 'FAIL: R-194 did not flag a "::" list-append hook' >&2
   failures=$((failures + 1))
fi
if grep --quiet --fixed-strings -- '24bad-unquoted' <<< "${apt_hits}"; then
   printf '%s\n' 'PASS: R-194 flags an UNQUOTED apt hook value (a pipe)'
else
   printf '%s\n' 'FAIL: R-194 did not flag an unquoted apt hook value' >&2
   failures=$((failures + 1))
fi
if grep --quiet --fixed-strings -- '25bad-invoke-success' <<< "${apt_hits}"; then
   printf '%s\n' 'PASS: R-194 flags a Post-Invoke-Success multi-statement hook'
else
   printf '%s\n' 'FAIL: R-194 did not flag a Post-Invoke-Success hook' >&2
   failures=$((failures + 1))
fi
if grep --quiet --fixed-strings -- '26bad-include-neutered' <<< "${apt_hits}"; then
   printf '%s\n' 'PASS: R-194 flags the hook and neuters a malicious "#include"'
else
   printf '%s\n' 'FAIL: R-194 missed a hook beside a neutered "#include"' >&2
   failures=$((failures + 1))
fi
if grep --quiet --fixed-strings -- '27bad-include-after-comment' <<< "${apt_hits}"; then
   printf '%s\n' 'PASS: R-194 neuters a "#include" after a comment holding an unmatched quote (no hang)'
else
   printf '%s\n' 'FAIL: R-194 missed the hook, or the gate hung, on a "#include" after a comment' >&2
   failures=$((failures + 1))
fi
if grep --quiet --fixed-strings -- '15bad-inline-comment' <<< "${apt_hits}"; then
   printf '%s\n' 'PASS: R-194 flags a hook hidden behind an inline-comment brace desync'
else
   printf '%s\n' 'FAIL: R-194 did not flag a hook behind an inline-comment brace desync' >&2
   failures=$((failures + 1))
fi
if grep --quiet --fixed-strings -- '16bad-lowercase' <<< "${apt_hits}"; then
   printf '%s\n' 'PASS: R-194 flags a non-canonical-case (lowercase) apt hook'
else
   printf '%s\n' 'FAIL: R-194 did not flag a lowercase apt hook' >&2
   failures=$((failures + 1))
fi
if grep --quiet --fixed-strings -- '17bad-concat' <<< "${apt_hits}"; then
   printf '%s\n' 'PASS: R-194 flags a value split across adjacent concatenated spans'
else
   printf '%s\n' 'FAIL: R-194 did not flag an adjacent-concatenated split value' >&2
   failures=$((failures + 1))
fi
if grep --quiet --fixed-strings -- '18bad-subshell' <<< "${apt_hits}"; then
   printf '%s\n' 'PASS: R-194 flags a subshell hiding a multi-statement payload'
else
   printf '%s\n' 'FAIL: R-194 did not flag a subshell-wrapped multi-statement payload' >&2
   failures=$((failures + 1))
fi
if grep --quiet --fixed-strings -- '19bad-cmdsubst' <<< "${apt_hits}"; then
   printf '%s\n' 'PASS: R-194 flags a command substitution hiding a multi-statement payload'
else
   printf '%s\n' 'FAIL: R-194 did not flag a $()-wrapped multi-statement payload' >&2
   failures=$((failures + 1))
fi
if grep --quiet --fixed-strings -- '19bad-hash-directive' <<< "${apt_hits}"; then
   printf '%s\n' 'PASS: R-194 flags a hook after a "#clear" apt directive'
else
   printf '%s\n' 'FAIL: R-194 did not flag a hook after a "#clear" directive' >&2
   failures=$((failures + 1))
fi
if grep --quiet --fixed-strings -- '20good-ortrue' <<< "${apt_hits}"; then
   printf '%s\n' 'FAIL: R-194 flagged a "|| true" glue apt hook' >&2
   failures=$((failures + 1))
else
   printf '%s\n' 'PASS: R-194 spares a "|| true" glue apt hook'
fi
if grep --quiet --fixed-strings -- '30good-setting' <<< "${apt_hits}"; then
   printf '%s\n' 'FAIL: R-194 scanned a non-hook apt setting value' >&2
   failures=$((failures + 1))
else
   printf '%s\n' 'PASS: R-194 spares a non-hook apt setting'
fi
if grep --quiet --fixed-strings -- '31good-hash-comment' <<< "${apt_hits}"; then
   printf '%s\n' 'FAIL: R-194 flagged a "#"-commented-out apt hook' >&2
   failures=$((failures + 1))
else
   printf '%s\n' 'PASS: R-194 spares a "#"-commented-out apt hook'
fi
if grep --quiet --fixed-strings -- '32good-inline-hash' <<< "${apt_hits}"; then
   printf '%s\n' 'FAIL: R-194 flagged a hook with a trailing "#" inline comment' >&2
   failures=$((failures + 1))
else
   printf '%s\n' 'PASS: R-194 spares a hook with a trailing "#" inline comment'
fi
if grep --quiet --fixed-strings -- '40waived' <<< "${apt_hits}"; then
   printf '%s\n' 'FAIL: R-194 ignored its allow-embedded-script waiver' >&2
   failures=$((failures + 1))
else
   printf '%s\n' 'PASS: R-194 honours the allow-embedded-script waiver'
fi
if grep --quiet --fixed-strings -- '50good-quoted-pipe' <<< "${apt_hits}"; then
   printf '%s\n' 'FAIL: R-194 over-blocked a "|" inside a quoted grep pattern' >&2
   failures=$((failures + 1))
else
   printf '%s\n' 'PASS: R-194 defangs a "|" inside a quoted value'
fi
if grep --quiet --fixed-strings -- '60good-keyword-in-value' <<< "${apt_hits}"; then
   printf '%s\n' 'FAIL: R-194 read a non-hook setting as a hook (keyword inside a value)' >&2
   failures=$((failures + 1))
else
   printf '%s\n' 'PASS: R-194 defangs the line before matching the hook directive'
fi

## R-195: a cron entry must not embed a multi-statement command. A ';'-separated
## or piped command is FLAGGED; the stock-Debian 'cd / && run-parts' and 'test
## -x X || ( ... )' glue, an env assignment, and a single command are SPARED; the
## file-wide waiver exempts the file. Fixtures live under 'cron.d/' because R-195
## scopes to that path.
cron_repo="$(mktemp --directory --tmpdir="${tmp_root}" cron.XXXXXX)"
git -C "${cron_repo}" init --quiet
git -C "${cron_repo}" config user.email 'ci-test@example.com'
git -C "${cron_repo}" config user.name 'ci-test'
git -C "${cron_repo}" commit --quiet --no-verify --allow-empty --message base
cron_base="$(git -C "${cron_repo}" rev-parse HEAD)"
mkdir -p -- "${cron_repo}/etc/cron.d"
printf '%s\n' \
   "*/5 * * * * root /usr/bin/a${sc} /usr/bin/b" \
   > "${cron_repo}/etc/cron.d/bad-semi"
printf '%s\n' \
   '0 3 * * * root /usr/bin/a | /usr/bin/b' \
   > "${cron_repo}/etc/cron.d/bad-pipe"
## The stock '/etc/crontab' idiom: cron has no native cwd / conditional-run
## directive, so '&&' and '|| ( ... )' glue must be tolerated.
printf '%s\n' \
   '17 * * * * root cd / && run-parts --report /etc/cron.hourly' \
   > "${cron_repo}/etc/cron.d/good-amp"
printf '%s\n' \
   '25 6 * * * root test -x /usr/sbin/anacron || ( cd / && run-parts /etc/cron.daily )' \
   > "${cron_repo}/etc/cron.d/good-ortest"
## Env assignments, a comment, and a single-command entry are not programs.
printf '%s\n' \
   'MAILTO=""' \
   'PATH=/usr/local/bin:/usr/bin:/bin' \
   '# scheduled cleanup' \
   '@daily root /usr/local/bin/clean' \
   > "${cron_repo}/etc/cron.d/good-env"
## Single commands whose ';' / '|' is DATA, not a separator: an escaped 'find
## -exec ... \;' terminator and a '|' inside a quoted awk pattern. The defang
## must keep R-195 from over-blocking these ordinary idioms.
## '${tmpp}' (=/tmp) and '${del}' (=rm) are assembled at run time so the literal
## '/tmp' / 'rm' the gate flags (R-170 / R-120) never appears in THIS file.
printf '%s\n' \
   "0 3 * * * root find ${tmpp} -type f -mtime +7 -exec ${del} -- {} \\;" \
   > "${cron_repo}/etc/cron.d/good-find-exec"
printf '%s\n' \
   "0 4 * * * root awk '/foo|bar/{print}' /var/log/x" \
   > "${cron_repo}/etc/cron.d/good-awk-pipe"
## A cron command's first UNESCAPED '%' ends the command -- the rest is stdin, so
## a ';' after it is message DATA, not a shell separator.
printf '%s\n' \
   "0 5 * * * root mail user%body${sc} more text" \
   > "${cron_repo}/etc/cron.d/good-percent"
## A whitespace-introduced '#' begins a shell comment in the command; a ';' inside
## that comment is not executable.
printf '%s\n' \
   "0 6 * * * root /usr/bin/job # note${sc} monitored elsewhere" \
   > "${cron_repo}/etc/cron.d/good-hash"
git -C "${cron_repo}" add --all
git -C "${cron_repo}" commit --quiet --no-verify --message cron
# shellcheck disable=SC2015  # guarded capture: trailing || true is the intended fallthrough
cron_out="$( cd -- "${cron_repo}" && "${GATE}" --check --range "${cron_base}" 2>&1 || true )"
cron_hits="$( printf '%s\n' "${cron_out}" \
   | grep --fixed-strings -- 'R-195 cron entry embeds' || true )"
## Liveness: the gate run above (`|| true`) could crash or be timeout-killed, leaving
## cron_out empty and every ABSENCE ('good' fixture) assertion below a spurious PASS.
if ! grep --quiet --extended-regexp \
   'all static checks passed|[0-9]+ check\(s\) failed' <<< "${cron_out}"; then
   printf '%s\n' 'FAIL: R-195 cron gate run produced no final verdict (crashed or killed)' >&2
   failures=$((failures + 1))
fi
if grep --quiet --fixed-strings -- 'bad-semi' <<< "${cron_hits}"; then
   printf '%s\n' 'PASS: R-195 flags a ";"-separated cron command'
else
   printf '%s\n' 'FAIL: R-195 did not flag a ";"-separated cron command' >&2
   failures=$((failures + 1))
fi
if grep --quiet --fixed-strings -- 'bad-pipe' <<< "${cron_hits}"; then
   printf '%s\n' 'PASS: R-195 flags a piped cron command'
else
   printf '%s\n' 'FAIL: R-195 did not flag a piped cron command' >&2
   failures=$((failures + 1))
fi
if grep --quiet --fixed-strings -- 'good-amp' <<< "${cron_hits}"; then
   printf '%s\n' 'FAIL: R-195 flagged the stock "cd / && run-parts" glue' >&2
   failures=$((failures + 1))
else
   printf '%s\n' 'PASS: R-195 spares the stock "cd / && run-parts" glue'
fi
if grep --quiet --fixed-strings -- 'good-ortest' <<< "${cron_hits}"; then
   printf '%s\n' 'FAIL: R-195 flagged the stock "test || ( ... )" glue' >&2
   failures=$((failures + 1))
else
   printf '%s\n' 'PASS: R-195 spares the stock "test || ( ... )" glue'
fi
if grep --quiet --fixed-strings -- 'good-find-exec' <<< "${cron_hits}"; then
   printf '%s\n' 'FAIL: R-195 over-blocked an escaped "find -exec ... \;" terminator' >&2
   failures=$((failures + 1))
else
   printf '%s\n' 'PASS: R-195 defangs an escaped "\;" find terminator'
fi
if grep --quiet --fixed-strings -- 'good-awk-pipe' <<< "${cron_hits}"; then
   printf '%s\n' 'FAIL: R-195 over-blocked a "|" inside a quoted awk pattern' >&2
   failures=$((failures + 1))
else
   printf '%s\n' 'PASS: R-195 defangs a "|" inside a quoted pattern'
fi
if grep --quiet --fixed-strings -- 'good-percent' <<< "${cron_hits}"; then
   printf '%s\n' 'FAIL: R-195 over-blocked a ";" after a cron "%" (stdin body)' >&2
   failures=$((failures + 1))
else
   printf '%s\n' 'PASS: R-195 scans only the command before a cron "%"'
fi
if grep --quiet --fixed-strings -- 'good-hash' <<< "${cron_hits}"; then
   printf '%s\n' 'FAIL: R-195 over-blocked a ";" inside a "#" shell comment' >&2
   failures=$((failures + 1))
else
   printf '%s\n' 'PASS: R-195 strips a trailing "#" comment before the test'
fi
if grep --quiet --fixed-strings -- 'good-env' <<< "${cron_hits}"; then
   printf '%s\n' 'FAIL: R-195 flagged an env assignment / single-command entry' >&2
   failures=$((failures + 1))
else
   printf '%s\n' 'PASS: R-195 spares env assignments and a single-command entry'
fi

## R-100: a workflow 'run: |' block of more than 5 shell STATEMENTS is FLAGGED
## (the six 'step_*' commands below); a single-line 'run: ./ci/x.sh' and a
## short (<=5-statement) block are SPARED; the file-wide waiver exempts the
## workflow. The fixtures live under '.github/workflows/' because R-100 scopes
## to that path.
wf_repo="$(mktemp --directory --tmpdir="${tmp_root}" workflow.XXXXXX)"
git -C "${wf_repo}" init --quiet
git -C "${wf_repo}" config user.email 'ci-test@example.com'
git -C "${wf_repo}" config user.name 'ci-test'
git -C "${wf_repo}" commit --quiet --no-verify --allow-empty --message base
wf_base="$(git -C "${wf_repo}" rev-parse HEAD)"
mkdir -p -- "${wf_repo}/.github/workflows"
printf '%s\n' \
   'jobs:' \
   '  build:' \
   '    steps:' \
   '      - run: |' \
   '          step_one' \
   '          step_two' \
   '          step_three' \
   '          step_four' \
   '          step_five' \
   '          step_six' \
   > "${wf_repo}/.github/workflows/bad.yml"
## A quoted mapping key ('"run": |') is parsed identically by GitHub to the
## unquoted spelling and must be flagged the same when its block is long.
printf '%s\n' \
   'jobs:' \
   '  build:' \
   '    steps:' \
   '      - "run": |' \
   '          step_one' \
   '          step_two' \
   '          step_three' \
   '          step_four' \
   '          step_five' \
   '          step_six' \
   > "${wf_repo}/.github/workflows/quoted-run.yml"
## 'run : |' (whitespace before the colon) -- YAML parses the key as 'run', so
## GitHub runs it as an inline shell; a long block must be flagged the same.
printf '%s\n' \
   'jobs:' \
   '  build:' \
   '    steps:' \
   '      - run : |' \
   '          step_one' \
   '          step_two' \
   '          step_three' \
   '          step_four' \
   '          step_five' \
   '          step_six' \
   > "${wf_repo}/.github/workflows/spaced-run.yml"
printf '%s\n' \
   'jobs:' \
   '  build:' \
   '    steps:' \
   '      - run: ./ci/x.sh' \
   '      - run: |' \
   '          step_one' \
   '          step_two' \
   '          step_three' \
   > "${wf_repo}/.github/workflows/good.yml"
printf '%s\n' \
   '# style-ok: allow-inline-shell' \
   'jobs:' \
   '  build:' \
   '    steps:' \
   '      - run: |' \
   '          step_one' \
   '          step_two' \
   '          step_three' \
   '          step_four' \
   '          step_five' \
   '          step_six' \
   > "${wf_repo}/.github/workflows/waived.yml"
git -C "${wf_repo}" add --all
git -C "${wf_repo}" commit --quiet --no-verify --message workflow
# shellcheck disable=SC2015  # guarded capture: trailing || true is the intended fallthrough
wf_out="$( cd -- "${wf_repo}" && "${GATE}" --check --range "${wf_base}" 2>&1 || true )"
## Scope to the R-100 FAILURE text, past the 'R-100 skipped: ... waiver' note.
wf_hits="$( printf '%s\n' "${wf_out}" \
   | grep --fixed-strings -- 'R-100 workflow embeds' || true )"
## Liveness: a crashed/killed gate leaves wf_out empty -> the ABSENCE assertions below
## PASS spuriously. Require the terminal verdict before trusting them.
if ! grep --quiet --extended-regexp \
   'all static checks passed|[0-9]+ check\(s\) failed' <<< "${wf_out}"; then
   printf '%s\n' 'FAIL: R-100 workflow gate run produced no final verdict (crashed or killed)' >&2
   failures=$((failures + 1))
fi
if grep --quiet --fixed-strings -- 'bad.yml' <<< "${wf_hits}"; then
   printf '%s\n' 'PASS: R-100 flags a long inline run block'
else
   printf '%s\n' 'FAIL: R-100 did not flag a long inline run block' >&2
   failures=$((failures + 1))
fi
if grep --quiet --fixed-strings -- 'quoted-run.yml' <<< "${wf_hits}"; then
   printf '%s\n' 'PASS: R-100 flags a long inline block behind a quoted "run:" key'
else
   printf '%s\n' 'FAIL: R-100 did not flag a quoted "run:" inline block' >&2
   failures=$((failures + 1))
fi
if grep --quiet --fixed-strings -- 'spaced-run.yml' <<< "${wf_hits}"; then
   printf '%s\n' 'PASS: R-100 flags a long inline block behind a whitespace-before-colon run key'
else
   printf '%s\n' 'FAIL: R-100 did not flag a "run :" (space before colon) inline block' >&2
   failures=$((failures + 1))
fi
if grep --quiet --fixed-strings -- 'good.yml' <<< "${wf_hits}"; then
   printf '%s\n' 'FAIL: R-100 flagged a single-line run and a short block' >&2
   failures=$((failures + 1))
else
   printf '%s\n' 'PASS: R-100 spares a single-line run and a short block'
fi
if grep --quiet --fixed-strings -- 'waived.yml' <<< "${wf_hits}"; then
   printf '%s\n' 'FAIL: R-100 ignored its allow-inline-shell waiver' >&2
   failures=$((failures + 1))
else
   printf '%s\n' 'PASS: R-100 honours the allow-inline-shell waiver'
fi

## ---- R-001 file-based allowlist (.gitattributes binary) ----
## A file DECLARED binary in .gitattributes is data, not text: R-001 (ASCII) and the
## pre-commit-hooks text fixers skip it, exactly as they skip a PNG. It is the clean
## opt-out for a raw byte-stream payload / fixture that cannot carry a '## style-ok'
## comment (the output-lies terminal-attack demo rides on it). The CANARY is the
## un-attributed case: the SAME bytes must still be flagged, so the allowlist is a real
## exemption, not the rule quietly not firing.
gate_output_data() {  ## $1=.gitattributes line (empty for none) -> gate output over base..HEAD
   local attr repo base
   attr="$1"
   repo="$(mktemp --directory --tmpdir="${tmp_root}" repo.XXXXXX)"
   git -C "${repo}" init --quiet
   git -C "${repo}" config user.email 'ci-test@example.com'
   git -C "${repo}" config user.name 'ci-test'
   git -C "${repo}" commit --quiet --no-verify --allow-empty --message base
   base="$(git -C "${repo}" rev-parse HEAD)"
   ## A raw byte stream's shape: a non-ASCII byte (0xC3 0xA9), a CR, and no final
   ## newline -- each an independent R-001 / line-ending / end-of-file violation. Built
   ## with ANSI-C octal escapes, so no literal non-ASCII lives in THIS tracked file.
   printf '%s' $'blob header\rcaf\303\251 body no-newline' > "${repo}/blob.dat"
   if [ -n "${attr}" ]; then
      printf '%s\n' "${attr}" > "${repo}/.gitattributes"
      git -C "${repo}" add .gitattributes
   fi
   git -C "${repo}" add blob.dat
   git -C "${repo}" commit --quiet --no-verify --message blob
   (
      cd -- "${repo}" || exit 1
      "${GATE}" --check --range "${base}"
   ) 2>&1 || true
}

data_unattributed="$(gate_output_data '')"
if grep --quiet --fixed-strings -- 'R-001 non-ASCII' <<< "${data_unattributed}"; then
   printf '%s\n' 'PASS: R-001 flags a non-ASCII data file with no .gitattributes entry (canary)'
else
   printf '%s\n' 'FAIL: R-001 did not flag a non-ASCII data file without the binary attribute' >&2
   failures=$((failures + 1))
fi

data_allowlisted="$(gate_output_data 'blob.dat binary')"
assert_gate_tag_absent "R-001 spares a .gitattributes binary data file" \
   'R-001 non-ASCII' "${data_allowlisted}"
## The allowlist must clear the WHOLE text-content tier (ASCII + line endings + EOF via
## is_text_file), so the allowlisted commit reaches a clean verdict, not just a
## missing R-001 line.
if grep --quiet --fixed-strings -- 'all static checks passed' <<< "${data_allowlisted}"; then
   printf '%s\n' 'PASS: a .gitattributes binary data file passes the whole static gate'
else
   printf '%s\n' 'FAIL: a .gitattributes binary data file did not reach a clean gate verdict' >&2
   failures=$((failures + 1))
fi

## ---- vendored/generated allowlist (.gitattributes linguist-vendored / -generated) ----
## Third-party / generated code kept VERBATIM (a byte-pinned vendored lib with its own
## drift guard) is exempt from the whole STYLE + FORMAT tier -- R-001 (engine) AND
## end-of-file-fixer / trailing-whitespace (pre-commit-hooks) -- exactly as a `binary` file
## is, so a whole vendored tree needs ONE glob line and any future file under it needs
## nothing (the safe path is the default). Reuses GitHub's own vendored/generated
## vocabulary. CRITICAL and tested below: the exemption is SCOPED to style -- the secret
## scanners still run over a vendored file, so a key in it is still caught. The CANARY is
## the un-attributed case: the SAME bytes must still be flagged.
gate_output_vendored() {  ## $1=.gitattributes line (empty for none); $2=printf payload
   local attr payload repo base
   attr="$1"
   payload="$2"
   repo="$(mktemp --directory --tmpdir="${tmp_root}" repo.XXXXXX)"
   git -C "${repo}" init --quiet
   git -C "${repo}" config user.email 'ci-test@example.com'
   git -C "${repo}" config user.name 'ci-test'
   git -C "${repo}" commit --quiet --no-verify --allow-empty --message base
   base="$(git -C "${repo}" rev-parse HEAD)"
   mkdir -p "${repo}/assets/libs/vendor"
   ## '%s' + the payload as the ARGUMENT (R-030): the payload is pre-decoded data
   ## (built with $'...'), never a format string, so a leading '-' or a '%' in it
   ## is literal.
   printf '%s' "${payload}" > "${repo}/assets/libs/vendor/lib.min.js"
   if [ -n "${attr}" ]; then
      printf '%s\n' "${attr}" > "${repo}/.gitattributes"
      git -C "${repo}" add .gitattributes
   fi
   git -C "${repo}" add assets
   git -C "${repo}" commit --quiet --no-verify --message blob
   (
      cd -- "${repo}" || exit 1
      "${GATE}" --check --range "${base}"
   ) 2>&1 || true
}

## A non-ASCII byte (0xC3 0xA9 -> R-001) AND no final newline (end-of-file-fixer) in one
## file -- the engine and the pre-commit-hooks fronts at once. $'...' decodes the octal
## escape at run time, so THIS tracked file stays ASCII.
vendored_payload=$'var caf\303\251=1;no-newline'

vendored_unattributed="$(gate_output_vendored '' "${vendored_payload}")"
if grep --quiet --fixed-strings -- 'R-001 non-ASCII' <<< "${vendored_unattributed}" \
      && grep --quiet --fixed-strings -- 'end-of-file-fixer' <<< "${vendored_unattributed}"; then
   printf '%s\n' 'PASS: an un-attributed vendored-path file is flagged on both fronts (canary)'
else
   printf '%s\n' 'FAIL: an un-attributed vendored-path file was not flagged on both fronts' >&2
   failures=$((failures + 1))
fi

vendored_marked="$(gate_output_vendored 'assets/libs/** linguist-vendored' "${vendored_payload}")"
assert_gate_tag_absent 'linguist-vendored spares R-001' \
   'R-001 non-ASCII' "${vendored_marked}"
assert_gate_tag_absent 'linguist-vendored spares end-of-file-fixer' \
   'end-of-file-fixer' "${vendored_marked}"
if grep --quiet --fixed-strings -- 'all static checks passed' <<< "${vendored_marked}"; then
   printf '%s\n' 'PASS: a linguist-vendored tree reaches a clean gate verdict'
else
   printf '%s\n' 'FAIL: a linguist-vendored tree did not reach a clean gate verdict' >&2
   failures=$((failures + 1))
fi

generated_marked="$(gate_output_vendored 'assets/libs/** linguist-generated' "${vendored_payload}")"
if grep --quiet --fixed-strings -- 'all static checks passed' <<< "${generated_marked}"; then
   printf '%s\n' 'PASS: linguist-generated is honored identically to linguist-vendored'
else
   printf '%s\n' 'FAIL: linguist-generated did not exempt the style tier' >&2
   failures=$((failures + 1))
fi

## An explicit '=false' re-includes (Linguist's own override): the SAME bytes flag again,
## so the exemption keys on the attribute VALUE, not merely its presence.
vendored_false="$(gate_output_vendored \
   'assets/libs/** linguist-vendored=false' "${vendored_payload}")"
if grep --quiet --fixed-strings -- 'R-001 non-ASCII' <<< "${vendored_false}"; then
   printf '%s\n' 'PASS: linguist-vendored=false re-includes the file (override honored)'
else
   printf '%s\n' 'FAIL: linguist-vendored=false did not re-include the file' >&2
   failures=$((failures + 1))
fi

## SECURITY: the style exemption must NOT silence the secret scanners. detect-private-key
## runs over EVERY regular file, vendored or not, so a key in a vendored lib is still
## caught. The PEM marker is assembled from fragments so THIS tracked file carries no key
## literal that the gate (or our own pre-commit) would itself flag.
vendored_rsa='RSA '
vendored_key_payload="-----BEGIN ${vendored_rsa}PRIVATE KEY-----"$'\n'"MIIfixture"$'\n'"-----END ${vendored_rsa}PRIVATE KEY-----"$'\n'
vendored_key="$(gate_output_vendored \
   'assets/libs/** linguist-vendored' "${vendored_key_payload}")"
if grep --quiet --fixed-strings -- 'detect-private-key' <<< "${vendored_key}"; then
   printf '%s\n' 'PASS: a vendored file is still secret-scanned (private key caught)'
else
   printf '%s\n' 'FAIL: the vendored exemption wrongly silenced detect-private-key' >&2
   failures=$((failures + 1))
fi

## ---- R-001 content-based binary auto-detect (NUL byte, no .gitattributes) ----
## A genuine binary (an image, a compiled blob) carries a NUL byte -- git's own binary
## heuristic. is_binary auto-detects it, so R-001 and the text tier skip it with NO
## hand-written .gitattributes entry: the safe path is the default, not a thing to recall.
## CANARY: on attribute-only is_binary the SAME NUL-bearing blob, being un-attributed,
## tripped R-001 -- so this asserts a real auto-exemption, not the rule quietly not firing
## (the non-ASCII bytes below WOULD trip R-001 in a text file).
gate_output_nul_binary() {  ## -> gate output over base..HEAD for a NUL-bearing blob, no attr
   local repo base
   repo="$(mktemp --directory --tmpdir="${tmp_root}" repo.XXXXXX)"
   git -C "${repo}" init --quiet
   git -C "${repo}" config user.email 'ci-test@example.com'
   git -C "${repo}" config user.name 'ci-test'
   git -C "${repo}" commit --quiet --no-verify --allow-empty --message base
   base="$(git -C "${repo}" rev-parse HEAD)"
   ## A NUL byte (git's binary tell) plus a non-ASCII byte (0xC3 0xA9) that WOULD trip
   ## R-001 in text -- built with octal escapes so THIS tracked file stays ASCII.
   { printf '%s\0' 'img'; printf '%s' $'header\303\251 body'; } > "${repo}/image.bin"
   git -C "${repo}" add image.bin
   git -C "${repo}" commit --quiet --no-verify --message blob
   (
      cd -- "${repo}" || exit 1
      "${GATE}" --check --range "${base}"
   ) 2>&1 || true
}

nul_binary_out="$(gate_output_nul_binary)"
assert_gate_tag_absent "R-001 auto-exempts a NUL-byte binary with no .gitattributes" \
   'R-001 non-ASCII' "${nul_binary_out}"
if grep --quiet --fixed-strings -- 'all static checks passed' <<< "${nul_binary_out}"; then
   printf '%s\n' 'PASS: a NUL-byte binary passes the whole static gate with no .gitattributes'
else
   printf '%s\n' 'FAIL: a NUL-byte binary did not reach a clean gate verdict (auto-detect broken)' >&2
   failures=$((failures + 1))
fi

## ---- commit-message R-001 (check_message_ascii, push mode) ----
## The pending commit message is the one text blob that is NOT a tree file. The
## gate resolves the base..HEAD message (or, staged, the --message-file) and
## hands it to the SAME engine rule via --message-file, so message and tree share
## one non-ASCII definition. A non-ASCII message must FAIL referencing the
## '(commit message)' pseudo-path; a clean ASCII message must pass.
gate_output_msg() {  ## $1=commit subject -> gate output over base..HEAD
   local subject repo base
   subject="$1"
   repo="$(mktemp --directory --tmpdir="${tmp_root}" msg.XXXXXX)"
   git -C "${repo}" init --quiet
   git -C "${repo}" config user.email 'ci-test@example.com'
   git -C "${repo}" config user.name 'ci-test'
   git -C "${repo}" commit --quiet --no-verify --allow-empty --message base
   base="$(git -C "${repo}" rev-parse HEAD)"
   printf '%s\n' '#!/bin/bash' 'true' > "${repo}/ok.sh"
   git -C "${repo}" add ok.sh
   git -C "${repo}" commit --quiet --no-verify --message "${subject}"
   (
      cd -- "${repo}" || exit 1
      "${GATE}" --check --range "${base}"
   ) 2>&1 || true
}
## A U+00E9 (0xC3 0xA9) in the subject, assembled so THIS tracked file stays ASCII.
eacute=$'\303\251'
msg_bad_out="$(gate_output_msg "fix caf${eacute} bug")"
if grep --quiet --fixed-strings -- "R-001 non-ASCII character(s): '(commit message)" <<< "${msg_bad_out}"; then
   printf '%s\n' 'PASS: R-001 flags a non-ASCII commit message (push mode)'
else
   printf '%s\n' 'FAIL: R-001 did not flag a non-ASCII commit message' >&2
   failures=$((failures + 1))
fi
msg_ok_out="$(gate_output_msg 'fix a plain ascii bug')"
## Liveness: this is an ABSENCE assertion (a clean message must NOT be flagged), so a
## crashed/killed gate with empty msg_ok_out would PASS it spuriously.
if ! grep --quiet --extended-regexp \
   'all static checks passed|[0-9]+ check\(s\) failed' <<< "${msg_ok_out}"; then
   printf '%s\n' 'FAIL: R-001 commit-message gate run produced no final verdict (crashed or killed)' >&2
   failures=$((failures + 1))
fi
if grep --quiet --fixed-strings -- "'(commit message)" <<< "${msg_ok_out}"; then
   printf '%s\n' 'FAIL: R-001 wrongly flagged a clean ASCII commit message' >&2
   failures=$((failures + 1))
else
   printf '%s\n' 'PASS: R-001 spares a clean ASCII commit message (push mode)'
fi

## R-030/R-031: an ANSI-C $'...' format performs backslash decoding only, NO
## parameter/command expansion, so it cannot interpolate data -> must be SPARED.
## (The pre-fix scanner read the leading '$' of $'...' as an expansion.)
expect_rule "${r030fmt}" "printf \$${sq}%s\n${sq} ${dq}\${x}${dq}" "absent"

## R-220: a double-quoted CONSTANT arithmetic 'exit "$((70+7))"' runs exactly as
## 'exit 77', so an unwaived one MUST be flagged; a per-skip waiver spares it.
## (The pre-fix _const_arith_exit_value only saw a bare $(( )), never "$(( ))".)
expect_rule 'R-220' "exit ${dq}\$((70+7))${dq}" "present"
expect_rule 'R-220' "exit ${dq}\$((70+7))${dq}  ${hash}${hash} style-ok: allow-skip: intentional" "absent"
## A backslash-continued 'exit \<nl>77' carries the waiver on its END line, not
## the 'exit' keyword's line -- the waiver check must look at both, else a valid
## waiver is ignored (false positive).
expect_rule 'R-220' "exit ${bslash}${nlreal}77  ${hash}${hash} style-ok: allow-skip: optional e2e" "absent"
expect_rule 'R-220' "exit ${bslash}${nlreal}77" "present"
## A variable that ALWAYS holds the constant 77 ('SKIP=77; exit "${SKIP}"') is the
## same skip as the literal. Declined (safe): a dynamic value ('RC=$?'), a non-77
## constant, and a name a 'local'/'declare' can rebind in a function scope.
expect_rule 'R-220' "SKIP=77${nlreal}exit ${dq}\${SKIP}${dq}" "present"
expect_rule 'R-220' "SKIP=77${nlreal}exit ${dq}\${SKIP}${dq}  ${hash}${hash} style-ok: allow-skip: opt" "absent"
expect_rule 'R-220' "RC=\$?${nlreal}exit ${dq}\${RC}${dq}" "absent"
expect_rule 'R-220' "SKIP=5${nlreal}exit ${dq}\${SKIP}${dq}" "absent"
expect_rule 'R-220' "SKIP=77${nlreal}f() { local SKIP=\$?${sc} exit ${dq}\${SKIP}${dq}${sc} }${nlreal}f" "absent"

## R-212: apt resolves the option NAME case-insensitively, so a mixed-case
## '--ALLOW-DOWNGRADES' enables downgrades at runtime and MUST be flagged; a
## disabling value stays spared. (The pre-fix name match was case-sensitive.)
expect_rule 'R-212' "apt-get install --ALLOW-DOWNGRADES foo" "present"
expect_rule 'R-212' "apt-get install --Allow-Downgrades=false foo" "absent"

collect_rules
if [ "${failures}" -ne 0 ]; then
   printf '%s\n' "test_pre_push_static_style_rules: ${failures} assertion(s) FAILED." >&2
   exit 1
fi
printf '%s\n' "test_pre_push_static_style_rules: OK -- R-070, R-070 per-rule id override, R-074, R-026, R-030 format string (injection + fixed format + exemptions), R-030/R-031, R-030/R-031 printf-format waiver, R-030/R-031 composite id override, AST-aware waiver (heredoc-body / trailing-inline / Python-string not honored), R-034, R-034 per-rule id override, R-011, R-051, R-090, R-102, R-103, R-120, R-170, R-171, R-180, R-190, R-191, R-192, R-193 (shell forms + systemd/workflow config hosts), R-194, R-195, R-100, R-010, R-010 sourceable shebang, R-212, R-220, R-001 .gitattributes-binary allowlist, R-001 commit-message, trailing-whitespace, CRLF-shebang, untracked-shell-file reporting, double-quote-string-fixer-disabled and imported-package-module exemption enforced as expected."
