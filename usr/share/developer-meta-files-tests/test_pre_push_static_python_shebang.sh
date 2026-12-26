#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Functional test for the python-shebang style rule: a file whose FIRST line
## names a python interpreter must carry the hardened '#!/usr/bin/python3 -Bsu'
## (-B no bytecode, -s no user site-packages, -u unbuffered). Asserts, against
## the real shipped dist-ai-style CLI:
##   * --check FLAGS every non-hardened python shebang (env form, bare, a partial
##     flag set '-su'/'-u', a versioned name) and SPARES the canonical form;
##   * --fix REWRITES each to the canonical line and leaves the rest of the file;
##   * a NON-python shebang, a shebang-LESS module, and a file bearing the
##     '## style-ok: allow-python-shebang' waiver are all left untouched.
## Assertions key on the 'python-shebang' rule TAG, never the exit code -- a
## '#!/bin/bash' fixture exits non-zero on unrelated shell rules, so an exit-code
## check would conflate them.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

## Fail closed: a missing prerequisite is an environment defect, never a skip.
assert_prerequisite() {
   local description
   description="$1"
   shift
   if ! "$@"; then
      printf '%s\n' "FATAL: test_pre_push_static_python_shebang: ${description}" >&2
      exit 1
   fi
}

assert_prerequisite \
   'helper-scripts has.bsh is not installed (/usr/libexec/helper-scripts/has.bsh)' \
   test -r '/usr/libexec/helper-scripts/has.bsh'
# shellcheck source=../../../../helper-scripts/usr/libexec/helper-scripts/has.bsh
source /usr/libexec/helper-scripts/has.bsh

assert_prerequisite 'safe-rm not on PATH' has safe-rm

## Resolve the gate RELATIVE to this test file (usr/share/<suite>/ -> usr/bin/),
## in-tree FIRST so a developer edits and tests the same copy; fall back to the
## packaged CLI. PRE_PUSH_STATIC_BIN aims the suite at an alternate copy (e.g. a
## pre-fix canary run).
gate_test_dir="$(cd -- "$(dirname -- "$(readlink --canonicalize -- "$0")")" && pwd)"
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
STYLE="$(resolve_test_subject PRE_PUSH_STATIC_BIN dist-ai-style "${gate_test_dir}")" || exit 1

tmp_root="$(mktemp --directory)"
cleanup() {
   safe-rm --recursive --force -- "${tmp_root}"
}
trap cleanup EXIT

failures=0

## Write CONTENT to a fresh .py fixture and echo its path.
fixture() {
   local content path
   content="$1"
   path="$(mktemp --tmpdir="${tmp_root}" fixture.XXXXXX.py)"
   printf '%s' "${content}" > "${path}"
   printf '%s' "${path}"
}

## expect_flag <label> <content> <present|absent>
## Assert '--check' does / does not report the python-shebang rule for CONTENT.
expect_flag() {
   local label content want path out got
   label="$1"
   content="$2"
   want="$3"
   path="$(fixture "${content}")"
   out="$("${STYLE}" --check -- "${path}" 2>&1 || true)"
   case "${out}" in
      *python-shebang*)
         got='present'
         ;;
      *)
         got='absent'
         ;;
   esac
   if [ "${got}" != "${want}" ]; then
      printf '%s\n' \
         "FAIL [${label}]: python-shebang expected ${want}, got ${got}" >&2
      failures=$((failures + 1))
   fi
}

## expect_fix <label> <content> <expected-first-line>
## Assert '--fix' rewrites the fixture and its FIRST line equals the expectation.
expect_fix() {
   local label content want path first
   label="$1"
   content="$2"
   want="$3"
   path="$(fixture "${content}")"
   "${STYLE}" --fix -- "${path}" >/dev/null 2>&1 || true
   first="$(head --lines=1 -- "${path}")"
   if [ "${first}" != "${want}" ]; then
      printf -v want_q '%q' "${want}"
      printf -v first_q '%q' "${first}"
      printf '%s\n' \
         "FAIL [${label}]: first line after --fix expected ${want_q}, got ${first_q}" >&2
      failures=$((failures + 1))
   fi
}

canonical='#!/usr/bin/python3 -Bsu'

## --check: every non-hardened python shebang is flagged.
expect_flag 'env form flagged'       '#!/usr/bin/env python3
import os
' present
expect_flag 'bare python3 flagged'   '#!/usr/bin/python3
x = 1
' present
expect_flag 'partial -su flagged'    '#!/usr/bin/python3 -su
x = 1
' present
expect_flag 'only -u flagged'        '#!/usr/bin/python3 -u
x = 1
' present
expect_flag 'versioned flagged'      '#!/usr/bin/python3.11
x = 1
' present

## --check: the canonical line, a non-python shebang, a shebang-less module, and
## a waived file are all spared.
expect_flag 'canonical spared'       "${canonical}"'
x = 1
' absent
expect_flag 'isolated mode spared'   '#!/usr/bin/python3 -IBu
x = 1
' absent
expect_flag 'non-python spared'      '#!/bin/bash
true
' absent
expect_flag 'shebang-less spared'    'import os
x = 1
' absent
expect_flag 'waived spared'          '#!/usr/bin/python3
## style-ok: allow-python-shebang
x = 1
' absent

## --fix: each non-hardened python shebang is rewritten to the canonical line.
expect_fix 'env form fixed'          '#!/usr/bin/env python3
import os
' "${canonical}"
expect_fix 'bare fixed'              '#!/usr/bin/python3
x = 1
' "${canonical}"
expect_fix 'partial -su fixed'       '#!/usr/bin/python3 -su
x = 1
' "${canonical}"

## --fix: the untouched cases keep their first line verbatim.
expect_fix 'canonical unchanged'     "${canonical}"'
x = 1
' "${canonical}"
expect_fix 'isolated mode unchanged' '#!/usr/bin/python3 -IBu
x = 1
' '#!/usr/bin/python3 -IBu'
expect_flag 'possible isolated mode flagged' '#!/usr/bin/python3 -IuB
x = 1
' present
expect_fix 'possible isolated mode left to a human' '#!/usr/bin/python3 -IuB
x = 1
' '#!/usr/bin/python3 -IuB'
expect_fix 'other protective options left to a human' '#!/usr/bin/python3 -EPsBu
x = 1
' '#!/usr/bin/python3 -EPsBu'
expect_fix 'protective option before a module name' '#!/usr/bin/env -S python3 -I -m ipython
x = 1
' '#!/usr/bin/env -S python3 -I -m ipython'
expect_fix 'protective option before a python path' '#!/usr/bin/env -S python3 -I -X pycache_prefix=/srv/python
x = 1
' '#!/usr/bin/env -S python3 -I -X pycache_prefix=/srv/python'
expect_fix 'protective variable left to a human' '#!/usr/bin/env -S PYTHONSAFEPATH=1 python3
x = 1
' '#!/usr/bin/env -S PYTHONSAFEPATH=1 python3'
expect_fix 'bare interpreter name' '#!python3
x = 1
' '#!/usr/bin/python3 -Bsu'
expect_fix 'non-python unchanged'    '#!/bin/bash
true
' '#!/bin/bash'
expect_fix 'shebang-less unchanged'  'import os
x = 1
' 'import os'
expect_fix 'waived unchanged'        '#!/usr/bin/python3
## style-ok: allow-python-shebang
x = 1
' '#!/usr/bin/python3'

## --- regression canaries for four real bugs (found in review) ---

## Bug: a space after '#!' is POSIX-valid; missing it bypassed the -s hardening.
expect_flag 'space after #! flagged'  '#! /usr/bin/python3
print(1)
' present
expect_fix 'space after #! fixed'     '#! /usr/bin/python3
print(1)
' "${canonical}"

## Bug: 'env' with a leading option / VAR=val before python bypassed the rule.
expect_flag 'env -S VAR=val flagged'  '#!/usr/bin/env -S FOO=bar python3
x = 1
' present
expect_fix 'env -S VAR=val left to a human' '#!/usr/bin/env -S FOO=bar python3
x = 1
' '#!/usr/bin/env -S FOO=bar python3'

## Bug: an env option that takes a SEPARATE operand ('-u NAME', '-C DIR') must
## not have its operand mistaken for the command -- '-u FOO python3' still runs
## python3, so the -s hardening was silently skipped.
expect_flag 'env -S -u operand flagged' '#!/usr/bin/env -S -u FOO python3
import os
' present
expect_fix 'env -S -u operand left to a human' '#!/usr/bin/env -S -u FOO python3
import os
' '#!/usr/bin/env -S -u FOO python3'
## '-a NAME' / '--argv0 NAME' also take a separate operand -- python3 after it is
## still the command.
expect_flag 'env -a operand flagged'    '#!/usr/bin/env -a argv0name python3
import os
' present
expect_fix 'env -a operand left to a human' '#!/usr/bin/env -a argv0name python3
import os
' '#!/usr/bin/env -a argv0name python3'

## ...and the operand itself is NOT the command: 'env -u python3 ruby' unsets a
## var named python3 and runs RUBY -- must NOT be flagged (or --fix would rewrite
## a ruby shebang to python and break it).
expect_flag 'env -u python3-operand runs ruby, spared' '#!/usr/bin/env -u python3 ruby
puts 1
' absent
expect_fix 'env -u python3-operand ruby unchanged'     '#!/usr/bin/env -u python3 ruby
puts 1
' '#!/usr/bin/env -u python3 ruby'

## Bug: the interpreter must be read from LINE 1 ONLY -- a 'python3' on line 2
## (an env with no operand on line 1) must not be pulled into the shebang.
expect_flag 'env then newline spared' '#!/usr/bin/env
python3
' absent
expect_fix 'env then newline kept'    '#!/usr/bin/env
python3
' '#!/usr/bin/env'

## Bug (worst): a CR-terminated first line must NOT let --fix swallow the body.
## The fixer replaces [0, first-line-end); if that end tracked only LF, a '\r'
## file's whole body vanished. Written with a literal CR via printf's format.
cr_path="$(mktemp --tmpdir="${tmp_root}" fixture.XXXXXX.py)"
printf '%s' "#!/usr/bin/python3 -u"$'\r'"print(\"kept\")"$'\r' > "${cr_path}"
"${STYLE}" --fix -- "${cr_path}" >/dev/null 2>&1 || true
cr_body="$(tr '\r' '\n' < "${cr_path}")"
case "${cr_body}" in
   *'print("kept")'*)
      : ## body preserved
      ;;
   *)
      printf '%s\n' "FAIL [CR body preserved]: --fix deleted the body of a CR-terminated file" >&2
      failures=$((failures + 1))
      ;;
esac

if [ "${failures}" -ne 0 ]; then
   printf '%s\n' "test_pre_push_static_python_shebang: ${failures} assertion(s) FAILED." >&2
   exit 1
fi

printf '%s\n' "test_pre_push_static_python_shebang: OK -- python-shebang rule flags every non-hardened form (env / bare / -su / -u / versioned), fixes each to '#!/usr/bin/python3 -Bsu', and spares the canonical line, a non-python shebang, a shebang-less module, and a waived file; canaries cover the space-after-#!, env-with-args, line-1-scope, and CR-body-preservation bugs."
