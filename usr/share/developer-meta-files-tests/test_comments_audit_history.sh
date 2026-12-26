#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Functional test for the comments-audit HISTORY heuristic: assert it FLAGS a
## comment narrating what the code used to do, and SPARES the phrasings that read
## like history but describe present state or purpose. It drives the real, shipped
## comments-audit as a subprocess, so it exercises the actual patterns rather than
## a private copy of them.
##
## The spare-cases matter more than the flag-cases here. A heuristic that fires on
## "is used to X" or "previously-cached" is noise, and noise is what makes an
## advisory get ignored.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

## Fail closed. A missing prerequisite is an environment defect: skipping on
## it reports green while the test never ran, which is worse than no test.
assert_prerequisite() {
   local description

   description="$1"
   shift

   if ! "$@"; then
      printf '%s\n' "FATAL: test_comments_audit_history: ${description}" >&2
      exit 1
   fi
}

assert_prerequisite \
   'helper-scripts has.bsh is not installed (/usr/libexec/helper-scripts/has.bsh)' \
   test -r '/usr/libexec/helper-scripts/has.bsh'
# shellcheck source=../../../../helper-scripts/usr/libexec/helper-scripts/has.bsh
source /usr/libexec/helper-scripts/has.bsh

assert_prerequisite 'safe-rm not found' has safe-rm

## The sibling in the same tree: the checkout under test, or /usr when installed.
script_dir="$(dirname -- "$(readlink --canonicalize -- "$0")")"
audit_bin="${script_dir}/../../bin/comments-audit"
assert_prerequisite "comments-audit not executable at ${audit_bin}" test -x "${audit_bin}"

work_dir="$(mktemp --directory)"
cleanup() {
   safe-rm --recursive --force -- "${work_dir}"
}
trap cleanup EXIT

fail=0

## $1 = expectation (flag|spare), $2 = comment body
check() {
   local want="$1" comment="$2" sample got out
   sample="${work_dir}/sample.sh"
   printf '%s\n' "## ${comment}" "x=1" > "${sample}"
   ## Capture then grep (R-161): 'cmd | grep --quiet' SIGPIPE-kills cmd under
   ## pipefail, which can misread a real match as no-match.
   out="$("${audit_bin}" --files "${sample}" 2>&1)" || true
   if grep --quiet 'HISTORY' <<< "${out}"; then
      got='flag'
   else
      got='spare'
   fi
   if [ "${got}" = "${want}" ]; then
      printf -v want_col '%-5s' "${want}"
      printf '%s\n' "PASS ${want_col} ${comment}"
   else
      printf '%s\n' "FAIL want=${want} got=${got} -- ${comment}" >&2
      fail=1
   fi
}

## Narrating a past state of the code.
check flag 'formerly used a regex here'
check flag 'this replaces the HTML scraper'
check flag 'was broken on trixie'
check flag 'moved from usr/bin'
check flag 'previously we scraped the month page'
check flag 'the old implementation walked the months'
check flag 'changed from tabs to spaces'
check flag 'the nested cases used to retry regardless of the seed'
## Past-tense NARRATION with no version word at all -- neither 'previously' nor
## 'was'. This is the shape a phrase-list alone misses.
check flag 'Failing on the modprobe therefore abandoned the whole descent'
check flag 'the loop skipped the file, which made the check pass vacuously'
check flag 'a stale pin therefore reported green with a red job in it'

## Present state or purpose, wearing similar words.
check spare 'ccc cannot be used to slip a flood past the cap'
check spare 'Used to drive the command exit code.'
check spare 'this is used to deal with the toml quirk'
check spare 'previously-cached debs are seeded before install'
check spare 'the previously-focused tab is the one shown'
check spare 'Reject an old-format file: the parser only accepts v2.'
check spare 'Replace the placeholder at runtime.'
check spare 'The value is changed to uppercase before hashing.'
check spare 'Use the previous element of the array as the anchor.'
check spare 'no longer than 255 bytes'
## HYPOTHETICALS explaining current rationale. These read like history but state
## what WOULD happen, and flagging them makes the advisory noisy enough to ignore.
check spare 'the branch would then see /usr/bin and never fire'
check spare 'a tier that never ran would be judged as if it had'
check spare 'writing through the symlink would corrupt whatever it points at'

## A comment in an audited file is untrusted: shown escaped, never raw.
printf '%s\n' $'## formerly \x1b[2J\xe2\x80\xaehidden' 'x=1' > "${work_dir}/hostile.sh"
hostile_out="$("${audit_bin}" --files "${work_dir}/hostile.sh")"
if grep --quiet --fixed-strings 'x1b[2J\u202ehidden' <<< "${hostile_out}" \
   && ! grep --quiet --fixed-strings $'\x1b' <<< "${hostile_out}"; then
   printf '%s\n' 'PASS audited comment text is shown without control bytes'
else
   printf '%s\n' "FAIL raw comment text reached the terminal: ${hostile_out@Q}" >&2
   fail=1
fi

if [ "${fail}" -ne 0 ]; then
   printf '%s\n' 'test_comments_audit_history: FAILED' >&2
   exit 1
fi
printf '%s\n' 'test_comments_audit_history: all cases passed'
