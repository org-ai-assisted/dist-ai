#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Meta-regression for install_privleap_escape_components_test.sh's exclude-list validation.
## Runs the REAL (sibling) inner test against crafted DIST_AI_REPO fixtures and asserts its
## verdict, guarding two defects that both read as green while a protection is absent:
##  3a: a subject that records ZERO installs must make the inner test REACH its result summary
##      (report a clean failure), not hard-abort under errexit on an unguarded exclude_log read.
##  3b: a subject leaving ONE leg's machine-id exclude list newline-only (comp_d) must make the
##      inner test FAIL (machine-id unprotected), not undercount the legs and pass (false green).
## Source-tree test: set DIST_AI_REPO, or run from a checkout. No root, no network, no real
## genmkfile. A missing inner test / subject is a FATAL environment bug (exit 1), never a skip.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

[ -n "${TMP:-}" ] || TMP=/tmp

## An ambient make_install_exclude_list would be inherited by the inner test's subject and mask
## the comp_d canary below. Clear it; only a fixture's own shim may set it.
unset make_install_exclude_list

script_dir="$(dirname -- "$(readlink --canonicalize -- "$0")")"

## INNER_TEST_OVERRIDE points this meta-test at a specific inner-test copy (e.g. a pre-fix build
## for canary verification); unset -> the sibling in this suite dir. Mirrors the repo's
## overridable-base idiom (DIST_AI_REPO; ai-review's AI_REVIEW_BIN canary env).
inner_test="${INNER_TEST_OVERRIDE:-${script_dir}/install_privleap_escape_components_test.sh}"
if [ ! -f "${inner_test}" ]; then
  printf '%s\n' 'FATAL: install-privleap-escape-meta: inner test not found beside this suite.' >&2
  exit 1
fi

repo="${DIST_AI_REPO:-}"
if [ -z "${repo}" ]; then
  candidate="${script_dir}/../../.."
  if [ -f "${candidate}/ci/install-privleap-escape-components.sh" ] && [ -d "${candidate}/debian" ]; then
    repo="$(cd -- "${candidate}" && pwd)"
  fi
fi
if [ -z "${repo}" ] || [ ! -f "${repo}/ci/install-privleap-escape-components.sh" ]; then
  printf '%s\n' 'FATAL: install-privleap-escape-meta: no dist-ai source tree (set DIST_AI_REPO).' >&2
  exit 1
fi
real_subject="$(readlink --canonicalize -- "${repo}/ci/install-privleap-escape-components.sh")"

work_dir="$(readlink --canonicalize -- "$(mktemp --directory -- "${TMP}/install-privleap-escape-meta.XXXXXX")")"

## Install cleanup as soon as work_dir exists, so even an early FATAL below still removes it.
## Reached only via the EXIT trap; shellcheck cannot see that path (SC2317).
# shellcheck disable=SC2317
cleanup_work_dir() {
  local rc=$?
  safe-rm --recursive --force -- "${work_dir}" || true
  return "${rc}"
}
trap cleanup_work_dir EXIT

## A control char (newline) in work_dir (hostile TMP) or in inner_test (INNER_TEST_OVERRIDE) would,
## via the inner test's abort diagnostic echoing its exclude_log path or $0, forge a fake
## '<name>: N fail' summary line into the captured output and false-pass 3a. A control char in
## one of these paths is an environment bug, not a case to parse -- reject it loud (matches the
## dist-ai hostile-TMPDIR hardening in the sibling suites); the EXIT trap above clears work_dir.
for meta_path in "${work_dir}" "${inner_test}"; do
  case "${meta_path}" in
    *[[:cntrl:]]*)
      printf '%s\n' "FATAL: install-privleap-escape-meta: control char in path: $(printf '%q' "${meta_path}")" >&2
      exit 1
      ;;
  esac
done

failures=0
fail() {
  printf '%s\n' "FAIL: $1" >&2
  failures=$(( failures + 1 ))
}

## ---- 3a: a zero-install subject must be REPORTED, not hard-abort -------------
## The crafted subject exits 0 without any genmkfile install, so the inner test's recorder
## never creates exclude_log. A fixed inner test pre-creates exclude_log and reaches its result
## summary; the pre-fix inner test aborts at the unguarded `done < exclude_log` (No such file).
fake_a="${work_dir}/repo-noinstall"
mkdir --parents -- "${fake_a}/ci"
cat >"${fake_a}/ci/install-privleap-escape-components.sh" <<'EOF'
#!/bin/bash
## Degenerate installer: exits 0 without any genmkfile install (the 3a zero-install case).
exit 0
EOF
chmod +x -- "${fake_a}/ci/install-privleap-escape-components.sh"

a_rc=0
DIST_AI_REPO="${fake_a}" TMP="${work_dir}" bash -- "${inner_test}" >"${work_dir}/a.out" 2>&1 || a_rc=$?
## 3a: a zero-install subject must drive the inner test TO ITS END -- a nonzero exit AND its
## '<name>: N fail' summary (N>=1) present in the output -- NOT an errexit hard-abort on the
## unguarded exclude_log read (whose output carries no such summary line). Both conditions are
## required, so an 'all checks passed' / '0 fail' / exit-0 inner is rejected too. The anchored,
## digit-strict ERE enforces a positive integer (a glob '[1-9]*' would accept '1foo'/'1 pass, 0').
## Grep the WHOLE output, not just the last line: the inner test's EXIT-trap cleanup (safe-rm
## ... || true) may write a trailing stderr diagnostic AFTER the summary, which must not hide it.
## A summary forged via a control char in work_dir or the inner-test path is rejected loud by
## the control-char guard above, so it cannot reach this scan.
if [ "${a_rc}" -eq 0 ] \
  || ! grep --quiet --extended-regexp -- '^install-privleap-escape-components-test: [1-9][0-9]* fail$' "${work_dir}/a.out"; then
  fail "3a: inner test did not run to its failure summary against a zero-install subject (hard-aborted on the unguarded exclude_log read, or falsely reported success); inner rc=${a_rc}"
fi

## ---- the 3b verdict matcher (anchored) + its canary -------------------------
## The inner test emits the machine-id exclusion-failure verdict ONLY via fail(), which
## prefixes 'FAIL: ' at column 0, and the '(machine-id unprotected)' parenthetical is the
## LAST text on that line (install_privleap_escape_components_test.sh:186). Anchor on BOTH
## ends (reads stdin): a hostile TMP path that merely CONTAINS the substring 'machine-id
## unprotected' -- echoed mid-line by the inner test's EXIT-trap safe-rm diagnostic, or by
## a leg-count FAIL quoting a path -- then cannot false-green 3b. An unanchored
## --fixed-strings match did exactly that. Mirrors 3a's anchored summary grep and the R-230
## verdict-anchoring precedent.
b_out_flags_unprotected() {
  grep --quiet --extended-regexp -- '^FAIL: .*\(machine-id unprotected\)$'
}
## Canary: the matcher must REJECT a line that ENDS with the marker but whose 'FAIL: ' is
## NOT at column 0 (isolates the '^FAIL: ' anchor -- catches dropping '^' AND dropping the
## 'FAIL: ' prefix), REJECT a column-0 'FAIL: ' line with the marker NOT at end-of-line
## (isolates the '$' anchor), and ACCEPT the real column-0 verdict. Inputs are FIXED literal
## regex fixtures (no ${TMP}/path interpolation), so a newline-bearing TMP cannot split them
## and spuriously trip the canary. The first two each matched the pre-fix unanchored
## --fixed-strings grep.
if printf '%s\n' "install-privleap-escape-meta cleanup: FAIL: foo (machine-id unprotected)" | b_out_flags_unprotected; then
  fail "canary: 3b matcher accepted a line ending in the marker whose FAIL: is not at column 0 -- missing the ^FAIL: anchor"
fi
if printf '%s\n' "FAIL: cleanup of the (machine-id unprotected) spool failed, continuing" | b_out_flags_unprotected; then
  fail "canary: 3b matcher accepted a FAIL line with the marker NOT at end-of-line -- missing the \$ anchor"
fi
if ! printf '%s\n' "FAIL: 1/3 install leg(s) did not pass exactly [/etc/machine-id /var/lib/dbus/machine-id] (machine-id unprotected)" | b_out_flags_unprotected; then
  fail "canary: 3b matcher rejected the real machine-id-unprotected verdict line"
fi

## ---- 3b: a leg with a newline-only exclude list must FAIL, not false-green ---
## The crafted subject runs the REAL installer verbatim but routes genmkfile through a shim
## (GENMKFILE_BIN, the subject's own override seam) that blanks ONLY the comp_d leg's exclude
## list to a newline (non-empty, so recorded verbatim -> machine-id UNPROTECTED on that leg).
## Every other subject behavior is the real subject's, so the ONLY inner-test failure is the
## exclude check. A fixed inner test records NUL-delimited (one record per leg) and flags the
## comp_d record; the pre-fix inner test splits the newline into skipped blank lines, undercounts
## the legs, and passes.
fake_b="${work_dir}/repo-comp_d-unprotected"
mkdir --parents -- "${fake_b}/ci"
shim_b="${fake_b}/genmkfile-shim"
cat >"${shim_b}" <<'EOF'
#!/bin/bash
## For the comp_d install leg only, replace the (correct) machine-id exclude list with a
## newline-only value, then hand off to the real recorder captured in ORIG_GENMKFILE.
if [ "${1:-}" = 'install' ] && [ "$(basename -- "$(pwd)")" = 'comp_d' ]; then
  export make_install_exclude_list=$'\n'
fi
exec -- "${ORIG_GENMKFILE}" "$@"
EOF
chmod +x -- "${shim_b}"

## Quoted heredoc + env-passed paths (matching the inner test's recorder stub): a path containing
## shell metacharacters ($(...), backtick, ", \) cannot inject into or break the generated wrapper.
export META_REAL_SUBJECT="${real_subject}"
export META_SHIM="${shim_b}"
cat >"${fake_b}/ci/install-privleap-escape-components.sh" <<'EOF'
#!/bin/bash
## Run the REAL installer verbatim, routing genmkfile through the comp_d-blanking shim.
set -o errexit
set -o nounset
## Canonicalize a path-form recorder (mirrors the subject's own GENMKFILE_BIN handling) so the
## shim's exec survives the subject's cd into each component dir; leave a bare PATH name alone.
orig_genmkfile="${GENMKFILE_BIN:-genmkfile}"
case "${orig_genmkfile}" in
  */*) orig_genmkfile="$(readlink --canonicalize -- "${orig_genmkfile}")" ;;
esac
export ORIG_GENMKFILE="${orig_genmkfile}"
export GENMKFILE_BIN="${META_SHIM}"
exec -- "${META_REAL_SUBJECT}" "$@"
EOF
chmod +x -- "${fake_b}/ci/install-privleap-escape-components.sh"

b_rc=0
DIST_AI_REPO="${fake_b}" TMP="${work_dir}" bash -- "${inner_test}" >"${work_dir}/b.out" 2>&1 || b_rc=$?
if [ "${b_rc}" -eq 0 ]; then
  fail "3b: inner test PASSED (exit 0) against a subject leaving comp_d's machine-id exclude list newline-only -- a false green; it must detect the unprotected leg"
elif ! b_out_flags_unprotected < "${work_dir}/b.out"; then
  fail "3b: inner test failed (rc=${b_rc}) but NOT via the machine-id exclude check -- unexpected failure cause; see ${work_dir}/b.out"
fi

## ---- result -----------------------------------------------------------------
if [ "${failures}" -ne 0 ]; then
  printf '%s\n' "install-privleap-escape-components-meta-test: ${failures} fail" >&2
  exit 1
fi
printf '%s\n' 'install-privleap-escape-components-meta-test: all checks passed'
