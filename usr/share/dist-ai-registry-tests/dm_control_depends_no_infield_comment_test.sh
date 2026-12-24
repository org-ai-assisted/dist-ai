#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003  -- 3-space indent to match the ci/ siblings.

## Regression test: debian/control Depends / Build-Depends must carry NO '#'
## comment line INSIDE the field value span.
##
## WHY: genmkfile's `deb-run-dep` (sandbox-tool preflight of wiki-full-deploy,
## and any genmkfile deb-run-dep) extracts Depends with `grep-dctrl` (dctrl-tools),
## which -- unlike dpkg-dev -- does NOT strip '#' comments. A comment line placed
## between two value lines of a field sits in the field's continuation span, so its
## words are swept in and handed to apt as package names ("E: Unable to locate
## package drives/to/prove/..."), aborting the whole run. A comment AFTER the
## field's last value line (column 0, before the next field) is outside the span
## and safe -- that is the only correct place for dependency rationale.
##
## This guards reintroduction: documenting a dep with an inline comment is a
## plausible recurring edit. The canary fixture reproduces the old breakage so the
## check is proven non-vacuous; the real dist-ai control must be clean.
##
## Source-tree test: set DIST_AI_REPO, or run from a checkout. Needs apt
## 'dctrl-tools' (grep-dctrl), as the subject does. No root, no network.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

[ -n "${TMP:-}" ] || TMP=/tmp

script_dir="$(dirname -- "$(readlink --canonicalize -- "$0")")"

repo="${DIST_AI_REPO:-}"
if [ -z "${repo}" ]; then
   candidate="${script_dir}/../../.."
   if [ -f "${candidate}/debian/control" ]; then
      repo="$(cd -- "${candidate}" && pwd)"
   fi
fi

if [ -z "${repo}" ] || [ ! -f "${repo}/debian/control" ]; then
   printf '%s\n' 'FATAL: dm-control-depends-no-infield-comment-test: no dist-ai source tree (set DIST_AI_REPO).' >&2
   exit 1
fi

if ! type -P grep-dctrl >/dev/null; then
   printf '%s\n' \
      'FAIL: dm-control-depends-no-infield-comment-test: grep-dctrl not on PATH (apt dctrl-tools)' >&2
   exit 1
fi

work_dir="$(mktemp --directory -- "${TMP}/dm-control-depends-comment-test.XXXXXX")"

## Reached only via the EXIT trap; shellcheck cannot see that path (SC2317).
# shellcheck disable=SC2317
cleanup_work_dir() {
   local rc=$?
   safe-rm --recursive --force -- "${work_dir}" || true
   return "${rc}"
}
trap cleanup_work_dir EXIT

failures=0
fail() {
   printf '%s\n' "FAIL: $1" >&2
   failures=$(( failures + 1 ))
}

## Mirrors how genmkfile's deb-run-dep reads a field: grep-dctrl extraction, then a
## trivial comment-token detector. Returns 0 when a '#'-led line is present in the
## field's value span (i.e. the bug), 1 when clean, 2 when the field is absent, 3 when
## grep-dctrl itself FAILED (unreadable / malformed control / bad path).
field_has_infield_comment() {
   local control="$1" field="$2" raw swept
   ## `--` so a dash-led path is read, not parsed as grep-dctrl options. CHECK the exit:
   ## a grep-dctrl FAILURE must surface as FATAL (3), never be read as "field absent" --
   ## else a gate-test lies green on an unreadable/malformed control (silent false-pass).
   raw="$(grep-dctrl --show-field="${field}" --no-field-names '' -- "${control}")" || return 3
   [ -n "${raw}" ] || return 2
   ## No `| grep -q` (R-161): its early exit SIGPIPEs the upstream under pipefail.
   ## Capture the '#'-led lines (whitespace-stripped) and test for any.
   swept="$(printf '%s\n' "${raw}" | sed 's/^[[:space:]]*//' | grep '^#' || true)"
   [ -n "${swept}" ] && return 0
   return 1
}

## ---- canary: an in-field comment between deps MUST be detected (non-vacuous) ----
bad="${work_dir}/bad.control"
cat >"${bad}" <<'CTRL'
Package: demo
Architecture: all
Depends: first-dep,
## rationale for second-dep that drives the point home
 second-dep,
 third-dep
Description: in-field comment (the old breakage)
CTRL
if ! field_has_infield_comment "${bad}" Depends; then
   fail "canary: an in-field '#' comment between deps was NOT detected (check is vacuous)"
fi

## ---- a comment AFTER the field's last value line is OUTSIDE the span, safe -------
good="${work_dir}/good.control"
cat >"${good}" <<'CTRL'
Package: demo
Architecture: all
Depends: first-dep,
 second-dep,
 third-dep
## rationale placed after the field end -- column 0, before the next field
Recommends: opt-pkg
Description: end-of-field comment (the correct idiom)
CTRL
if field_has_infield_comment "${good}" Depends; then
   fail "a comment after the field end was wrongly flagged as in-field"
fi

## ---- a grep-dctrl FAILURE must surface as FATAL, never read as clean/absent ------
## Silent-false-pass guard: a malformed control (grep-dctrl errors) WITH an in-field
## comment must return the FATAL code (3), never 1 (clean) or 2 (absent) -- else the
## detector reads a tool failure as "no comment" and the gate lies green on the exact
## breakage it exists to catch.
malformed="${work_dir}/malformed.control"
cat >"${malformed}" <<'CTRL'
not a control paragraph (no colon on this line)
Depends: first-dep,
## in-field comment behind a line grep-dctrl rejects
 second-dep
CTRL
rc=0
field_has_infield_comment "${malformed}" Depends || rc=$?
if [ "${rc}" -ne 3 ]; then
   fail "a malformed control (grep-dctrl failure) returned rc=${rc}, not the FATAL 3 -- silent false-pass"
fi

## ---- a dash-led control path must be READ, not parsed as options (the `--` fix) --
## A path starting with '-', WITH an in-field comment, must still be DETECTED (rc 0);
## without `--` grep-dctrl parses the path as flags, emits nothing, and the detector
## wrongly reads it as clean/absent.
dash_dir="${work_dir}/-dashdir"
mkdir -p -- "${dash_dir}"
cat >"${dash_dir}/d.control" <<'CTRL'
Package: demo
Architecture: all
Depends: first-dep,
## in-field comment behind a dash-led path
 second-dep
Description: dash-led path
CTRL
rc=0
## cwd = work_dir so the argument literally begins with '-'
( cd -- "${work_dir}" && field_has_infield_comment "-dashdir/d.control" Depends ) || rc=$?
if [ "${rc}" -ne 0 ]; then
   fail "a dash-led control path returned rc=${rc}, not 0 (detected) -- the '--' guard is missing/ineffective"
fi

## ---- the REAL dist-ai control: Depends + Build-Depends must be clean -------------
## rc 0 = an in-field comment is present (the bug); rc 1 = clean; rc 2 = field
## absent (a package may declare no Build-Depends); rc 3 = grep-dctrl FAILED to parse
## the control -- only rc 0 and rc 3 are failures (3 means we could not verify).
for field in Depends Build-Depends; do
   rc=0
   field_has_infield_comment "${repo}/debian/control" "${field}" || rc=$?
   if [ "${rc}" -eq 0 ]; then
      fail "dist-ai debian/control ${field} contains an in-field '#' comment (genmkfile deb-run-dep will sweep its words to apt)"
   elif [ "${rc}" -eq 3 ]; then
      fail "grep-dctrl could not parse ${field} in the real dist-ai control -- cannot verify (treated as FAILURE, not clean)"
   fi
done

if [ "${failures}" -ne 0 ]; then
   printf '%s\n' "dm-control-depends-no-infield-comment-test: ${failures} failure(s)" >&2
   exit 1
fi
printf '%s\n' 'dm-control-depends-no-infield-comment-test: all assertions passed'
