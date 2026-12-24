#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003  -- 3-space indent to match the ci/ siblings.

## Regression test for usr/bin/dm-apt-install-best-effort.
##
## WHY: `apt-get install` is atomic -- one unlocatable package aborts the whole batch, so a
## dm-consumer union that names a package absent from the host's suites would install
## NOTHING, silently defeating provisioning. The helper must install the AVAILABLE subset
## and skip + REPORT the rest. Canary: an unavailable package must NOT reach `apt-get
## install`, and the available ones MUST.
##
## No root, no network: apt-cache / apt-get are PATH-stubbed.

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
   if [ -f "${candidate}/usr/bin/dm-apt-install-best-effort" ] && [ -d "${candidate}/debian" ]; then
      repo="$(cd -- "${candidate}" && pwd)"
   fi
fi

if [ -z "${repo}" ] || [ ! -f "${repo}/usr/bin/dm-apt-install-best-effort" ]; then
   printf '%s\n' 'FATAL: dm-apt-install-best-effort-test: no dist-ai source tree (set DIST_AI_REPO).' >&2
   exit 1
fi

helper="${repo}/usr/bin/dm-apt-install-best-effort"

work_dir="$(mktemp --directory -- "${TMP}/dm-apt-install-best-effort-test.XXXXXX")"

## Reached only via the EXIT trap; shellcheck cannot see that path (SC2317).
# shellcheck disable=SC2317
cleanup_work_dir() {
   ## Preserve the REAL exit status across the trap: safe-rm is absent on a bare CI runner
   ## (ships with private-ai-config), so as the trap's LAST command its 127 would clobber a
   ## PASSING run under errexit and red CI -- the exact hazard dist-ai-tests-all guards. Capture
   ## rc, tolerate a cleanup failure (never a safe-rm||rm fallback), restore rc.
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

stub_bin="${work_dir}/bin"
mkdir -p -- "${stub_bin}"
install_log="${work_dir}/aptget-install.log"

## apt-get-noninteractive stub. The helper resolves names via `apt-get satisfy`, which is
## REGEX-IMMUNE; it must NEVER use the regex-prone `apt-get install` operand path. The stub:
##  - 'satisfy --simulate ... -- <pkg>' is the per-package INSTALLABILITY probe: exit 0 only for
##    a package in ${AVAIL} (read from env at run time), else non-zero.
##  - 'satisfy ... -- <pkg>...' (no --simulate) is the real install: record the argv (a NOINSTALL
##    member fails even ALONE; a batch naming EVERY CONFLICT member fails, one-at-a-time succeeds).
##  - 'install ...' is the FORBIDDEN regex-prone path: flag loudly and fail (security canary).
##  - 'update' is a no-op.
cat >"${stub_bin}/apt-get-noninteractive" <<STUB
#!/bin/bash
## The subcommand is the first non-option token (the helper may pass leading '-o KEY=VAL').
sub=""
for a in "\$@"; do
   case "\${a}" in
      update|install|satisfy) sub="\${a}"; break ;;
   esac
done
if [ "\${sub}" = "update" ]; then exit 0; fi
if [ "\${sub}" = "install" ]; then
   printf '%s\n' "STUB-FORBIDDEN: apt-get install operand path used (regex-prone); helper must use satisfy" >&2
   exit 2
fi
if [ "\${sub}" = "satisfy" ]; then
   simulate=0
   for arg in "\$@"; do
      if [ "\${arg}" = "--simulate" ]; then simulate=1; fi
   done
   if [ "\${simulate}" = "1" ]; then
      pkg="\${!#}"
      case " \${AVAIL} " in
         *" \${pkg} "*) exit 0 ;;
         *)             exit 1 ;;
      esac
   fi
   for n in \${NOINSTALL:-}; do
      case " \$* " in *" \${n} "*) exit 1 ;; esac
   done
   if [ -n "\${CONFLICT:-}" ]; then
      all_present=1
      for c in \${CONFLICT}; do
         case " \$* " in *" \${c} "*) ;; *) all_present=0 ;; esac
      done
      if [ "\${all_present}" = "1" ]; then exit 1; fi
   fi
   printf '%s\n' "\$@" >>"${install_log}"
fi
exit 0
STUB
chmod +x "${stub_bin}/apt-get-noninteractive"

## good1, good2 available; badpkg not. Run the helper.
printf '%s' '' >"${install_log}"
helper_rc=0
AVAIL='good1 good2' PATH="${stub_bin}:${PATH}" \
   bash -- "${helper}" good1 badpkg good2 >"${work_dir}/out.log" 2>&1 || helper_rc=$?

if [ "${helper_rc}" -ne 0 ]; then
   fail "helper exited '${helper_rc}' (expected 0)"
fi

## ---- available packages reached apt-get install ---------------------------
## Whole-line (--line-regexp): the stub records one argv token per line, so a substring
## match could false-positive on a flag (e.g. a package whose name is a substring of
## '--no-install-recommends') -- the package name must own a line.
if ! grep --quiet --line-regexp -- 'good1' "${install_log}" 2>/dev/null; then
   fail "available package good1 did not reach apt-get install"
fi
if ! grep --quiet --line-regexp -- 'good2' "${install_log}" 2>/dev/null; then
   fail "available package good2 did not reach apt-get install"
fi

## ---- CANARY: the unavailable package must NOT reach apt-get install --------
if grep --quiet --line-regexp -- 'badpkg' "${install_log}" 2>/dev/null; then
   fail "unavailable package badpkg reached apt-get install (atomic-abort bug not fixed)"
fi

## ---- the skip is reported by name -----------------------------------------
if ! grep --quiet -- 'badpkg' "${work_dir}/out.log"; then
   fail "skipped package badpkg was not reported"
fi

## ---- the real install marks packages MANUAL, not auto ---------------------
## `apt-get satisfy` marks what it installs AUTO by default, so a later `apt-get autoremove`
## would silently remove the provisioned tools -- the exact silent-absence this script prevents.
## The real install must carry APT::Get::Satisfy-Automatic=0 to force manual marking.
if ! grep --quiet --fixed-strings -- 'APT::Get::Satisfy-Automatic=0' "${install_log}" 2>/dev/null; then
   fail "real install did not set APT::Get::Satisfy-Automatic=0 (installed tools would be autoremoved)"
fi

## ---- CANARY: a batch conflict among installable packages falls back to per-package -------
## conf-a and conf-b each simulate OK, but installed TOGETHER they conflict (the stub fails a
## batch naming both). The helper must fall back to one-at-a-time so each still installs,
## instead of the atomic batch defeating ALL provisioning. Canary: the old bare atomic install
## aborted here and installed nothing.
printf '%s' '' >"${install_log}"
conflict_rc=0
AVAIL='conf-a conf-b' CONFLICT='conf-a conf-b' PATH="${stub_bin}:${PATH}" \
   bash -- "${helper}" conf-a conf-b >"${work_dir}/conflict.log" 2>&1 || conflict_rc=$?
if [ "${conflict_rc}" -ne 0 ]; then
   fail "a batch conflict must fall back to per-package and succeed (got '${conflict_rc}')"
fi
if ! grep --quiet --line-regexp -- 'conf-a' "${install_log}" 2>/dev/null; then
   fail "conflict fallback did not install conf-a individually"
fi
if ! grep --quiet --line-regexp -- 'conf-b' "${install_log}" 2>/dev/null; then
   fail "conflict fallback did not install conf-b individually"
fi

## ---- a genuinely uninstallable package (not a mere conflict) propagates non-zero ---------
## bad-inst simulates OK but fails install even alone; the per-package fallback cannot place it,
## so the helper must still exit non-zero -- a real apt problem is reported, not masked.
badinst_rc=0
AVAIL='bad-inst' NOINSTALL='bad-inst' PATH="${stub_bin}:${PATH}" \
   bash -- "${helper}" bad-inst >/dev/null 2>&1 || badinst_rc=$?
if [ "${badinst_rc}" -eq 0 ]; then
   fail "a package that cannot install even alone must propagate non-zero (got 0)"
fi

## ---- SECURITY CANARY: operand reinterpretation cannot reach apt -------------------------
## Two independent guarantees, both asserted:
##  (1) The SYNTACTIC gate rejects every token apt would REINTERPRET as other than a plain name:
##      trailing '-' (REMOVE modifier), '/' (LOCAL .deb, root maintainer scripts), leading '~'
##      (pattern). These must be REJECTED -- reported, never passed to apt.
##  (2) Installability is probed AND installed via `apt-get satisfy`, which is REGEX-IMMUNE; the
##      helper must NEVER use the `apt-get install` OPERAND path (which '+'-strips a no-candidate
##      name like paw++ and POSIX-regex-mass-installs). The stub makes any `install` use a loud
##      STUB-FORBIDDEN failure, so a regression to the operand path is caught here -- and ANY
##      pre-satisfy helper trips it (its install-path probe fails, so the valid packages below
##      never reach install), making this block the fail-on-old canary.
## 'a.' and 'paw++' are syntactically valid names that simply do not resolve: AVAIL omits them,
## so satisfy reports them UNAVAILABLE and they are skipped, never installed. g++ (real), gcc
## (plain) and blitz++ (single-provider virtual) are in AVAIL and DO reach the real install.
printf '%s' '' >"${install_log}"
AVAIL='g++ gcc blitz++' PATH="${stub_bin}:${PATH}" \
   bash -- "${helper}" 'sudo-' 'a.' './evil.deb' '~i-' 'paw++' 'g++' gcc 'blitz++' \
   >"${work_dir}/sec.log" 2>&1 || true
## The regex-prone operand path must never be used.
if grep --quiet -- 'STUB-FORBIDDEN' "${work_dir}/sec.log" 2>/dev/null; then
   fail "helper used the regex-prone 'apt-get install' operand path instead of satisfy"
fi
## Nothing dangerous or unresolvable reaches the real install.
for bad in 'sudo-' 'a.' './evil.deb' '~i-' 'paw++'; do
   if grep --quiet --line-regexp -- "${bad}" "${install_log}" 2>/dev/null; then
      fail "token '${bad}' reached the real apt install (gate/probe missing)"
   fi
done
## Valid names still install, via the regex-immune satisfy path.
if ! grep --quiet --line-regexp -- 'g++' "${install_log}" 2>/dev/null; then
   fail "valid real '+'-package 'g++' was wrongly dropped"
fi
if ! grep --quiet --line-regexp -- 'gcc' "${install_log}" 2>/dev/null; then
   fail "valid plain package 'gcc' was wrongly dropped"
fi
if ! grep --quiet --line-regexp -- 'blitz++' "${install_log}" 2>/dev/null; then
   fail "valid single-provider virtual 'blitz++' was wrongly dropped"
fi
## The syntactic rejects are reported as rejected tokens, by name.
if ! grep --quiet -- 'rejected tokens' "${work_dir}/sec.log"; then
   fail "rejected apt-operand tokens were not reported"
fi
for bad in 'sudo-' './evil.deb' '~i-'; do
   if ! grep --quiet --fixed-strings -- "${bad}" "${work_dir}/sec.log"; then
      fail "syntactically-rejected token '${bad}' was not reported by name"
   fi
done
## The unresolvable '+'-name is reported as skipped, not silently dropped.
if ! grep --quiet --fixed-strings -- 'paw++' "${work_dir}/sec.log"; then
   fail "unresolvable '+'-name 'paw++' was not reported"
fi

if [ "${failures}" -ne 0 ]; then
   printf '%s\n' "dm-apt-install-best-effort-test: ${failures} failure(s)" >&2
   exit 1
fi
printf '%s\n' 'dm-apt-install-best-effort-test: all assertions passed'
