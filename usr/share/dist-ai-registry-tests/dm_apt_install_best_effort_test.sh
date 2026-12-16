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

[ -v TMP ] || TMP=/tmp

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

## apt-get-noninteractive stub, covering both uses by the helper:
##  - 'install --simulate ... -- <pkg>' is the per-package INSTALLABILITY probe: exit 0 only
##    for a package in ${AVAIL} (read from the env at run time), else non-zero.
##  - 'install ... -- <pkg>...' (no --simulate) is the real batch install: record the argv.
##  - 'update' is a no-op.
cat >"${stub_bin}/apt-get-noninteractive" <<STUB
#!/bin/bash
simulate=0
for arg in "\$@"; do
   if [ "\${arg}" = "--simulate" ]; then
      simulate=1
   fi
done
if [ "\${simulate}" = "1" ]; then
   pkg="\${!#}"
   case " \${AVAIL} " in
      *" \${pkg} "*) exit 0 ;;
      *)             exit 1 ;;
   esac
fi
if [ "\$1" = "install" ]; then
   ## A package in NOINSTALL fails to install even ALONE (a genuine apt problem, not a conflict).
   for n in \${NOINSTALL:-}; do
      case " \$* " in *" \${n} "*) exit 1 ;; esac
   done
   ## A batch naming EVERY package in CONFLICT fails, as apt would for two providers of one
   ## virtual package installed together; installed one-at-a-time each one succeeds.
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

if [ "${failures}" -ne 0 ]; then
   printf '%s\n' "dm-apt-install-best-effort-test: ${failures} failure(s)" >&2
   exit 1
fi
printf '%s\n' 'dm-apt-install-best-effort-test: all assertions passed'
