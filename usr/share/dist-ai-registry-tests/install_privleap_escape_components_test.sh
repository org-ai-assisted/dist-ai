#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003  -- 3-space indent to match the ci/ siblings.

## Regression test for ci/install-privleap-escape-components.sh, which installs each
## privleap-shipping component CHECKOUT over the host so a test's privleap-gated code
## path runs the checkout, not the stale INSTALLED copy (privleapd runs the action's
## fixed Command from /usr, OUTSIDE the test's bwrap bind -- so wire() cannot reach it,
## and the bwrap suite is the component's SOLE validation surface since CI cannot run
## bubblewrap). Without this the systemcheck leak-test times out on an unbounded
## installed log-checker even though the checkout bounds it.
##
## genmkfile is the genuine external installer; the test STUBS it as a recorder (the
## logic under test is the DETECTION + per-component dispatch, not genmkfile itself):
## - a component with debian/ + a privleap action config IS installed (usr/lib and the
##   etc/privleap variant both detected),
## - a privleap-shipping dir WITHOUT debian/ (not genmkfile-installable) is SKIPPED,
## - a debian/ component with NO privleap config is SKIPPED,
## - a component shipping SEVERAL action configs is installed ONCE (dedup),
## - no args is a usage error (exit 64); a root with no shippers is exit 0 (no-op).
##
## Source-tree test: set DIST_AI_REPO, or run from a checkout. No root, no network,
## no real genmkfile.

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
   if [ -f "${candidate}/ci/install-privleap-escape-components.sh" ] && [ -d "${candidate}/debian" ]; then
      repo="$(cd -- "${candidate}" && pwd)"
   fi
fi

if [ -z "${repo}" ] || [ ! -f "${repo}/ci/install-privleap-escape-components.sh" ]; then
   printf '%s\n' 'FATAL: install-privleap-escape-components-test: no dist-ai source tree (set DIST_AI_REPO).' >&2
   exit 1
fi

subject="${repo}/ci/install-privleap-escape-components.sh"

work_dir="$(mktemp --directory -- "${TMP}/install-privleap-escape-test.XXXXXX")"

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

## ---- a recorder stub for genmkfile ------------------------------------------
## Appends its invocation cwd to a log when called `genmkfile install`, so the test
## sees WHICH component roots the subject dispatched, without a real install.
stub_bin="${work_dir}/bin"
mkdir --parents -- "${stub_bin}"
record_log="${work_dir}/genmkfile-install.log"
## The stub reads the record-log path from the RECORD_LOG env (NOT baked into the
## script body), so a work_dir containing a single quote cannot break out of the
## heredoc / inject a command.
cat >"${stub_bin}/genmkfile" <<'EOF'
#!/bin/bash
if [ "${1:-}" = 'install' ]; then
   printf '%s\n' "$(pwd)" >> "${RECORD_LOG}"
fi
EOF
chmod +x -- "${stub_bin}/genmkfile"

## Pin the installer to the recorder stub by ABSOLUTE path (the subject honors
## GENMKFILE_BIN before PATH) so an inherited GENMKFILE_BIN -- dist-ai-tests-all's
## genmkfile suite exports one -- cannot make the subject run the REAL genmkfile
## install against /. Export the record-log path for the stub.
export GENMKFILE_BIN="${stub_bin}/genmkfile"
export RECORD_LOG="${record_log}"

## ---- fixtures ---------------------------------------------------------------
## comp_a: debian/ + usr/lib/privleap action config          -> INSTALL
## comp_b: usr/lib/privleap config but NO debian/             -> SKIP (not installable)
## comp_c: debian/ but NO privleap config                     -> SKIP (not a shipper)
## comp_d: debian/ + etc/privleap/conf.d config               -> INSTALL (etc variant)
## comp_e: debian/ + TWO usr/lib/privleap configs             -> INSTALL ONCE (dedup)
mono="${work_dir}/monorepo"
make_comp() {
   local name="$1" with_debian="$2"; shift 2
   local base="${mono}/packages/${name}"
   mkdir --parents -- "${base}/usr/libexec/${name}"
   printf '%s\n' "sentinel" >"${base}/usr/libexec/${name}/marker"
   [ "${with_debian}" != 'debian' ] || mkdir --parents -- "${base}/debian"
   local conf
   for conf in "$@"; do
      mkdir --parents -- "$(dirname -- "${base}/${conf}")"
      printf '%s\n' "[allow]" >"${base}/${conf}"
   done
   ## Canonical: the subject realpaths each root, so it records the canonical
   ## component path -- match it even when TMP is a symlink (e.g. /tmp -> /private/tmp).
   printf '%s' "$(realpath -- "${base}")"
}

a="$(make_comp comp_a debian    usr/lib/privleap/conf.d/a.conf)"
          make_comp comp_b nodebian  usr/lib/privleap/conf.d/b.conf >/dev/null
          make_comp comp_c debian    >/dev/null
d="$(make_comp comp_d debian    etc/privleap/conf.d/d.conf)"
e="$(make_comp comp_e debian    usr/lib/privleap/conf.d/e1.conf usr/lib/privleap/conf.d/e2.conf)"

## ---- run the subject over the monorepo --------------------------------------
run_rc=0
"${subject}" "${mono}" >/dev/null 2>&1 || run_rc=$?
[ "${run_rc}" -eq 0 ] || fail "subject exited ${run_rc} on a monorepo with shippers (wanted 0)"

installed=""
[ ! -f "${record_log}" ] || installed="$(cat -- "${record_log}")"

installed_has() { grep --quiet --line-regexp --fixed-strings -- "$1" <<< "${installed}"; }

installed_has "${a}" || fail "comp_a (debian + usr/lib privleap) was NOT installed"
installed_has "${d}" || fail "comp_d (debian + etc/privleap) was NOT installed"
installed_has "${e}" || fail "comp_e (debian + two configs) was NOT installed"
! installed_has "${mono}/packages/comp_b" || fail "comp_b (no debian) was installed -- not genmkfile-installable"
! installed_has "${mono}/packages/comp_c" || fail "comp_c (no privleap config) was installed -- not a shipper"

## dedup: comp_e ships two action configs but must be installed exactly once.
e_count="$(grep --count --line-regexp --fixed-strings -- "${e}" <<< "${installed}" || true)"
[ "${e_count}" -eq 1 ] || fail "comp_e installed ${e_count} times (wanted 1 -- dedup)"

## ---- no args is a usage error (exit 64) -------------------------------------
noargs_rc=0
"${subject}" >/dev/null 2>&1 || noargs_rc=$?
[ "${noargs_rc}" -eq 64 ] || fail "no-arg exit ${noargs_rc} (wanted 64)"

## ---- a root with no shippers is a clean no-op (exit 0, no install) -----------
empty_root="${work_dir}/empty"
mkdir --parents -- "${empty_root}/packages/plain"
printf '%s' '' >"${record_log}"
noop_rc=0
"${subject}" "${empty_root}" >/dev/null 2>&1 || noop_rc=$?
[ "${noop_rc}" -eq 0 ] || fail "no-shipper root exit ${noop_rc} (wanted 0)"
[ ! -s "${record_log}" ] || fail "no-shipper root still invoked genmkfile install"

## ---- canonical dedup across differently-spelled roots -----------------------
## The same monorepo passed as '${mono}' AND '${mono}/' must install each
## component ONCE (roots are canonicalized before dedup).
printf '%s' '' >"${record_log}"
"${subject}" "${mono}" "${mono}/" >/dev/null 2>&1 || true
dedup_installed=""
[ ! -f "${record_log}" ] || dedup_installed="$(cat -- "${record_log}")"
a_count="$(grep --count --line-regexp --fixed-strings -- "${a}" <<< "${dedup_installed}" || true)"
[ "${a_count}" -eq 1 ] || fail "comp_a installed ${a_count} times across '${mono}' + '${mono}/' (wanted 1 -- canonical dedup)"

## ---- an invalid (non-existent) root is a loud failure, not a silent no-op ----
## A caller typo must NOT read as a clean empty scan (which would leave stale
## components installed); exit nonzero.
badroot_rc=0
"${subject}" "${work_dir}/does-not-exist" >/dev/null 2>&1 || badroot_rc=$?
[ "${badroot_rc}" -ne 0 ] || fail "non-existent root exited 0 (wanted nonzero -- caller typo must fail)"

## ---- result -----------------------------------------------------------------
if [ "${failures}" -ne 0 ]; then
   printf '%s\n' "install-privleap-escape-components-test: ${failures} fail" >&2
   exit 1
fi
printf '%s\n' "install-privleap-escape-components-test: all checks passed"
