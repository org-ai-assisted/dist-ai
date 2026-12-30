#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003 -- 3-space indent to match dist-ai suite siblings.

## Regression test for dist-ai-root-lane.sh, the bare-runner lane that runs a
## component's REAL-root dist-ai tests. Drives the lane's source-able parts and
## its no-op path WITHOUT the privileged body (no sudo, no apt):
##   - consumer_apt_packages echoes the component's dm-consumer.yml
##     dist-ai-tests.apt-packages (and empty when there is no config);
##   - main() is a clean no-op (exit 0, loud message, NO sudo/apt reached) for a
##     component that ships no '<component>-tests-root' runner -- the contract the
##     reusable relies on so a consumer without a root suite is never red.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

self_dir="$(dirname -- "$(readlink --canonicalize -- "${BASH_SOURCE[0]}")")"
lane="${DIST_AI_ROOT_LANE_SCRIPT:-${self_dir}/../../../ci/dist-ai-root-lane.sh}"
if [ ! -r "${lane}" ]; then
   printf '%s\n' "FATAL: cannot find dist-ai-root-lane.sh at '${lane}'." >&2
   exit 1
fi

fail=0
check() {
   local desc="$1"
   shift
   if "$@"; then
      printf '%s\n' "ok   ${desc}"
   else
      printf '%s\n' "FAIL ${desc}" >&2
      fail=1
   fi
}

## Invert a command's status so 'check' can assert an EXPECTED non-zero exit.
expect_nonzero() { ! "$@"; }

## -- source-able contract: the foot guard must NOT run main on source --
# shellcheck source=../../../ci/dist-ai-root-lane.sh disable=SC1091
source "${lane}"
is_defined() { declare -F "$1" >/dev/null; }
check 'consumer_apt_packages is defined' is_defined consumer_apt_packages
check 'assert_env_safe_path is defined'  is_defined assert_env_safe_path
check 'main is defined'                  is_defined main

## assert_env_safe_path guards BOTH 'sudo env ... <path>' sites (the apt installer
## AND the -tests-root runner): a '='-free path passes, any '=' is refused (env would
## mis-parse it as an assignment and never exec it -- a silent false-green). Literal
## paths, so these assertions hold even when the TEST checkout path itself has a '='.
env_safe_accepts() { assert_env_safe_path '/opt/dist-ai/usr/bin/dm-apt-install-best-effort'; }
env_safe_rejects() { ! assert_env_safe_path '/opt/has=eq/dist-ai/usr/bin/foo-tests-root' 2>/dev/null; }
check 'assert_env_safe_path accepts a clean path' env_safe_accepts
check 'assert_env_safe_path rejects a "=" path'   env_safe_rejects

check 'repo_variable maps "-" and "."' test "$(repo_variable foo-bar.io)" = 'FOO_BAR_IO_REPO'

work="$(mktemp --directory)"
cleanup() { safe-rm --recursive --force -- "${work}"; }
trap cleanup EXIT

## Derive the dist-ai root from the LANE under test, not self_dir: when this test
## runs installed (/usr/share/dist-ai-root-lane-tests, no ci/ shipped) with a
## DIST_AI_ROOT_LANE_SCRIPT override, self_dir/../../.. is /usr (no loader),
## while the lane's own root (<root>/ci/dist-ai-root-lane.sh) has it.
dist_ai_root="$(readlink --canonicalize -- "$(dirname -- "${lane}")/..")"

## Siblings of a root suite: a local repo stands in for the hosted ones.
check 'no ci-siblings -> no checkout' test -z "$(checkout_siblings "${work}/absent" "${work}")"
git -c core.hooksPath=/dev/null init --quiet --initial-branch=ai "${work}/hosted/foo-bar"
git -C "${work}/hosted/foo-bar" -c core.hooksPath=/dev/null -c user.name=test -c user.email=test@example.com \
   -c commit.gpgSign=false commit --quiet --allow-empty --message=test
printf '%s\n' 'foo-bar' > "${work}/ci-siblings"
mkdir -- "${work}/siblings"
out="$(DIST_AI_ROOT_SIBLING_BASE="file://${work}/hosted" checkout_siblings "${work}/ci-siblings" "${work}/siblings")"
check 'ci-siblings -> variable of the checkout' test "${out}" = "FOO_BAR_REPO=${work}/siblings/foo-bar"
check 'ci-siblings -> checked out' test -d "${work}/siblings/foo-bar/.git"
## A sibling that cannot be fetched must fail the lane, not leave its tests out.
printf '%s\n' 'missing' > "${work}/ci-siblings"
# shellcheck disable=SC2016  # expands in the child bash
check 'missing sibling -> fail closed' expect_nonzero env DIST_AI_ROOT_SIBLING_BASE="file://${work}/hosted" bash -c 'source "$1"; checkout_siblings "$2" "$3"' bash "${lane}" "${work}/ci-siblings" "${work}/siblings"

## No dm-consumer.yml -> empty, no error (the early-return path, needs no yq).
no_cfg="${work}/no-cfg"
mkdir --parents -- "${no_cfg}"
out="$(consumer_apt_packages "${no_cfg}" "${dist_ai_root}")"
check 'absent dm-consumer.yml -> empty apt list' test -z "${out}"

## With a dm-consumer.yml the real reader (ci/dm-consumer-load.sh) parses the
## list. That reader needs yq; absent it, this one assertion is skipped loudly
## (still a required tool in CI/sandbox -- just not on every dev host).
if type -P yq >/dev/null; then
   cfg="${work}/with-cfg"
   mkdir --parents -- "${cfg}/.github"
   printf '%s\n' \
      'dist-ai-tests:' \
      '  apt-packages: "foo-pkg bar-pkg"' \
      > "${cfg}/.github/dm-consumer.yml"
   out="$(consumer_apt_packages "${cfg}" "${dist_ai_root}")"
   check 'dm-consumer.yml apt-packages parsed' test "${out}" = 'foo-pkg bar-pkg'

   ## Malformed dm-consumer.yml (file PRESENT) -> the loader (yq) exits non-zero ->
   ## fail closed: a genuine loader failure must propagate, never a silent empty dep
   ## list (CI false-green). Call in-shell (not "$(...)") so the errexit-on test
   ## shell does not abort on the expected non-zero before 'check' evaluates it.
   bad="${work}/bad-cfg"
   mkdir --parents -- "${bad}/.github"
   printf '%s\n' 'a: b: c' > "${bad}/.github/dm-consumer.yml"
   check 'malformed dm-consumer.yml -> fail closed (non-zero)' \
      expect_nonzero consumer_apt_packages "${bad}" "${dist_ai_root}"
else
   printf '%s\n' "note: yq absent; skipping the dm-consumer.yml parse assertion" >&2
fi

## Ordering lock (functional): the /usr/libexec/helper-scripts runtime link MUST run
## BEFORE the component apt install. That install reaches apt-get-noninteractive (via
## dm-apt-install-best-effort), which sources the ABSOLUTE
## /usr/libexec/helper-scripts/strings.bsh -- nonexistent on a bare runner until the
## link -- so install-before-link silently installs nothing (exit 0 "all unavailable")
## and the suite runs without its declared deps. Drive the REAL lane with a recording
## sudo shim + a component declaring an apt dep, and assert the hs-runtime call
## precedes the installer call. yq-gated: the real dm-consumer reader needs it to
## surface the declared dep (else the install block is skipped and there is no order).
if type -P yq >/dev/null; then
   ord="${work}/ord"
   mkdir --parents -- "${ord}/fakebin" "${ord}/hs/usr/libexec/helper-scripts" \
      "${ord}/comp/.github"
   ord_calls="${ord}/sudo-calls"
   ## Recording sudo shim: log $* (all args), exit 0 -- every privileged step becomes
   ## a logged no-op, so the log is the real call ORDER. The log path is passed via the
   ## environment (ORD_CALLS), NOT baked into the script text: a baked path containing a
   ## "'" would break out of the single quotes, so env-passing removes that whole
   ## injection/quoting class.
   ## SC2016: '$*'/'${ORD_CALLS}' are DELIBERATELY literal -- they must expand in the
   ## generated shim at ITS runtime, not here.
   # shellcheck disable=SC2016
   printf '%s\n' \
      '#!/bin/bash' \
      'printf "%s\n" "$*" >> "${ORD_CALLS}"' \
      'exit 0' \
      > "${ord}/fakebin/sudo"
   chmod 0755 -- "${ord}/fakebin/sudo"
   printf '%s\n' 'dist-ai-tests:' '  apt-packages: "foo-pkg"' \
      > "${ord}/comp/.github/dm-consumer.yml"
   ## security-misc ships a real '-tests-root' runner, so main() reaches both the link
   ## and the install; the recording shim keeps every sudo step a logged no-op.
   ## Drives the REAL lane in place (no synthetic copy), so it inherits the global
   ## dist-ai-suite assumption of a sane checkout path AND $TMPDIR -- no '=' (which the
   ## lane's own assert_env_safe_path would legitimately refuse) and no ':' (which the
   ## PATH prepend below cannot carry). The literal-path guard assertions above cover
   ## assert_env_safe_path's '='-in-path behavior independently of this path.
   PATH="${ord}/fakebin:${PATH}" \
   ORD_CALLS="${ord_calls}" \
   DIST_AI_ROOT_COMPONENT='security-misc' \
   DIST_AI_ROOT_COMPONENT_ROOT="${ord}/comp" \
   DIST_AI_ROOT_HELPER_SCRIPTS="${ord}/hs" \
   bash -- "${lane}" >/dev/null 2>&1 || true
   ## '|| true' is REQUIRED on each PLAIN assignment (no 'local' to mask it): a no-match
   ## grep exits 1, and under errexit+pipefail+inherit_errexit that aborts this whole
   ## script at a bare 'exit 1' with NO 'FAIL' line -- so a legitimately absent install
   ## call (Go yq yielding an empty apt list, or a real ordering regression dropping the
   ## install) would KILL the test instead of REPORTING the failure it exists to catch.
   ## Empty -> hs_before_install false -> clean FAIL. Anchor each match to the leading
   ## '/' of the invoked absolute path so a substring in another logged arg cannot
   ## cross-match the wrong line.
   ord_hs="$(grep -n '/dist-ai-tests-ci-hs-runtime.sh' "${ord_calls}" 2>/dev/null | head -1 | cut -d: -f1 || true)"
   ord_inst="$(grep -n '/dm-apt-install-best-effort' "${ord_calls}" 2>/dev/null | head -1 | cut -d: -f1 || true)"
   hs_before_install() {
      [ -n "${ord_hs}" ] && [ -n "${ord_inst}" ] && [ "${ord_hs}" -lt "${ord_inst}" ]
   }
   check 'hs runtime link runs before component apt install' hs_before_install
else
   printf '%s\n' "note: yq absent; skipping the install-ordering assertion" >&2
fi

## no-op path: a component with no '-tests-root' runner must exit 0 with a loud
## message and reach NO sudo/apt. A fake 'sudo' shim (prepended to PATH, so real
## coreutils still resolve) records any call; it must stay un-triggered -- proving
## the no-op returns before any privileged step.
fakebin="${work}/fakebin"
mkdir --parents -- "${fakebin}"
## sudo_marker is a mktemp path (no quotes/specials), safe to embed as data.
sudo_marker="${work}/sudo-was-called"
printf '%s\n' '#!/bin/bash' "touch -- '${sudo_marker}'" 'exit 0' > "${fakebin}/sudo"
chmod 0755 -- "${fakebin}/sudo"

noop_rc=0
noop_out="$(
   PATH="${fakebin}:${PATH}" \
   DIST_AI_ROOT_COMPONENT='zzz-nonexistent-component' \
   DIST_AI_ROOT_COMPONENT_ROOT="${work}" \
   bash -- "${lane}" 2>&1
)" || noop_rc=$?
check 'no-op component exits 0'              test "${noop_rc}" -eq 0
check 'no-op prints the no-op message'       grep -q 'root lane is a no-op' <<< "${noop_out}"
check 'no-op reaches no sudo'                test ! -e "${sudo_marker}"

if [ "${fail}" -ne 0 ]; then
   printf '%s\n' 'FAIL: dist-ai-root-lane regression test' >&2
   exit 1
fi
printf '%s\n' 'PASS: dist-ai-root-lane regression test'
