#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Pins dm-whonix-pair's --local-repo contract (the functional CLI/inst fast-local-upgrade seam):
##   - --local-repo kicksecure|whonix parses; an unknown/absent value is REJECTED (SETUP_RC).
##   - it is REJECTED (SETUP_RC) in leak mode AND in functional GUI -- repo-add-local needs root,
##     which only the split-free CLI edition's `user` has; never a silent skip. Accepted only with
##     --mode functional --interface cli.
##   - functional CLI: boot_workstation_user ATTACHES the 'shared' repo via dm-shared-apt-repo
##     (host-side, before startvm), and ws_func_enable_local_repo runs repo-add-local in-guest as
##     `user` over vbox-exec-local. Asserted BEHAVIORALLY with stubs that record the delegated argv.
## Sources the REAL script define-only (EOF guard); no VM, no root.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

here="$(cd -- "$(dirname -- "$(readlink --canonicalize -- "$0")")" && pwd)"
tool="${here}/../../bin/dm-whonix-pair"
[ -x "${tool}" ] || { printf '%s\n' "FAIL: dm-whonix-pair not found at ${tool}" >&2; exit 1; }

# shellcheck source=../../bin/dm-whonix-pair
source "${tool}"

## Pre-flight (R-091): ws_func_enable_local_repo needs the local-apt-repo stanza generators --
## local_apt_repo_sources_stanza (helper-scripts local-apt-repo-sources.bsh, resolved via
## HELPER_SCRIPTS_PATH) and local_apt_repo_base_stanza (dist-ai local-apt-repo-base.bsh). The
## dist-ai-tests-all wire exports HELPER_SCRIPTS_PATH at the checkout; a direct/bare runner
## invocation without it leaves the generators unloaded. A REQUIRED dependency's absence is a
## FATAL env bug surfaced LOUD and EARLY here (exit 1) -- NOT discovered lazily mid-run as an
## opaque SETUP_RC=2 abort deep inside the function (which the runner would conflate with a real
## test FAILURE). Mirrors the generator check the function itself makes.
if [ "$(type -t local_apt_repo_sources_stanza)" != 'function' ] \
   || [ "$(type -t local_apt_repo_base_stanza)" != 'function' ]; then
   printf '%s\n' "FATAL: local-apt-repo stanza generators not loaded -- set HELPER_SCRIPTS_PATH to the helper-scripts checkout (dist-ai-tests-all wires this) or install helper-scripts, and ensure dist-ai local-apt-repo-base.bsh is resolvable. Required dependency, not an optional target." >&2
   exit 1
fi

pass=0
fail=0
assert() {
   local label="$1"
   shift
   if "$@"; then
      pass=$(( pass + 1 )); printf '%s\n' "PASS: ${label}"
   else
      fail=$(( fail + 1 )); printf '%s\n' "FAIL: ${label}"
   fi
}

## --- parse contract ---
assert "local_repo defaults empty" test -z "${local_repo}"

local_repo=''
parse_args --local-repo whonix
assert "--local-repo whonix parses" test "${local_repo}" = 'whonix'

local_repo=''
parse_args --local-repo kicksecure
assert "--local-repo kicksecure parses" test "${local_repo}" = 'kicksecure'

## an unknown value is REJECTED (SETUP_RC=2); die exits, so run in a subshell + capture rc.
bogus_rc=0
( parse_args --local-repo bogus ) >/dev/null 2>&1 || bogus_rc=$?
assert "--local-repo bogus rejected (SETUP_RC)" test "${bogus_rc}" -eq 2

## --local-repo with NO value must fail SETUP_RC (2), not crash with a bare $2-unbound.
noval_rc=0
( parse_args --local-repo ) >/dev/null 2>&1 || noval_rc=$?
assert "--local-repo with no value rejected (SETUP_RC)" test "${noval_rc}" -eq 2

## --local-repo-base (the orchestrator-passed share host path) parses into local_repo_base.
assert "local_repo_base defaults empty" test -z "${local_repo_base}"
local_repo_base=''
parse_args --local-repo-base /srv/derivative-maker/SLOT
assert "--local-repo-base parses" test "${local_repo_base}" = '/srv/derivative-maker/SLOT'
baseval_rc=0
( parse_args --local-repo-base ) >/dev/null 2>&1 || baseval_rc=$?
assert "--local-repo-base with no value rejected (SETUP_RC)" test "${baseval_rc}" -eq 2

## --- mode/interface gate: stub both drivers + skip the VM lock, drive main ---
export DM_VM_LOCK_HELD=1
# shellcheck disable=SC2317  ## called indirectly via main
main_functional() { return 0; }
# shellcheck disable=SC2317  ## called indirectly via main
main_functional_cli() { return 0; }

## leak + --local-repo -> rejected with the gate message (NOT a bare "unknown argument").
leak_out=''
leak_rc=0
leak_out="$( main --mode leak --local-repo whonix 2>&1 )" || leak_rc=$?
assert "leak + --local-repo rejected (SETUP_RC)" test "${leak_rc}" -eq 2
assert "leak rejection names the functional+cli constraint" \
   grep -q 'valid only with --mode functional' <<< "${leak_out}"

## functional GUI + --local-repo -> rejected (user cannot obtain root under the split).
gui_rc=0
( main --mode functional --interface gui --local-repo whonix ) >/dev/null 2>&1 || gui_rc=$?
assert "functional GUI + --local-repo rejected (SETUP_RC)" test "${gui_rc}" -eq 2

## functional CLI + --local-repo -> accepted (dispatch reaches the stubbed CLI driver, rc 0).
cli_rc=0
main --mode functional --interface cli --local-repo whonix >/dev/null 2>&1 || cli_rc=$?
assert "functional CLI + --local-repo accepted" test "${cli_rc}" -eq 0

## --- behavioral: attach (host) + in-guest enable, via stubs that record the delegated argv ---
rec_attach="$(mktemp)"
rec_exec="$(mktemp)"
shared_stub="$(mktemp)"
exec_stub="$(mktemp)"
## Fixture mirror the stub's cache-path points at: ALL THREE Debian base suites resident (the enable
## requires trixie + trixie-updates + trixie-security -- an incomplete mirror is INCONCLUSIVE), each
## with main resident via the compressed index.
host_cache_fixture="$(mktemp --directory)"
hc_mh="$(printf '%s' mainidx | sha256sum | cut -d' ' -f1)"
for hc_spec in debian:trixie debian:trixie-updates debian-security:trixie-security; do
   hc_nick="${hc_spec%%:*}"
   hc_suite="${hc_spec#*:}"
   mkdir --parents -- "${host_cache_fixture}/${hc_nick}/dists/${hc_suite}/main/binary-amd64"
   printf '%s' idx > "${host_cache_fixture}/${hc_nick}/dists/${hc_suite}/main/binary-amd64/Packages.gz"
   printf '%s\n' "SHA256:" " ${hc_mh} 123 main/binary-amd64/Packages" \
      > "${host_cache_fixture}/${hc_nick}/dists/${hc_suite}/InRelease"
done
## Per-member derivative local-repo fixtures the stub's 'repo-path' resolves to. The enable reads
## component residency from the HOST repo path (the guest mount is unreadable here): kicksecure is a
## full base repo (main+contrib+non-free populated); whonix carries ONLY main, with 0-byte contrib/
## non-free Packages (reprepro's configured-but-unpopulated components) -- those MUST be dropped or
## apt hard-fails fetching the empty index over the file: + vboxsf path.
member_repo_fixture="$(mktemp --directory)"
for mr_comp in main contrib non-free; do
   mkdir --parents -- "${member_repo_fixture}/kicksecure/dists/local/${mr_comp}/binary-amd64"
   printf '%s' 'xxxx' > "${member_repo_fixture}/kicksecure/dists/local/${mr_comp}/binary-amd64/Packages"
done
for mr_comp in main contrib non-free; do
   mkdir --parents -- "${member_repo_fixture}/whonix/dists/local/${mr_comp}/binary-amd64"
   if [ "${mr_comp}" = 'main' ]; then
      printf '%s' 'xxxx' > "${member_repo_fixture}/whonix/dists/local/${mr_comp}/binary-amd64/Packages"
   else
      true > "${member_repo_fixture}/whonix/dists/local/${mr_comp}/binary-amd64/Packages"
   fi
done
# shellcheck disable=SC2317  ## runs via the EXIT trap
cleanup() { safe-rm --recursive --force -- "${rec_attach}" "${rec_exec}" "${shared_stub}" "${exec_stub}" "${host_cache_fixture}" "${member_repo_fixture}"; }
trap cleanup EXIT

## Stub dm-shared-apt-repo: print the host-read mirror path (cache-path) and the guest URI root
## (guest-cache-path) on stdout so the host-side source generation resolves; record everything else
## (attach ...) with its orchestrator-pinned LOCAL_APT_REPOSITORY_BASE so the slot pin is asserted.
cat > "${shared_stub}" <<STUB
#!/bin/bash
case "\$1" in
  cache-path) printf 'cachepath-base=%s\n' "\${LOCAL_APT_REPOSITORY_BASE:-}" >> "\${REC_ATTACH}"; printf '%s\n' '${host_cache_fixture}' ;;
  guest-cache-path) printf '%s\n' '/mnt/shared/aptcache' ;;
  repo-path) printf 'repo-path member=%s\n' "\$2" >> "\${REC_ATTACH}"; printf '%s\n' '${member_repo_fixture}/'"\$2" ;;
  *) printf 'base=%s args=%s\n' "\${LOCAL_APT_REPOSITORY_BASE:-}" "\$*" >> "\${REC_ATTACH}" ;;
esac
exit 0
STUB
cat > "${exec_stub}" <<'STUB'
#!/bin/bash
printf '%s\n' "$*" >> "${REC_EXEC}"
exit 0
STUB
chmod +x "${shared_stub}" "${exec_stub}"
export REC_ATTACH="${rec_attach}" REC_EXEC="${rec_exec}"
## Read as globals by the sourced boot_workstation_user / gc_run (invisible to shellcheck).
# shellcheck disable=SC2034
DM_SHARED_APT_REPO="${shared_stub}"
# shellcheck disable=SC2034
VBOX_EXEC_LOCAL="${exec_stub}"

## boot_workstation_user's VM-side steps are not under test here -- stub them so only the attach
## delegation runs; VBOXMANAGE is a no-op so startvm succeeds.
# shellcheck disable=SC2034  ## read as a global by the sourced boot_workstation_user
VBOXMANAGE='true'
# shellcheck disable=SC2317  ## called indirectly by boot_workstation_user
restore_fresh() { :; }
# shellcheck disable=SC2317  ## called indirectly by boot_workstation_user
wait_guestcontrol_ready() { return 0; }
# shellcheck disable=SC2034  ## read as ${ws}/${gw} inside the sourced functions
ws='TESTWS'
# shellcheck disable=SC2034
gw='TESTGW'
local_repo='whonix'
## With a base pinned by the orchestrator, the attach must receive it as LOCAL_APT_REPOSITORY_BASE
## so the account-run attach maps THAT slotted repo, not a re-derived slot-less path.
local_repo_base='/srv/derivative-maker/SLOT'
boot_workstation_user >/dev/null 2>&1
assert "boot_workstation_user attaches the shared repo via dm-shared-apt-repo" \
   grep -q 'args=attach TESTWS' "${rec_attach}"
assert "attach receives the orchestrator-pinned LOCAL_APT_REPOSITORY_BASE" \
   grep -q 'base=/srv/derivative-maker/SLOT ' "${rec_attach}"

## With NO base (non-slotted single-session host), the attach still runs, but with an EMPTY
## LOCAL_APT_REPOSITORY_BASE -- dm-shared-apt-repo then derives the path from the env.
true > "${rec_attach}"
local_repo_base=''
boot_workstation_user >/dev/null 2>&1
assert "no base -> attach runs with an empty LOCAL_APT_REPOSITORY_BASE (env-derived)" \
   grep -q 'base= args=attach TESTWS' "${rec_attach}"
local_repo_base='/srv/derivative-maker/SLOT'

ws_func_enable_local_repo >/dev/null 2>&1
assert "enable writes the generated local sources into the dedicated guest dir" \
   grep -q 'sources.list.d.localtest/local-apt-repo.sources' "${rec_exec}"
assert "enable updates apt pointed at the local sources ONLY (sourceparts + sourcelist=/dev/null)" \
   grep -q -- '-o Dir::Etc::sourceparts=/etc/apt/sources.list.d.localtest -o Dir::Etc::sourcelist=/dev/null' "${rec_exec}"
assert "enable reads the vboxsf mirror as root (APT::Sandbox::User=root, _apt cannot read it)" \
   grep -q -- '-o APT::Sandbox::User=root' "${rec_exec}"
assert "enable runs it as the boot user role" \
   grep -q -- '--role user' "${rec_exec}"
assert "enable policy-checks the derivative local repo is live" \
   grep -q 'aptrepo_local/whonix' "${rec_exec}"
assert "enable resolves the host cache under the orchestrator-pinned base (slot-threaded, not slot-less)" \
   grep -q 'cachepath-base=/srv/derivative-maker/SLOT' "${rec_attach}"

## CHAIN: a whonix WS installs from BOTH the kicksecure base repo AND the whonix repo, so
## dm-release-run passes --local-repo-chain "kicksecure whonix". Enable must emit a 'local' source
## AND a policy check for EVERY chain member -- a derivative dropping the kicksecure base silently
## upgrades from an incomplete set.
true > "${rec_exec}"
local_repo_chain='kicksecure whonix'
ws_func_enable_local_repo >/dev/null 2>&1
assert "chain enable writes the kicksecure base local source" \
   grep -q 'aptrepo_local/kicksecure' "${rec_exec}"
assert "chain enable writes the whonix local source" \
   grep -q 'aptrepo_local/whonix' "${rec_exec}"
## The enable reads each member's component residency from the HOST repo path (resolved via
## 'repo-path <member>'); the guest mount is unreadable here. Decode the base64 sources blob and
## assert the REGRESSION: whonix drops its 0-byte contrib/non-free (apt hard-fails on an empty
## component over file:+vboxsf), kicksecure keeps all populated components.
assert "chain enable resolves each member host repo via repo-path" \
   grep -q 'repo-path member=whonix' "${rec_attach}"
chain_b64="$(sed -n "s/.*printf %s '\\([A-Za-z0-9+/=]*\\)'.*/\\1/p" "${rec_exec}" | tail -1)"
chain_decoded="$(printf '%s' "${chain_b64}" | base64 --decode)"
whonix_comp="$(grep -A2 'aptrepo_local/whonix$' <<< "${chain_decoded}" | sed -n 's/^Components: //p')"
ks_comp="$(grep -A2 'aptrepo_local/kicksecure$' <<< "${chain_decoded}" | sed -n 's/^Components: //p')"
assert "chain enable: whonix stanza drops empty contrib/non-free (Components: main)" \
   test "${whonix_comp}" = 'main'
assert "chain enable: kicksecure stanza keeps all populated components" \
   test "${ks_comp}" = 'contrib main non-free'
## an untrusted chain token never reaches a path/grep -- rejected SETUP_RC before any guest op.
badchain_rc=0
local_repo_chain='kicksecure whonix; rm -rf /'
( ws_func_enable_local_repo ) >/dev/null 2>&1 || badchain_rc=$?
assert "chain enable rejects an invalid member token (SETUP_RC)" test "${badchain_rc}" -eq 2
local_repo_chain=''

## CANARY (fix D): an INCOMPLETE mirror (a base suite missing) must be INCONCLUSIVE (SETUP_RC), never
## a pass -- check 3 upgrades from local-ONLY sources, so a missing trixie-security would otherwise
## SILENTLY exclude security updates. Drop debian-security and re-run enable; expect rc 2 BEFORE the
## guest apt ops (host_cache_fixture is not used after this).
safe-rm --recursive --force -- "${host_cache_fixture}/debian-security"
dmiss_rc=0
( ws_func_enable_local_repo ) >/dev/null 2>&1 || dmiss_rc=$?
assert "enable FAILS SETUP_RC when a base suite (trixie-security) is missing from the mirror" \
   test "${dmiss_rc}" -eq 2

## with --local-repo UNSET, boot_workstation_user must NOT attach (byte-unchanged path).
true > "${rec_attach}"
local_repo=''
boot_workstation_user >/dev/null 2>&1
assert "no --local-repo -> boot_workstation_user does not attach a share" \
   test ! -s "${rec_attach}"

## --- #1: ws_func_verify_local_repo_installed force-installs the local payload and asserts it is
##     actually installed (a same-version rebuild is a check-3 NO-OP -> false green otherwise).
##     EXECUTE the real guest snippet against stub apt-get/dpkg-query/dsudo + a fixture Packages, so
##     the shell logic is tested, not just the command string. ---
vstub="$(mktemp --directory)"
# shellcheck disable=SC2317  ## runs via the EXIT trap
cleanup_all() { cleanup; safe-rm --recursive --force -- "${vstub}"; }
trap cleanup_all EXIT

## Fixture local Packages at the exact in-guest path the snippet reads.
pkgs_dir="${vstub}/mnt/aptrepo_local/whonix/dists/local/main/binary-amd64"
mkdir --parents -- "${pkgs_dir}"
cat > "${pkgs_dir}/Packages" <<'EOF'
Package: anon-apps-config
Version: 7:18.1-1
Architecture: all

Package: whonix-gw-network-conf
Version: 3:18.2-1
Architecture: all
EOF

## Stub tools on PATH: dpkg-query reads an installed-version map; apt-get records argv + succeeds;
## dsudo execs the rest.
stub_bin="${vstub}/bin"
mkdir --parents -- "${stub_bin}"
cat > "${stub_bin}/dpkg-query" <<'STUB'
#!/bin/bash
fmt=""; name=""
for a in "$@"; do
   case "$a" in -f=*) fmt="${a#-f=}" ;; -*) : ;; *) name="$a" ;; esac
done
ver="$(awk -v n="${name}" '$1==n{print $2}' "${DPKG_MAP}")"
[ -n "${ver}" ] || exit 1
case "${fmt}" in
   *Status*) printf 'install ok installed\n' ;;
   *Version*) printf '%s\n' "${ver}" ;;
esac
STUB
cat > "${stub_bin}/apt-get" <<'STUB'
#!/bin/bash
printf '%s\n' "$*" >> "${APT_LOG}"
exit 0
STUB
cat > "${stub_bin}/dsudo" <<'STUB'
#!/bin/bash
exec "$@"
STUB
chmod +x "${stub_bin}/dpkg-query" "${stub_bin}/apt-get" "${stub_bin}/dsudo"

## gc_run: capture the guest command, then EXECUTE it (so the real snippet logic runs here).
# shellcheck disable=SC2317  ## called indirectly by ws_func_verify_local_repo_installed
gc_run() { printf '%s' "$2" > "${GC_CMD}"; bash -c "$2"; }  ## style-ok: lpe-untrusted-source-eval -- test payload under a *-tests suite, not an installed root surface; the root-guard is exercised by the test, no non-root trigger

export PATH="${stub_bin}:${PATH}"
export DPKG_MAP="${vstub}/dpkg.map"
export APT_LOG="${vstub}/apt.log"
export GC_CMD="${vstub}/gc.cmd"
# shellcheck disable=SC2034  ## read as globals by the sourced function
GUEST_SHARE_MOUNT="${vstub}/mnt"
# shellcheck disable=SC2034
local_repo='whonix'

## PASS: both local packages installed at the local versions -> verification succeeds, and apt-get
## force-reinstalled them from the 'local' suite.
true > "${APT_LOG}"
printf '%s\n' 'anon-apps-config 7:18.1-1' 'whonix-gw-network-conf 3:18.2-1' > "${DPKG_MAP}"
v_rc=0
( ws_func_verify_local_repo_installed ) >/dev/null 2>&1 || v_rc=$?
assert "verify passes when the local payloads are installed at the local versions" test "${v_rc}" -eq 0
assert "verify force-reinstalls from the local suite (--reinstall -t local)" \
   grep -q -- 'install --reinstall --yes --allow-downgrades -t local' "${APT_LOG}"
assert "verify force-installs the exact local version" \
   grep -q -- 'anon-apps-config=7:18.1-1' "${APT_LOG}"
assert "the generated guest command is syntactically valid" bash -n "${GC_CMD}"

## MISMATCH: an installed package reports a DIFFERENT version than the local build -> INCONCLUSIVE
## (SETUP_RC), never a PASS. This is the false-green the finding closes.
printf '%s\n' 'anon-apps-config 7:18.1-1' 'whonix-gw-network-conf 9:99.9-9' > "${DPKG_MAP}"
mm_rc=0
( ws_func_verify_local_repo_installed ) >/dev/null 2>&1 || mm_rc=$?
assert "verify FAILS SETUP_RC on an installed-vs-local version mismatch" test "${mm_rc}" -eq 2

## NONE installed: no local-repo package is on the system -> INCONCLUSIVE, not a vacuous PASS.
true > "${DPKG_MAP}"
none_rc=0
( ws_func_verify_local_repo_installed ) >/dev/null 2>&1 || none_rc=$?
assert "verify FAILS SETUP_RC when no local-repo package is installed" test "${none_rc}" -eq 2

## CHAIN: with --local-repo-chain "kicksecure whonix" the verify reads BOTH members' Packages indices
## and reinstalls payloads from EACH, so a locally-built kicksecure package (security-misc, ...) is
## version-matched too -- not just the whonix build.
ks_dir="${vstub}/mnt/aptrepo_local/kicksecure/dists/local/main/binary-amd64"
mkdir --parents -- "${ks_dir}"
cat > "${ks_dir}/Packages" <<'EOF'
Package: security-misc
Version: 3:18.3-1
Architecture: all
EOF
true > "${APT_LOG}"
printf '%s\n' 'anon-apps-config 7:18.1-1' 'whonix-gw-network-conf 3:18.2-1' 'security-misc 3:18.3-1' > "${DPKG_MAP}"
# shellcheck disable=SC2034  ## read as a global by the sourced ws_func_verify_local_repo_installed
local_repo_chain='kicksecure whonix'
cv_rc=0
( ws_func_verify_local_repo_installed ) >/dev/null 2>&1 || cv_rc=$?
assert "chain verify passes with both members' payloads installed at the local versions" test "${cv_rc}" -eq 0
assert "chain verify force-installs the kicksecure base payload" \
   grep -q -- 'security-misc=3:18.3-1' "${APT_LOG}"
assert "chain verify force-installs the whonix payload" \
   grep -q -- 'anon-apps-config=7:18.1-1' "${APT_LOG}"

## SKIP CLASS: force-reinstalling the guest-additions installer (vm-config-dist) tears down the
## guestcontrol channel this very command runs over, and a *-dkms reinstall rebuilds kernel modules
## needing headers the guest may lack -- so both are EXCLUDED from the reinstall set (their provenance
## rode check 3's upgrade). The normal payloads still reinstall and the verdict stays PASS.
## On the pre-fix code vm-config-dist WAS reinstalled, so the exclusion assertions FAIL there.
cat > "${ks_dir}/Packages" <<'EOF'
Package: security-misc
Version: 3:18.3-1
Architecture: all

Package: vm-config-dist
Version: 3:18.5-1
Architecture: all

Package: tirdad-dkms
Version: 0:0.0.9-1
Architecture: all
EOF
true > "${APT_LOG}"
printf '%s\n' 'anon-apps-config 7:18.1-1' 'whonix-gw-network-conf 3:18.2-1' 'security-misc 3:18.3-1' 'vm-config-dist 3:18.5-1' 'tirdad-dkms 0:0.0.9-1' > "${DPKG_MAP}"
sk_rc=0
( ws_func_verify_local_repo_installed ) >/dev/null 2>&1 || sk_rc=$?
## succeed when <pattern> is ABSENT from <file> -- for the exclusion assertions below.
grep_absent() { ! grep --quiet --fixed-strings -- "$1" "$2"; }
assert "skip-class verify still PASSES" test "${sk_rc}" -eq 0
assert "verify does NOT force-reinstall the guest-additions installer (vm-config-dist)" \
   grep_absent vm-config-dist "${APT_LOG}"
assert "verify does NOT force-reinstall a dkms package (tirdad-dkms)" \
   grep_absent tirdad-dkms "${APT_LOG}"
assert "verify STILL force-reinstalls the normal kicksecure payload (security-misc)" \
   grep --quiet --fixed-strings -- 'security-misc=3:18.3-1' "${APT_LOG}"

## EPOCH: the local Packages index records an explicit zero epoch (tirdad '0:0.3.5-1') that
## dpkg-query NORMALIZES away in its output ('0.3.5-1'). The two are the SAME installed version;
## a string '=' false-fails the whole lane INCONCLUSIVE. Verify must compare Debian versions, not
## strings. On the pre-fix string-compare code this PASS assertion FAILS (verify exits SETUP_RC).
cat > "${ks_dir}/Packages" <<'EOF'
Package: security-misc
Version: 3:18.3-1
Architecture: all

Package: tirdad
Version: 0:0.3.5-1
Architecture: all
EOF
true > "${APT_LOG}"
## dpkg-query reports tirdad WITHOUT the implicit zero epoch, exactly as the real tool does.
printf '%s\n' 'anon-apps-config 7:18.1-1' 'whonix-gw-network-conf 3:18.2-1' 'security-misc 3:18.3-1' 'tirdad 0.3.5-1' > "${DPKG_MAP}"
ep_rc=0
( ws_func_verify_local_repo_installed ) >/dev/null 2>&1 || ep_rc=$?
assert "verify PASSES when dpkg-query drops an explicit zero epoch (0:0.3.5-1 == 0.3.5-1)" \
   test "${ep_rc}" -eq 0
assert "verify force-reinstalls the zero-epoch payload at its indexed version" \
   grep --quiet --fixed-strings -- 'tirdad=0:0.3.5-1' "${APT_LOG}"

printf '%s\n' "" "${pass} pass, ${fail} fail, 0 skip"
[ "${fail}" -eq 0 ] || exit 1
