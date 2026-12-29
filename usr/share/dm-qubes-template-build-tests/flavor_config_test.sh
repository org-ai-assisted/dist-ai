#!/bin/bash
## flavor / stages are the subject globals this test SETS to drive the sourced functions; they are
## READ only inside those functions (cross-file). branch / repo_url are sourced subject constants.
## shellcheck sees neither assigned here (file-wide).
# shellcheck disable=SC2034,SC2154

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Regression for dm-qubes-template-build's pure logic:
##   - flavor_to_config maps each supported flavor to its qubes-builderv2 example-config:
##       kicksecure-18         -> example-configs/kicksecure.yml
##       whonix-gateway-18     -> example-configs/qubes-os-r4.3.yml
##       whonix-workstation-18 -> example-configs/qubes-os-r4.3.yml
##     and returns non-zero for an unknown flavor (so main() errors instead of building nothing).
##   - write_builder_conf includes the mapped config AND overrides the executor to docker; it
##     injects use-qubes-repo for the whonix flavors (qubes-os-r4.3.yml lacks it) but NOT for
##     kicksecure (kicksecure.yml already sets it).
##   - stages_build_requested recognizes both 'build' and its 'b' alias (so report() finds the rpm).
##   - report() prints its diagnostic (not a silent errexit abort) when the artifacts dir is absent.
## Drives the REAL functions, sourced define-only (the subject's BASH_SOURCE guard skips main()).
## No docker, no network, no git, no root.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

test_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

subject=""
for candidate in "${DM_QUBES_TEMPLATE_BUILD:-}" \
  "${test_dir}/../../bin/dm-qubes-template-build" \
  "/usr/bin/dm-qubes-template-build"; do
  [ -n "${candidate}" ] || continue
  if [ -x "${candidate}" ]; then
    subject="$(readlink --canonicalize -- "${candidate}")"
    break
  fi
done
[ -n "${subject}" ] || {
  printf '%s\n' "FATAL: dm-qubes-template-build not found (set DM_QUBES_TEMPLATE_BUILD)." >&2
  exit 1
}

work="$(mktemp --directory)"
# shellcheck disable=SC2317  ## runs via the EXIT trap
cleanup() { safe-rm --recursive --force -- "${work}"; }
trap cleanup EXIT

# shellcheck disable=SC1090
source "${subject}"

pass=0
fail=0
check() {
  if [ "$2" -eq 0 ]; then
    pass=$((pass + 1))
    printf '%s\n' "PASS: $1"
  else
    fail=$((fail + 1))
    printf '%s\n' "FAIL: $1"
  fi
}

## assert MSG CMD...: pass if CMD succeeds. assert_not: pass if CMD fails.
assert() {
  local msg="$1"
  shift
  if "$@"; then check "${msg}" 0; else check "${msg}" 1; fi
}
assert_not() {
  local msg="$1"
  shift
  if "$@"; then check "${msg}" 1; else check "${msg}" 0; fi
}

## expect_config FLAVOR EXPECTED: flavor_to_config prints EXPECTED and returns 0.
expect_config() {
  local flavor_in="$1" expected="$2" got rc=0
  got="$(flavor_to_config "${flavor_in}")" || rc=$?
  if [ "${rc}" -eq 0 ] && [ "${got}" = "${expected}" ]; then
    check "flavor_to_config ${flavor_in} -> ${expected}" 0
  else
    printf '%s\n' "  got rc=${rc} out='${got}' want='${expected}'" >&2
    check "flavor_to_config ${flavor_in} -> ${expected}" 1
  fi
}

expect_config kicksecure-18 "example-configs/kicksecure.yml"
expect_config whonix-gateway-18 "example-configs/qubes-os-r4.3.yml"
expect_config whonix-workstation-18 "example-configs/qubes-os-r4.3.yml"

assert_not "flavor_to_config rejects unknown flavor" flavor_to_config "not-a-real-flavor"

## stages_build_requested: 'build' and the 'b' alias -> yes; fetch-only -> no.
# shellcheck disable=SC2034  ## stages is read by the sourced stages_build_requested
stages="fetch prep build"
assert "stages_build_requested matches 'build'" stages_build_requested
stages="b"
assert "stages_build_requested matches 'b' alias" stages_build_requested
stages="fetch prep"
assert_not "stages_build_requested rejects fetch-only" stages_build_requested

## main() must refuse 'build' without 'prep' before provision (stubbed: it clones and runs sudo).
## CANARY: it packaged an image prepared by an earlier run from the other --repo.
assert "check_stages accepts stages without build" check_stages
stages="fetch prep build"
assert "check_stages accepts the default stages" check_stages
for build_only in "build" "fetch b"; do
  stages_rc=0
  stages_msg="$(
    # shellcheck disable=SC2317  ## called by the sourced main
    provision() { exit 99; }
    main --repo testers --dir "${work}/co-stages" --stages "${build_only}" 2>&1
  )" || stages_rc=$?
  case "${stages_rc}:${stages_msg}" in
  2:*"'build' needs 'prep'"*)
    check "--stages '${build_only}' is refused" 0
    ;;
  *)
    printf '%s\n' "  got rc=${stages_rc} out='${stages_msg}'" >&2
    check "--stages '${build_only}' is refused" 1
    ;;
  esac
done

## write_builder_conf: kicksecure -> no use-qubes-repo; whonix -> use-qubes-repo injected. dir and
## flavor are the subject globals the function reads.
dir="${work}/co"
mkdir -p -- "${dir}"
conf="${dir}/builder.yml"

# shellcheck disable=SC2034  ## flavor is read by the sourced write_builder_conf / flavor_needs_qubes_repo
flavor="kicksecure-18"
write_builder_conf "example-configs/kicksecure.yml"
assert "kicksecure builder.yml has include:" grep --quiet --line-regexp --fixed-strings "include:" "${conf}"
assert "kicksecure builder.yml includes the mapped config" grep --quiet --fixed-strings "example-configs/kicksecure.yml" "${conf}"
assert "kicksecure builder.yml overrides executor to docker" grep --quiet --fixed-strings "type: docker" "${conf}"
assert "kicksecure builder.yml pins the builder image" grep --quiet --fixed-strings "image: \"qubes-builder-fedora:latest\"" "${conf}"
assert_not "kicksecure builder.yml omits use-qubes-repo" grep --quiet --fixed-strings "use-qubes-repo:" "${conf}"

flavor="whonix-gateway-18"
write_builder_conf "example-configs/qubes-os-r4.3.yml"
assert "whonix builder.yml includes the mapped config" grep --quiet --fixed-strings "example-configs/qubes-os-r4.3.yml" "${conf}"
assert "whonix builder.yml injects use-qubes-repo" grep --quiet --fixed-strings "use-qubes-repo:" "${conf}"
assert "whonix builder.yml overrides executor to docker" grep --quiet --fixed-strings "type: docker" "${conf}"

## report() must PRINT the diagnostic and exit 1 (not abort silently via errexit) when the rpm
## artifacts dir is absent. CANARY: without the find '|| true', the assignment trips errexit and
## report exits 1 with NO output -- report_out would be empty.
flavor="kicksecure-18"
stages="fetch prep build"
dir="${work}/absent-build"
report_rc=0
report_out="$( (report) 2>&1)" || report_rc=$?
case "${report_out}" in
*"no template rpm"*)
  diag_found=0
  ;;
*)
  diag_found=1
  ;;
esac
if [ "${report_rc}" -ne 0 ] && [ "${diag_found}" -eq 0 ]; then
  check "report() prints diagnostic on missing artifacts dir" 0
else
  printf '%s\n' "  rc=${report_rc} out='${report_out}'" >&2
  check "report() prints diagnostic on missing artifacts dir" 1
fi

## clone_or_update must REFUSE to reset --hard an existing fork checkout that has uncommitted
## TRACKED changes (the dirty check runs before any fetch, so this stays offline). CANARY:
## pre-guard code ran straight to 'reset --hard' and would discard the edit instead of refusing.
gitrepo="${work}/dirtyco"
## Neutralize the host's global/system git config so the origin check sees the literal https
## url (a dev-host url.insteadOf would otherwise rewrite 'git remote get-url' to ssh). Production
## build hosts carry no such rewrite, so this mirrors their behavior.
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
git -c init.defaultBranch="${branch}" init --quiet "${gitrepo}"
git -C "${gitrepo}" -c core.hooksPath=/dev/null config user.email ci@example.invalid
git -C "${gitrepo}" -c core.hooksPath=/dev/null config user.name ci
git -C "${gitrepo}" remote add origin "${repo_url}"
printf '%s\n' orig >"${gitrepo}/tracked"
git -C "${gitrepo}" -c core.hooksPath=/dev/null add tracked
git -C "${gitrepo}" -c core.hooksPath=/dev/null commit --quiet -m init
printf '%s\n' changed >>"${gitrepo}/tracked"
dir="${gitrepo}"
clone_rc=0
clone_out="$( (clone_or_update) 2>&1)" || clone_rc=$?
case "${clone_out}" in
*"uncommitted changes to tracked files"*)
  clone_diag=0
  ;;
*)
  clone_diag=1
  ;;
esac
if [ "${clone_rc}" -ne 0 ] && [ "${clone_diag}" -eq 0 ]; then
  check "clone_or_update refuses a dirty tracked checkout" 0
else
  printf '%s\n' "  rc=${clone_rc} out='${clone_out}'" >&2
  check "clone_or_update refuses a dirty tracked checkout" 1
fi

## --- --repo local generators -----------------------------------------------

## expect_fn MSG EXPECTED FN ARGS...: FN prints EXPECTED and returns 0.
expect_fn() {
  local msg="$1" expected="$2"
  shift 2
  local got rc=0
  got="$("$@")" || rc=$?
  if [ "${rc}" -eq 0 ] && [ "${got}" = "${expected}" ]; then
    check "${msg}" 0
  else
    printf '%s\n' "  got rc=${rc} out='${got}' want='${expected}'" >&2
    check "${msg}" 1
  fi
}

expect_fn "flavor_to_component kicksecure-18" "template-kicksecure" flavor_to_component kicksecure-18
expect_fn "flavor_to_component whonix-gateway-18" "template-whonix" flavor_to_component whonix-gateway-18
expect_fn "flavor_to_component whonix-workstation-18" "template-whonix" flavor_to_component whonix-workstation-18
assert_not "flavor_to_component rejects unknown flavor" flavor_to_component "not-a-real-flavor"

expect_fn "flavor_to_fork_url kicksecure-18" \
  "https://github.com/org-ai-assisted/qubes-template-kicksecure" flavor_to_fork_url kicksecure-18
expect_fn "flavor_to_fork_url whonix-gateway-18" \
  "https://github.com/org-ai-assisted/qubes-template-whonix" flavor_to_fork_url whonix-gateway-18

## stages_without_fetch drops the fetch stage (and its 'f' alias), keeping the rest in order.
expect_stages() {
  local msg="$1" expected="$3" got
  stages="$2"
  got="$(stages_without_fetch)"
  if [ "${got}" = "${expected}" ]; then
    check "${msg}" 0
  else
    printf '%s\n' "  got='${got}' want='${expected}'" >&2
    check "${msg}" 1
  fi
}
expect_stages "stages_without_fetch drops 'fetch'" "fetch prep build" "prep build"
expect_stages "stages_without_fetch drops the 'f' alias" "f b" "b"
expect_stages "stages_without_fetch keeps a fetchless list" "prep build" "prep build"

## write_builder_conf gates the fork repoint + insecure-skip-checking on --repo local. CANARY:
## emitting them unconditionally would make EVERY build fetch the fork and skip its verification.
dir="${work}/co-lr"
mkdir -p -- "${dir}"
conf="${dir}/builder.yml"

flavor="kicksecure-18"
local_repo=""
write_builder_conf "example-configs/kicksecure.yml"
assert_not "--repo testers: builder.yml omits +components" \
  grep --quiet --fixed-strings "+components:" "${conf}"
assert_not "--repo testers: builder.yml omits insecure-skip-checking" \
  grep --quiet --fixed-strings "insecure-skip-checking:" "${conf}"
assert_not "--repo testers: builder.yml omits force-fetch" \
  grep --quiet --fixed-strings "force-fetch:" "${conf}"

local_repo=1
write_builder_conf "example-configs/kicksecure.yml"
assert "--repo local: builder.yml repoints to the org-ai-assisted fork" \
  grep --quiet --fixed-strings "url: https://github.com/org-ai-assisted/qubes-template-kicksecure" "${conf}"
assert "--repo local: builder.yml pins the fork branch ai" \
  grep --quiet --fixed-strings "branch: ai" "${conf}"
assert "--repo local: builder.yml skip-checks the fork component" \
  grep --quiet --fixed-strings "insecure-skip-checking:" "${conf}"
assert "--repo local: skip-checking names the component" \
  grep --quiet --fixed-strings -- "- template-kicksecure" "${conf}"
## No force-fetch even WITH --repo local: it re-clones the component during prep/build and wipes
## the injected repo. build() pre-removes the component dir instead (so the fork is still cloned
## fresh). CANARY: a reintroduced force-fetch would silently break the local-repo install.
assert_not "--repo local: builder.yml still omits force-fetch" \
  grep --quiet --fixed-strings "force-fetch:" "${conf}"

## build_local_repo_conf emits a Trusted file:// stanza for the FLAVOR's own derivative, at the
## suite the flavor requires, and fails loud when that derivative's suite is absent (so a build
## never silently falls back to the remote repo). No docker/network needed.
flavor="kicksecure-18"

local_repo_dir="${work}/aptrepo-empty"
mkdir -p -- "${local_repo_dir}"
lr_rc=0
## Subshell: build_local_repo_conf exit()s on the empty path -- contain it, do not abort the test.
(build_local_repo_conf) >/dev/null 2>&1 || lr_rc=$?
if [ "${lr_rc}" -ne 0 ]; then
  check "build_local_repo_conf fails loud on an empty local repo" 0
else
  check "build_local_repo_conf fails loud on an empty local repo" 1
fi

## Populate main + non-free (but NOT contrib): the canonical helper probes residency and must emit
## only populated components, so the stanza lists 'main non-free' and omits the empty contrib.
local_repo_dir="${work}/aptrepo"
for lr_component in main non-free; do
  mkdir -p -- "${local_repo_dir}/kicksecure/dists/local/${lr_component}/binary-amd64"
  printf '%s\n' "Package: x" >"${local_repo_dir}/kicksecure/dists/local/${lr_component}/binary-amd64/Packages"
done
lr_conf="$(build_local_repo_conf)"
case "${lr_conf}" in
*'kicksecure_repository_sources="Types: deb'*'URIs: file:///mnt-local-repo/kicksecure'*'Suites: local'*'Components: main non-free'*'Trusted: yes"'*)
  check "build_local_repo_conf emits a Trusted kicksecure stanza (probed components)" 0
  ;;
*)
  printf '%s\n' "  got='${lr_conf}'" >&2
  check "build_local_repo_conf emits a Trusted kicksecure stanza (probed components)" 1
  ;;
esac
case "${lr_conf}" in
*whonix_repository_sources*)
  printf '%s\n' "  unexpected whonix stanza in '${lr_conf}'" >&2
  check "build_local_repo_conf omits an absent derivative (whonix)" 1
  ;;
*)
  check "build_local_repo_conf omits an absent derivative (whonix)" 0
  ;;
esac

## F3: a kicksecure flavor whose derivative is ABSENT (only whonix published) must FAIL LOUD, not
## silently leave kicksecure to the remote testers repo. CANARY: the per-present-derivative loop
## emitted a whonix stanza and returned 0 here, so the kicksecure hook fell back to remote.
local_repo_dir="${work}/aptrepo-whonix-only"
mkdir -p -- "${local_repo_dir}/whonix/dists/local"
flavor="kicksecure-18"
lr_rc=0
(build_local_repo_conf) >/dev/null 2>&1 || lr_rc=$?
if [ "${lr_rc}" -ne 0 ]; then
  check "build_local_repo_conf fails loud when the flavor's derivative is absent" 0
else
  check "build_local_repo_conf fails loud when the flavor's derivative is absent" 1
fi

## A whonix template installs kicksecure packages too. CANARY: treating an absent local kicksecure
## repo as optional leaves those packages to the remote testers repo without a warning.
flavor="whonix-gateway-18"
lr_rc=0
lr_msg="$( (build_local_repo_conf) 2>&1 >/dev/null)" || lr_rc=$?
case "${lr_rc}:${lr_msg}" in
1:*"no kicksecure 'local' packages"*)
  check "build_local_repo_conf fails loud when a whonix flavor lacks local kicksecure" 0
  ;;
*)
  printf '%s\n' "  got rc=${lr_rc} out='${lr_msg}'" >&2
  check "build_local_repo_conf fails loud when a whonix flavor lacks local kicksecure" 1
  ;;
esac

## The suite is dm's FIXED reprepro codename 'local', never scanned from the repo -- a stray extra
## codename dir must not change it. CANARY: scanning the dists dir could emit Suites: bookworm.
local_repo_dir="${work}/aptrepo-stray-codename"
mkdir -p -- "${local_repo_dir}/kicksecure/dists/bookworm" "${local_repo_dir}/kicksecure/dists/local"
flavor="kicksecure-18"
lr_conf="$(build_local_repo_conf)"
case "${lr_conf}" in
*'Suites: local'*)
  check "build_local_repo_conf uses the fixed 'local' codename" 0
  ;;
*)
  printf '%s\n' "  got='${lr_conf}'" >&2
  check "build_local_repo_conf uses the fixed 'local' codename" 1
  ;;
esac

## A whonix flavor overrides BOTH whonix and kicksecure when both are published locally (the
## whonix template installs kicksecure packages too).
local_repo_dir="${work}/aptrepo-both"
mkdir -p -- "${local_repo_dir}/whonix/dists/local" "${local_repo_dir}/kicksecure/dists/local"
flavor="whonix-gateway-18"
lr_conf="$(build_local_repo_conf)"
case "${lr_conf}" in
*whonix_repository_sources*kicksecure_repository_sources* | *kicksecure_repository_sources*whonix_repository_sources*)
  check "build_local_repo_conf overrides both whonix and kicksecure for a whonix flavor" 0
  ;;
*)
  printf '%s\n' "  got='${lr_conf}'" >&2
  check "build_local_repo_conf overrides both whonix and kicksecure for a whonix flavor" 1
  ;;
esac

## inject_local_repo_conf stages the repo bytes INTO the fetched content (so the executor's
## copy_in carries them into the cage) and writes local-repo.conf beside them. CANARY: without the
## cp loop the hook's bind-mount finds no aptrepo and the template apt has nothing to install from.
flavor="kicksecure-18"
local_repo_dir="${work}/aptrepo-stage"
mkdir -p -- "${local_repo_dir}/kicksecure/dists/local"
printf '%s\n' "marker-kicksecure" >"${local_repo_dir}/kicksecure/dists/local/Release"
dir="${work}/co-inject"
inject_component_dir="${dir}/artifacts/sources/template-kicksecure"
mkdir -p -- "${inject_component_dir}"
inject_local_repo_conf >/dev/null 2>&1
assert "inject stages the derivative repo into the fetched content" \
  test -f "${inject_component_dir}/aptrepo/kicksecure/dists/local/Release"
assert "inject writes local-repo.conf with a file:// stanza" \
  grep --quiet --fixed-strings "file:///mnt-local-repo/kicksecure" "${inject_component_dir}/local-repo.conf"

## A flavor without a derivative mapping must fail. CANARY: an empty list wrote an empty
## local-repo.conf and returned 0, so every package came from the remote repo.
flavor="unmapped-flavor"
lr_rc=0
lr_msg="$( (build_local_repo_conf) 2>&1 >/dev/null)" || lr_rc=$?
case "${lr_rc}:${lr_msg}" in
1:*"no derivatives known for flavor unmapped-flavor"*)
  check "build_local_repo_conf fails loud on a flavor without derivatives" 0
  ;;
*)
  printf '%s\n' "  got rc=${lr_rc} out='${lr_msg}'" >&2
  check "build_local_repo_conf fails loud on a flavor without derivatives" 1
  ;;
esac

## A --repo testers build after a --repo local one in the same --dir must not see the staged local
## repo. The qubesbuilder-cli stub (docker + network) keeps an existing checkout's untracked files,
## as the real 'package fetch' does. CANARY: cleaning only for --repo local leaves both behind.
flavor="kicksecure-18"
stages="fetch"
dir="${work}/co-switch"
switch_component_dir="${dir}/artifacts/sources/template-kicksecure"
mkdir -p -- "${dir}"
printf '%s\n' '#!/bin/bash' 'mkdir -p -- artifacts/sources/template-kicksecure' >"${dir}/qubesbuilder-cli"
chmod +x -- "${dir}/qubesbuilder-cli"
local_repo=1
build >/dev/null 2>&1
assert "--repo local build stages local-repo.conf" test -f "${switch_component_dir}/local-repo.conf"
local_repo=""
build >/dev/null 2>&1
assert "--repo testers build fetches the component" test -d "${switch_component_dir}"
assert_not "--repo testers after --repo local: no local-repo.conf" test -e "${switch_component_dir}/local-repo.conf"
assert_not "--repo testers after --repo local: no staged aptrepo" test -e "${switch_component_dir}/aptrepo"

## CANARY: a component lookup failing inside the rm argument deletes every checkout in artifacts/sources.
flavor="unmapped-flavor"
sibling_component_dir="${dir}/artifacts/sources/template-whonix"
mkdir -p -- "${sibling_component_dir}"
build_rc=0
(build) >/dev/null 2>&1 || build_rc=$?
assert "build refuses a flavor without a component" test "${build_rc}" -eq 1
assert "build with an unmapped flavor keeps the other checkouts" test -d "${sibling_component_dir}"

## --- --repo is mandatory (no silent remote default) ---------------------------------------------
## REGRESSION: a bare build (no --repo) must REFUSE, not silently default to the remote testers repo
## -- the trap that shipped a template built from OUTDATED published packages. resolve_repo() is the
## seam main() runs before any docker/git/root work; it returns 2 (main -> usage) on a missing or
## unknown value, and maps local|testers onto the local_repo gate.
norepo_rc=0
(resolve_repo "") >/dev/null 2>&1 || norepo_rc=$?
assert "no --repo: resolve_repo refuses (returns 2), never a silent default" test "${norepo_rc}" -eq 2
norepo_msg="$(resolve_repo "" 2>&1)" || true
case "${norepo_msg}" in
*REQUIRED*)
  check "no --repo: the error names --repo as REQUIRED" 0
  ;;
*)
  printf '%s\n' "  got: ${norepo_msg}" >&2
  check "no --repo: the error names --repo as REQUIRED" 1
  ;;
esac

bogus_rc=0
(resolve_repo bogus) >/dev/null 2>&1 || bogus_rc=$?
assert "unknown --repo value: resolve_repo refuses (returns 2)" test "${bogus_rc}" -eq 2

local_repo="SENTINEL"
resolve_repo local
assert "--repo local sets the local_repo gate" test "${local_repo}" = 1
local_repo="SENTINEL"
resolve_repo testers
assert "--repo testers clears the local_repo gate" test -z "${local_repo}"

printf '%s\n' "" "flavor_config_test: ${pass} pass, ${fail} fail"
[ "${fail}" -eq 0 ]
