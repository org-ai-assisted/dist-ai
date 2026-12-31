#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## The package build function of dm-packaging-helper-script must archive the source-level
## and the per-.deb SBOMs, to one directory, and push them, before deb-cleanup. Guards
## against the source-level generator or the push becoming uncalled, which nothing else
## would notice. The push itself: test_pkg_sbom_push.sh.
##
## Drives the REAL functions, extracted with dm-build-step-fn, with their collaborators
## stubbed to record calls. No build, no root, no network.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

if [ -n "${DEVELOPER_META_FILES_DIR:-}" ]; then
  dmf_dir="${DEVELOPER_META_FILES_DIR}"
elif [ -n "${DERIVATIVE_MAKER_DIR:-}" ]; then
  dmf_dir="${DERIVATIVE_MAKER_DIR}/packages/kicksecure/developer-meta-files"
else
  dmf_dir="${HOME}/derivative-maker/packages/kicksecure/developer-meta-files"
fi
subject="${dmf_dir}/usr/bin/dm-packaging-helper-script"
if [ ! -r "${subject}" ]; then
  printf '%s\n' "FATAL: dm-packaging-helper-script not found at '${subject}' (set DEVELOPER_META_FILES_DIR)." >&2
  exit 1
fi
if [ -n "${DIST_AI_DIR:-}" ]; then
  dist_ai_dir="${DIST_AI_DIR}"
else
  dist_ai_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../../.." && pwd)"
fi
tool="${dist_ai_dir}/usr/bin/dm-build-step-fn"
[ -x "${tool}" ] || tool="$(type -P dm-build-step-fn)"

workdir="$(mktemp --directory)"
# shellcheck disable=SC2317  ## runs via the EXIT trap
cleanup() {
  safe-rm --recursive --force -- "${workdir}"
}
trap cleanup EXIT

test_failures=0
pass_count=0
pass() {
  pass_count=$(( pass_count + 1 ))
  printf '%s\n' "PASS: $*"
}
fail() {
  test_failures=$(( test_failures + 1 ))
  printf '%s\n' "FAIL: $*" >&2
}

for function_name in repo_skip repo_is_special dry_run_or_run pkg_sbom_archive pkg_enable_debsign \
  pkg_need_version_bump_and_pkg_build_and_reprepro_add; do
  eval "$("${tool}" --file "${subject}" --fn "${function_name}")"
done

calls="${workdir}/calls"
export calls
mkdir --parents -- "${workdir}/bin" "${workdir}/pkg/debian"
true > "${workdir}/pkg/debian/control"
cat > "${workdir}/bin/dm-sbom-archive" <<'STUB'
#!/bin/bash
printf '%s\n' "dm-sbom-archive $*" >> "${calls}"
exit "${archive_stub_rc:-0}"
STUB
chmod +x -- "${workdir}/bin/dm-sbom-archive"

# shellcheck disable=SC2034,SC2317  ## called and read by the extracted functions
{
  genmkfile() {
    printf '%s\n' "genmkfile $* [${dist_sbom_packages_dir:-}]" >> "${calls}"
    if [ "$1" = "sbom" ]; then
      return "${sbom_stub_rc:-0}"
    fi
    if [ "$1" = "deb-sign-check" ]; then
      return "${sign_check_stub_rc:-0}"
    fi
    if [ "$1" = "deb-pkg" ]; then
      ## printenv: the real genmkfile sees only exported variables.
      printf '%s\n' "debsign $(printenv make_use_debsign) $(printenv make_debsign_opts)" >> "${calls}"
    fi
  }
  log() {
    printf '%s\n' "log $*" >> "${calls}"
  }
  pkg_git_manpages() { true; }
  pkg_git_debinstfile() { true; }
  pkg_need_version_bump_show() { batch_current_package_needs_version_bump='true'; }
  pkg_need_version_bump_do() { printf '%s\n' 'version-bump' >> "${calls}"; }
  has() { [ "${has_stub_rc:-0}" -eq 0 ]; }
  git() {
    printf '%s\n' "git $*" >> "${calls}"
    return "${ls_remote_stub_rc:-0}"
  }
  internal_sbom_push() {
    printf '%s\n' "sbom-push $*" >> "${calls}"
    [ -z "${push_stub_die:-}" ] || die 1 'from the push'
  }
  die() {
    printf '%s\n' "die $*" >> "${calls}"
    exit "$1"
  }
  pkg_set_cross_build_platform_list() { printf '%s\n' 'platform-list' >> "${calls}"; }
}

## Read by the extracted functions.
# shellcheck disable=SC2034
{
  MYDIR="${workdir}/bin"
  derivative_maker_source_code_dir='/demo-dm'
  batch_current_package_reponame='demo'
  batch_meta_dry_run='false'
  dist_apt_repository_folder='/demo-repo'
  DM_SBOM_PACKAGES_PUSH_URL='/demo-push-url'
}
export HOME="${workdir}/home"
unset dist_sbom_packages_dir
default_archive="${HOME}/sourcesown/dist-sbom-packages"

run_build() {
  true > "${calls}"
  ## A background job keeps errexit active, as in the script; on the left of '||'
  ## it would be off.
  (
    cd -- "${workdir}/pkg"
    pkg_need_version_bump_and_pkg_build_and_reprepro_add
  ) >/dev/null 2>&1 &
  build_rc=0
  wait "$!" || build_rc=$?
}

run_build
got="$(grep --extended-regexp 'ls-remote|deb-sign-check|debsign|version-bump|reprepro-add|sbom|deb-cleanup' "${calls}" || true)"
want="git ls-remote -- /demo-push-url
genmkfile deb-sign-check []
version-bump
debsign true -p /demo-dm/help-steps/sq-debsign-wrapper
genmkfile reprepro-add []
genmkfile sbom [${default_archive}]
dm-sbom-archive packages /demo-repo ${default_archive}
sbom-push ${default_archive}
genmkfile deb-cleanup []"
if [ "${build_rc}" -eq 0 ] && [ "${got}" = "${want}" ]; then
  pass "a package build checks the key, signs, archives both SBOM levels to one directory and pushes, before deb-cleanup"
else
  fail "wrong SBOM steps in the package build (rc ${build_rc}): ${got}"
fi

## A failure of either level: the other one still runs, then the build aborts with the
## command that completes the archive, because a rerun of the build skips the package.
for failing in sbom_stub_rc archive_stub_rc; do
  export "${failing}=1"
  run_build
  unset "${failing}"
  if [ "${build_rc}" -ne 0 ] \
    && grep --quiet '^genmkfile sbom ' "${calls}" \
    && grep --quiet '^dm-sbom-archive ' "${calls}" \
    && grep --quiet '^die 1 .*--repo demo pkg_sbom_archive' "${calls}" \
    && ! grep --quiet '^sbom-push ' "${calls}" \
    && ! grep --quiet '^genmkfile deb-cleanup' "${calls}"; then
    pass "${failing}=1: both levels attempted, nothing pushed, then the build aborts"
  else
    fail "${failing}=1: rc ${build_rc}, calls: $(cat -- "${calls}")"
  fi
done

## A 'die' inside the push must not skip the recovery command.
export push_stub_die=1
run_build
unset push_stub_die
if [ "${build_rc}" -ne 0 ] \
  && grep --quiet '^die 1 from the push' "${calls}" \
  && grep --quiet '^die 1 .*--repo demo pkg_sbom_archive' "${calls}" \
  && ! grep --quiet '^genmkfile deb-cleanup' "${calls}"; then
  pass "a failed push aborts the build with the recovery command"
else
  fail "failed push: rc ${build_rc}, calls: $(cat -- "${calls}")"
fi

## The printed recovery command runs pkg_sbom_archive alone: nothing the build
## function sets may be needed.
true > "${calls}"
(
  unset dist_apt_repository_folder derivative_repository_name local_apt_repository_base dist_build_slot
  export batch_current_project_name='Kicksecure'
  cd -- "${workdir}/pkg"
  pkg_sbom_archive
) >/dev/null 2>&1 &
recovery_rc=0
wait "$!" || recovery_rc=$?
if [ "${recovery_rc}" -eq 0 ] \
  && [ "$(head --lines=1 -- "${calls}")" = 'platform-list' ] \
  && grep --quiet "^dm-sbom-archive packages /srv/derivative-maker/$(id --user --name)/aptrepo_local/kicksecure " "${calls}" \
  && grep --quiet --line-regexp --fixed-strings "sbom-push ${default_archive}" "${calls}"; then
  pass "pkg_sbom_archive works on its own"
else
  fail "pkg_sbom_archive on its own: rc ${recovery_rc}, calls: $(cat -- "${calls}")"
fi

## The recovery command with --dry-run.
true > "${calls}"
(
  # shellcheck disable=SC2030,SC2034  ## for this subshell only, read by the extracted functions
  batch_meta_dry_run='true'
  cd -- "${workdir}/pkg"
  pkg_sbom_archive
) >/dev/null 2>&1 &
recovery_rc=0
wait "$!" || recovery_rc=$?
if [ "${recovery_rc}" -eq 0 ] \
  && ! grep --quiet --extended-regexp '^(genmkfile|dm-sbom-archive|sbom-push)' "${calls}"; then
  pass "pkg_sbom_archive with --dry-run changes and pushes nothing"
else
  fail "pkg_sbom_archive with --dry-run: rc ${recovery_rc}, calls: $(cat -- "${calls}")"
fi

## No debsbom: abort before the version bump, which pushes a signed tag.
export has_stub_rc=1
run_build
unset has_stub_rc
if [ "${build_rc}" -ne 0 ] \
  && grep --quiet '^die 1 debsbom is not installed' "${calls}" \
  && ! grep --quiet --extended-regexp '^(version-bump|genmkfile)' "${calls}"; then
  pass "missing debsbom aborts before the version bump and the build"
else
  fail "missing debsbom: rc ${build_rc}, calls: $(cat -- "${calls}")"
fi

## Unreachable SBOM repository: same.
export ls_remote_stub_rc=128
run_build
unset ls_remote_stub_rc
if [ "${build_rc}" -ne 0 ] \
  && grep --quiet '^die 1 SBOM repository .* is not reachable' "${calls}" \
  && ! grep --quiet --extended-regexp '^(version-bump|genmkfile)' "${calls}"; then
  pass "an unreachable SBOM repository aborts before the version bump and the build"
else
  fail "unreachable SBOM repository: rc ${build_rc}, calls: $(cat -- "${calls}")"
fi

## No usable signing key: same.
export sign_check_stub_rc=1
run_build
unset sign_check_stub_rc
if [ "${build_rc}" -ne 0 ] \
  && grep --quiet '^die 1 Cannot sign packages' "${calls}" \
  && ! grep --quiet --extended-regexp '^(version-bump|genmkfile deb-pkg)' "${calls}"; then
  pass "a missing signing key aborts before the version bump and the build"
else
  fail "missing signing key: rc ${build_rc}, calls: $(cat -- "${calls}")"
fi

printf '%s\n' "${pass_count} pass, ${test_failures} fail, 0 skip"
[ "${test_failures}" -eq 0 ]
