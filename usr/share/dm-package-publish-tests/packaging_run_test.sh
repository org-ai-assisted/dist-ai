#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Runs the unmodified dm-packaging-helper-script for one package, from the version
## bump to the pushed SBOMs, and checks every result. Nothing is stubbed: the
## packages are built with cowbuilder.
##
## Differences to a run by the maintainer:
## - a throwaway copy of the derivative-maker checkout, home folder and signing key
## - all git remotes are local folders. GIT_ALLOW_PROTOCOL makes git refuse any
##   other remote, so nothing can be pushed to GitHub.
## - the APT repositories are new, empty and have no 'SignWith', because reprepro
##   signs with GnuPG
##
## Needs sudo and an existing cowbuilder base for amd64, for example from
## 'dm-image-build --only-packages'. A package that has compiled files needs a base
## for arm64 too.
##
## Usage:
## DERIVATIVE_MAKER_DIR=<checkout> packaging_run_test.sh \
##   --cowbuilder-cache-dir <dir> [--package <name>]

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
shopt -s nullglob
export LC_ALL=C

## stdout, because dist-ai-tests-all shows only that of a failing suite.
fail() {
  printf '%s\n' "FAIL: $*"
  exit 1
}

pass_count=0
pass() {
  pass_count=$(( pass_count + 1 ))
  printf '%s\n' "PASS: $*"
}

cowbuilder_cache_dir=''
package='kicksecure-meta-packages'
while [ "$#" -gt 0 ]; do
  case "$1" in
    --cowbuilder-cache-dir)
      cowbuilder_cache_dir="$2"
      shift 2
      ;;
    --package)
      package="$2"
      shift 2
      ;;
    *)
      fail "unknown option: '$1'"
      ;;
  esac
done

case "${package}" in
  ''|.*|*/*)
    ## A path could leave the throwaway copy.
    fail "not a package name: '${package}'"
    ;;
esac

if [ -z "${cowbuilder_cache_dir}" ]; then
  printf '%s\n' 'SKIP: needs a build host. No --cowbuilder-cache-dir given.'
  ## style-ok: allow-skip: needs an existing cowbuilder base, like dm-reproducible-build-tests
  exit 77
fi
cowbuilder_cache_dir="$(realpath -- "${cowbuilder_cache_dir}")"
[ -d "${cowbuilder_cache_dir}/base.cow_amd64" ] \
  || fail "no cowbuilder base in '${cowbuilder_cache_dir}'"
[ "$(id --user)" != '0' ] || fail 'run this as a normal user with sudo rights'
[ -n "${DERIVATIVE_MAKER_DIR:-}" ] || fail 'DERIVATIVE_MAKER_DIR is not set'
sudo --non-interactive -- test -d /usr || fail 'needs sudo without a password'

codename='trixie-developers'
signer_name='Packaging Test'
signer_email='packaging-test@example.com'
real_home="$(getent passwd "$(id --user)" | cut --delimiter=':' --fields=6)"

## Below the home folder: root may see another /tmp (pam_namespace).
work="$(mktemp --directory --tmpdir="${real_home}" -- .dm-packaging-run-test.XXXXXXXX)"
cow_suffix=".${work##*.}"
# shellcheck disable=SC2317  ## called by the trap
cleanup() {
  sudo --non-interactive -- safe-rm --recursive --force --one-file-system -- \
    "${work}" "${cowbuilder_cache_dir}"/cow.cow_*"${cow_suffix}"
}
trap cleanup EXIT

export HOME="${work}/home"
dm_dir="${HOME}/derivative-maker"
binary_dir="${HOME}/derivative-binary"
result_dir="${binary_dir}/genmkfile-packages-result"
sbom_archive="${HOME}/sourcesown/dist-sbom-packages"
remote_dir="${work}/remotes"
mkdir --parents -- "${HOME}" "${result_dir}" "${remote_dir}" "${work}/tmp" "${work}/srv"
cp --archive --reflink=auto -- "$(realpath -- "${DERIVATIVE_MAKER_DIR}")" "${dm_dir}"

kicksecure_dir="${dm_dir}/packages/kicksecure"
## The environment for everything below. Tests the tools of the checkout, not the
## installed ones, which can be older. Not inherited, so that no setting of the
## caller, such as a real remote, reaches the script.
environment=(
  HOME="${HOME}"
  HOMEVAR="${HOME}"
  USER="$(id --user --name)"
  LOGNAME="$(id --user --name)"
  PATH="${kicksecure_dir}/developer-meta-files/usr/bin:${kicksecure_dir}/genmkfile/usr/bin:${kicksecure_dir}/helper-scripts/usr/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
  HELPER_SCRIPTS_PATH="${kicksecure_dir}/helper-scripts"
  PYTHONPATH="${kicksecure_dir}/helper-scripts/usr/lib/python3/dist-packages"
  PYTHONDONTWRITEBYTECODE='1'
  TERM='dumb'
  LC_ALL='C'
  TMPDIR="${work}/tmp"
  GIT_ALLOW_PROTOCOL='file'
  GIT_TERMINAL_PROMPT='0'
  ## The environment wins over the settings in the copied repositories, which can
  ## name the signing key of the maintainer.
  GIT_CONFIG_COUNT='7'
  GIT_CONFIG_KEY_0='user.name'
  GIT_CONFIG_VALUE_0="${signer_name}"
  GIT_CONFIG_KEY_1='user.email'
  GIT_CONFIG_VALUE_1="${signer_email}"
  GIT_CONFIG_KEY_2='user.signingkey'
  GIT_CONFIG_VALUE_2="${signer_email}"
  GIT_CONFIG_KEY_3='gpg.format'
  GIT_CONFIG_VALUE_3='openpgp'
  GIT_CONFIG_KEY_4='gpg.openpgp.program'
  GIT_CONFIG_VALUE_4="${dm_dir}/help-steps/sq-git-wrapper"
  GIT_CONFIG_KEY_5='commit.gpgsign'
  GIT_CONFIG_VALUE_5='true'
  GIT_CONFIG_KEY_6='tag.gpgsign'
  GIT_CONFIG_VALUE_6='true'
  DEBFULLNAME="${signer_name}"
  DEBEMAIL="${signer_email}"
  SUDO_TO_ROOT='sudo --non-interactive'
  dist_build_apt_codename="${codename}"
  binary_build_folder_dist="${binary_dir}"
  local_apt_repository_base="${work}/srv"
  cowbuilder_cache_dir="${cowbuilder_cache_dir}"
  dist_build_pbuilder_config_file="${binary_dir}/pbuilder.conf"
  make_cow_suffix="${cow_suffix}"
  make_cowbuilder_dist_folder="${result_dir}"
  make_cowbuilder_mirror="${make_cowbuilder_mirror:-http://127.0.0.1:9977/debian}"
  sq_git_policy_file="${HOME}/buildconfig.d/openpgp-policy.toml"
  dist_sbom_packages_dir="${sbom_archive}"
  DM_SBOM_PACKAGES_PUSH_URL="${remote_dir}/dist-sbom-packages.git"
)
run() {
  env --ignore-environment "${environment[@]}" "$@"
}
log_show() {
  printf '%s\n' '--- last lines of the log'
  tail --lines=60 -- "$1"
}

package_dir=''
for project in kicksecure whonix; do
  if [ -d "${dm_dir}/packages/${project}/${package}" ]; then
    package_dir="${dm_dir}/packages/${project}/${package}"
    break
  fi
done
[ -n "${package_dir}" ] || fail "no package '${package}'"

## The copy of a linked worktree still uses the original repository. Changing its
## remotes and branches here would change the original.
for repository_dir in "${dm_dir}" "${package_dir}"; do
  for location in --show-toplevel --absolute-git-dir --git-common-dir; do
    location_dir="$(run git -C "${repository_dir}" rev-parse --path-format=absolute "${location}")"
    location_dir="$(realpath -- "${location_dir}")"
    case "${location_dir}/" in
      "$(realpath -- "${dm_dir}")"/*)
        true
        ;;
      *)
        fail "'${repository_dir#"${HOME}/"}' uses a git folder outside of the copy: '${location_dir}'"
        ;;
    esac
  done
done
[ "$(run git -C "${package_dir}" rev-parse --show-toplevel)" != "$(run git -C "${dm_dir}" rev-parse --show-toplevel)" ] \
  || fail "the submodule of '${package}' is not checked out"

## Creates the signing key and the policy that trusts it.
run "${dm_dir}/help-steps/signing-key-create" > "${work}/key.log" 2>&1 < /dev/null \
  || { log_show "${work}/key.log"; fail 'signing-key-create'; }
[ -f "${HOME}/buildconfig.d/openpgp-policy.toml" ] || fail 'no signing policy created'
run sq cert export --cert-email "${signer_email}" > "${work}/signer.pgp"

run git config --global init.defaultBranch master

## The packaging script checks that these exist.
while IFS= read -r release_tag; do
  run git -C "${dm_dir}" rev-parse --quiet --verify "refs/tags/${release_tag}" >/dev/null \
    || run git -C "${dm_dir}" tag -m '.' -- "${release_tag}"
done < <(sed --quiet --regexp-extended \
  --expression="s/^derivative_version_(old|new)_main='(.*)'\$/\2/p" -- \
  "${dm_dir}/packages/kicksecure/developer-meta-files/usr/bin/dm-packaging-helper-script")

for repository in local remote; do
  sed --in-place --expression='/^SignWith:/d' -- \
    "${dm_dir}/aptrepo_${repository}/${project}/conf/distributions"
done

## The remotes the maintainer has. The script takes the names from its defaults.
while IFS= read -r remote; do
  run git -C "${package_dir}" remote remove "${remote}"
done < <(run git -C "${package_dir}" remote)
remote_list=( "github-${project}" )
case "${package}" in
  icon-pack-dist|initializer-dist|libvirt-dist)
    ## The packaging script does not push these to github-adrelanos.
    true
    ;;
  *)
    remote_list+=( 'github-adrelanos' )
    ;;
esac
for remote in "${remote_list[@]}"; do
  run git init --quiet --bare -- "${remote_dir}/${remote}.git"
  run git -C "${package_dir}" remote add "${remote}" "${remote_dir}/${remote}.git"
done
run git init --quiet --bare -- "${remote_dir}/dist-sbom-packages.git"

## A signed change that needs a new version.
run git -C "${package_dir}" checkout --quiet -B master
## The packaging script pushes every release branch that exists.
while IFS= read -r branch; do
  [ "${branch}" = 'master' ] || run git -C "${package_dir}" branch --quiet -D -- "${branch}"
done < <(run git -C "${package_dir}" for-each-ref --format='%(refname:lstrip=2)' refs/heads)
sed --in-place --expression="s/^Maintainer: .*/Maintainer: ${signer_name} <${signer_email}>/" -- \
  "${package_dir}/debian/control"
run git -C "${package_dir}" commit --quiet --message='Change the maintainer' -- debian/control
version_before="$(dpkg-parsechangelog --file "${package_dir}/debian/changelog" --show-field Version)"

## Args: <log file>
packaging_run() {
  local rc=0
  run timeout --kill-after=60 3600 \
    "${dm_dir}/packages/kicksecure/developer-meta-files/usr/bin/dm-packaging-helper-script" \
    --no-batch --repo "${package}" pkg_need_version_bump_and_pkg_build_and_reprepro_add \
    > "$1" 2>&1 < /dev/null || rc="$?"
  if [ "${rc}" != '0' ]; then
    log_show "$1"
    fail "dm-packaging-helper-script exit code ${rc}"
  fi
}

printf '%s\n' "INFO: packaging '${package}', this builds it for all architectures"
packaging_run "${work}/packaging.log"
pass 'dm-packaging-helper-script exit code 0'

## BEGIN git

version="$(dpkg-parsechangelog --file "${package_dir}/debian/changelog" --show-field Version)"
dpkg --compare-versions "${version}" gt "${version_before}" \
  || fail "version not increased: '${version_before}' -> '${version}'"
[ "$(run git -C "${package_dir}" log -1 --format=%s)" = 'bumped changelog version' ] \
  || fail 'the last commit is not the version bump'
pass "version increased: ${version_before} -> ${version}"

head_commit="$(run git -C "${package_dir}" rev-parse HEAD)"
mapfile -t tag_list < <(run git -C "${package_dir}" tag --points-at HEAD)
[ "${#tag_list[@]}" = '1' ] || fail "expected one tag at the new version: ${tag_list[*]}"
tag_object="$(run git -C "${package_dir}" rev-parse "refs/tags/${tag_list[0]}")"
run git -C "${package_dir}" verify-commit HEAD 2>/dev/null || fail 'commit not signed'
run git -C "${package_dir}" verify-tag "${tag_list[0]}" 2>/dev/null || fail 'tag not signed'
pass "commit and tag '${tag_list[0]}' are signed"

expected_refs="$(printf '%s\n' "${head_commit} refs/heads/master" "${tag_object} refs/tags/${tag_list[0]}")"
for remote in "${remote_list[@]}"; do
  [ "$(run git -C "${remote_dir}/${remote}.git" for-each-ref --format='%(objectname) %(refname)')" = "${expected_refs}" ] \
    || fail "${remote} does not have exactly the new commit and tag"
done
pass "pushed to ${remote_list[*]}: exactly the branch and the tag"

## END git

## BEGIN APT repositories

architecture_list=( amd64 arm64 )
if grep --quiet -- '^X-Private-Trivially-Cross-Buildable: yes$' "${package_dir}/debian/control"; then
  architecture_list=( amd64 arm64 ppc64 ppc64el s390x armhf armel powerpc )
fi

## Args: <codename> <architecture>
repository_list() {
  run derivative_repository_name="${project}" make_reprepro_codename_item="$1" \
    "${dm_dir}/packages/kicksecure/developer-meta-files/usr/bin/dm-reprepro-wrapper" \
    --architecture "$2" list "$1"
}

## The section names the component, for example 'non-free/metapackages'. A binary
## package without a section has that of the source package.
## Args: [binary package], without it: the source package
component_of() {
  local section=''
  if [ -n "${1:-}" ]; then
    section="$(grep-dctrl --no-field-names --field=Package --exact-match "$1" \
      --show-field=Section "${package_dir}/debian/control")"
  fi
  if [ -z "${section}" ]; then
    section="$(grep-dctrl --no-field-names --field=Source --exact-match "${package}" \
      --show-field=Section "${package_dir}/debian/control")"
  fi
  case "${section}" in
    */*)
      printf '%s\n' "${section%%/*}"
      ;;
    *)
      printf '%s\n' 'main'
      ;;
  esac
}

## Args: <Architecture field> <architecture>
architecture_covers() {
  local word
  for word in $1; do
    if [ "${word}" = 'all' ] || run dpkg-architecture --host-arch "$2" --is "${word}"; then
      return 0
    fi
  done
  return 1
}

mapfile -t binary_list < <(grep-dctrl --no-field-names --show-field=Package '' "${package_dir}/debian/control")
[ "${#binary_list[@]}" -gt 0 ] || fail 'debian/control has no packages'
for repository in local "${codename}"; do
  for architecture in "${architecture_list[@]}"; do
    listing="$(repository_list "${repository}" "${architecture}")"
    for binary in "${binary_list[@]}"; do
      binary_architecture="$(grep-dctrl --no-field-names --field=Package --exact-match "${binary}" \
        --show-field=Architecture "${package_dir}/debian/control")"
      component="$(component_of "${binary}")"
      if architecture_covers "${binary_architecture}" "${architecture}"; then
        grep --quiet --fixed-strings --line-regexp -- \
          "${repository}|${component}|${architecture}: ${binary} ${version}" <<< "${listing}" \
          || fail "${repository}: no ${binary} ${version} for ${architecture} in ${component}"
      fi
    done
  done
  listing="$(repository_list "${repository}" source)"
  grep --quiet --fixed-strings --line-regexp -- \
    "${repository}|$(component_of)|source: ${package} ${version}" <<< "${listing}" \
    || fail "${repository}: no source package"
  pass "repository '${repository}': ${#binary_list[@]} packages for ${architecture_list[*]}, and the source"
done

pool="${binary_dir}/aptrepo_remote/${project}/pool"
declare -A signed_count=( [dsc]=0 [buildinfo]=0 [changes]=0 )
while IFS= read -r -d '' file; do
  run sq verify --cleartext --signer-file "${work}/signer.pgp" -- "${file}" \
    > "${work}/verify.log" 2>&1 \
    || { log_show "${work}/verify.log"; fail "signature: ${file##*/}"; }
  extension="${file##*.}"
  signed_count["${extension}"]=$(( signed_count["${extension}"] + 1 ))
done < <(find "${pool}" -type f \
  \( -name '*.dsc' -o -name '*.buildinfo' -o -name '*.changes' \) -print0)
[ "${signed_count[dsc]}" = '1' ] || fail "${signed_count[dsc]} .dsc files, expected 1"

## One build for each architecture that has a package. If all are
## 'Architecture: all', there is only one build.
mapfile -t binary_architecture_list < <(grep-dctrl --no-field-names --show-field=Architecture \
  --field=Package '' "${package_dir}/debian/control")
specific_list=()
for binary_architecture in "${binary_architecture_list[@]}"; do
  [ "${binary_architecture}" = 'all' ] || specific_list+=( "${binary_architecture}" )
done
build_list=()
for architecture in "${architecture_list[@]}"; do
  if architecture_covers "${binary_architecture_list[*]}" "${architecture}"; then
    build_list+=( "${architecture}" )
  fi
done
[ "${#specific_list[@]}" != '0' ] || build_list=( amd64 )
for architecture in "${build_list[@]}"; do
  ## reprepro renames these to the list of the architectures of their packages,
  ## for example 'kloak_0:0.9.3-1_source+arm64.changes'.
  changes_architecture='all'
  if architecture_covers "${specific_list[*]}" "${architecture}"; then
    changes_architecture="${architecture}"
  fi
  [ -n "$(find "${pool}" -type f \( -name "${package}_*+${changes_architecture}.changes" \
    -o -name "${package}_*+${changes_architecture}+*.changes" \))" ] \
    || fail "no .changes file for ${architecture}"
  [ -n "$(find "${pool}" -type f -name "${package}_*_${architecture}.buildinfo")" ] \
    || fail "no .buildinfo file for ${architecture}"
done
for extension in changes buildinfo; do
  [ "${signed_count["${extension}"]}" = "${#build_list[@]}" ] \
    || fail "${signed_count["${extension}"]} .${extension} files, expected ${#build_list[@]}"
done
pass "published and signed: ${signed_count[dsc]} .dsc, ${signed_count[buildinfo]} .buildinfo, ${signed_count[changes]} .changes"

## dscverify needs the files next to the .changes file. reprepro sorts them by
## component.
mkdir -- "${work}/check"
while IFS= read -r -d '' file; do
  cp -- "${file}" "${work}/check/"
done < <(find "${pool}" -type f -print0)
for file in "${work}/check"/*.changes "${work}/check"/*.buildinfo "${work}/check"/*.dsc; do
  run dscverify --no-sig-check "${file}" > "${work}/dscverify.log" 2>&1 \
    || { log_show "${work}/dscverify.log"; fail "checksums: ${file##*/}"; }
  ## dscverify only skips a missing file.
  if grep --quiet --fixed-strings -- 'not present' "${work}/dscverify.log"; then
    log_show "${work}/dscverify.log"
    fail "${file##*/} names a file that is not published"
  fi
done
pass 'the checksums in all signed files match the published files'

## END APT repositories

## BEGIN SBOM

sbom_commit="$(run git -C "${sbom_archive}" rev-parse HEAD)"
[ "$(run git -C "${remote_dir}/dist-sbom-packages.git" for-each-ref --format='%(objectname) %(refname)')" = "${sbom_commit} refs/heads/master" ] \
  || fail 'the SBOM archive is not pushed'
run git -C "${sbom_archive}" verify-commit HEAD 2>/dev/null || fail 'SBOM commit not signed'
sbom_files="$(run git -C "${remote_dir}/dist-sbom-packages.git" ls-tree -r --name-only "${sbom_commit}")"
for binary in "${binary_list[@]}"; do
  grep --quiet --fixed-strings --line-regexp -- "${binary}_${version#*:}_source.cdx.json" <<< "${sbom_files}" \
    || fail "no source SBOM of ${binary}"
  while IFS= read -r -d '' file; do
    file="${file##*/}"
    grep --quiet --fixed-strings --line-regexp -- "${file%.deb}.cdx.json" <<< "${sbom_files}" \
      || fail "no SBOM of ${file}"
  done < <(find "${pool}" -type f -name "${binary}_*.deb" -print0)
done
pass "the SBOM archive is signed and pushed, with an SBOM of every package: $(wc --lines <<< "${sbom_files}") files"

## END SBOM

left_over="$(find "${result_dir}" -mindepth 1 -printf '%P ')"
[ -z "${left_over}" ] || fail "not cleaned up: ${left_over}"
pass 'the build folder is cleaned up'

packaging_run "${work}/packaging-again.log"
[ "$(run git -C "${package_dir}" rev-parse HEAD)" = "${head_commit}" ] \
  || fail 'a second run released the package again'
[ "$(run git -C "${remote_dir}/dist-sbom-packages.git" for-each-ref --format='%(objectname) %(refname)')" = "${sbom_commit} refs/heads/master" ] \
  || fail 'a second run changed the SBOM archive'
pass 'a second run does nothing'

printf '%s\n' '' "${pass_count} pass, 0 fail, 0 skip"
