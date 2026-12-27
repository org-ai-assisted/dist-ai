#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## dm-git-commit-checkout-latest must merge the commit it verified, even if
## another fetch moves origin/master in between.
##
## Runs the REAL script with HOME pointing to a throwaway derivative-maker
## repository. Signatures are real (throwaway ssh key). No root, no network.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

# shellcheck disable=SC2034  # read by the sourced fragment
dm_helper_allow_installed='true'
dm_helper_dir="$(cd -- "$(dirname -- "$(readlink --canonicalize -- "$0")")" && pwd)"
# shellcheck source=../dist-ai-tests-common/dm-helper-source.bash
source "${dm_helper_dir}/../dist-ai-tests-common/dm-helper-source.bash"
# shellcheck source=../dist-ai-tests-common/git-ssh-signing.bash
source "${dm_helper_dir}/../dist-ai-tests-common/git-ssh-signing.bash"

## Provided by the sourced fragment.
# shellcheck disable=SC2154
checkout_latest="$(dirname -- "$(readlink --canonicalize -- "${subject}")")/dm-git-commit-checkout-latest"

workdir="$(mktemp --directory)"
# shellcheck disable=SC2317  # reached only via the EXIT trap
cleanup() {
  safe-rm --recursive --force -- "${workdir}"
}
trap cleanup EXIT
git_ssh_signing_setup "${workdir}"

origin="${workdir}/origin"
repo="${workdir}/home/derivative-maker"
git init --quiet --initial-branch=master "${origin}"
mkdir --parents -- "${origin}/help-steps"
cat > "${origin}/help-steps/pre" <<'PRE'
red='' bold='' reset=''
error() {
  printf '%s\n' "ERROR: $*" >&2
  exit 1
}
PRE
git -C "${origin}" add -- help-steps/pre
git -C "${origin}" commit --quiet --gpg-sign --message base
git -C "${origin}" tag --sign --message=. v1
git clone --quiet "${origin}" "${repo}"
git -C "${origin}" commit --quiet --gpg-sign --allow-empty --message signed
signed_commit="$(git -C "${origin}" rev-parse HEAD)"

## Runs the real git. Right after the verification, origin/master moves.
real_git="$(type -P git)"
mkdir -- "${workdir}/bin"
cat > "${workdir}/bin/git" <<WRAPPER
#!/bin/bash
set -o errexit
"${real_git}" "\$@"
if [[ " \$* " == *' verify-commit '* ]]; then
  moved="\$("${real_git}" commit-tree -m unsigned -p "${signed_commit}" 'HEAD^{tree}')"
  "${real_git}" update-ref refs/remotes/origin/master "\${moved}"
  printf '%s\n' "\${moved}" > "${workdir}/moved"
fi
WRAPPER
chmod +x -- "${workdir}/bin/git"

rc=0
HOME="${workdir}/home" PATH="${workdir}/bin:${PATH}" "${checkout_latest}" >"${workdir}/out" 2>&1 || rc=$?

if [ ! -s "${workdir}/moved" ]; then
  printf '%s\n' "FAIL: origin/master was not moved; the test proves nothing: $(cat -- "${workdir}/out")" >&2
  exit 1
fi
merged_commit="$(git -C "${repo}" rev-parse HEAD)"
if [ "${rc}" -ne 0 ] || [ "${merged_commit}" != "${signed_commit}" ]; then
  printf '%s\n' "FAIL: rc ${rc}, merged '${merged_commit}', verified '${signed_commit}': $(cat -- "${workdir}/out")" >&2
  exit 1
fi
printf '%s\n' "PASS: the verified commit is merged although origin/master moved"

## 'git replace' presents a signed commit in place of the unsigned one. An inherited variable must not
## switch replacements off, or there is nothing to refuse.
unset GIT_NO_REPLACE_OBJECTS
git -C "${origin}" commit --quiet --allow-empty --message unsigned
unsigned_commit="$(git -C "${origin}" rev-parse HEAD)"
git -C "${repo}" fetch --quiet -- origin
replacement="$(git -C "${repo}" commit-tree --gpg-sign -m replacement -p "${signed_commit}" 'HEAD^{tree}')"
git -C "${repo}" replace "${unsigned_commit}" "${replacement}"
rc=0
HOME="${workdir}/home" "${checkout_latest}" >"${workdir}/out" 2>&1 || rc=$?
merged_commit="$(git -C "${repo}" rev-parse HEAD)"
if [ "${rc}" -eq 0 ] || [ "${merged_commit}" != "${signed_commit}" ]; then
  printf '%s\n' "FAIL: rc ${rc}, merged '${merged_commit}' behind a replacement: $(cat -- "${workdir}/out")" >&2
  exit 1
fi
printf '%s\n' "PASS: an unsigned commit behind a signed replacement is refused"
