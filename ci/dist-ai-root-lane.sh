#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003 -- 3-space indent to match dist-ai ci/ + suite-runner siblings.

## style-ok: allow-apt-get -- bare GHA runner; dist-ai's apt-get-noninteractive
## wrapper is not on PATH here, and these installs are already non-interactive.

## Dedicated bare-runner lane for a component's REAL-root dist-ai tests. The
## hardened dist-ai test container runs suites unprivileged (uid != 0), so tests
## that must write /etc, load a kernel module, or otherwise need genuine root
## cannot run there. This runs on the BARE ubuntu-24.04 runner (passwordless
## sudo), relaxes the unprivileged-userns LSM, loads uinput, provisions the
## component's declared apt deps + helper-scripts runtime, and runs the
## component's '<component>-tests-root' suite AS ROOT with the component checkout
## wired via the conventional '<COMPONENT>_REPO' env var.
##
## Thin by design: the reusable workflow (developer-meta-files) only checks out
## dist-ai, the component and helper-scripts, then calls this, so future lane
## changes land HERE, not in the workflow. A component with no '-tests-root'
## runner is a clean no-op.
##
## Source-able: the guard at the foot runs main only when executed, so the unit
## test can source this for consumer_apt_packages without the privileged body.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

## Read the component's own '.github/dm-consumer.yml' dist-ai-tests.apt-packages
## via the canonical reader (ci/dm-consumer-load.sh), so the root lane installs
## EXACTLY what the container lane does and cannot drift. Echoes a single
## space-separated list (empty when the component declares none). apt-packages is
## OPTIONAL here: a component may ship a root suite that needs no extra apt dep.
consumer_apt_packages() {
   local comp_root="$1" dist_ai_root="$2"
   local loader="${dist_ai_root}/ci/dm-consumer-load.sh"
   [ -x "${loader}" ] || return 0
   [ -f "${comp_root}/.github/dm-consumer.yml" ] || return 0
   local out_file rc=0
   out_file="$(mktemp)"
   ## dm-consumer-load.sh reads ./.github/dm-consumer.yml and writes key=value to
   ## $GITHUB_OUTPUT; run it in the component checkout with a private output file.
   ## Capture rc rather than let the subshell abort under errexit (which would leak
   ## out_file): always remove the temp file first, then fail closed. The config is
   ## present (checked above), so a loader failure is genuine -- propagate it rather
   ## than install an empty dep list (a CI false-green).
   (
      cd -- "${comp_root}"
      GITHUB_OUTPUT="${out_file}" bash -- "${loader}" 'dist-ai-tests' '' 'apt-packages'
   ) || rc=$?
   ## 'apt_packages=<space separated>' -- the hyphen becomes an underscore.
   local line
   line="$(grep -m1 -- '^apt_packages=' "${out_file}" || true)"
   safe-rm --force -- "${out_file}"
   if [ "${rc}" -ne 0 ]; then
      printf '%s\n' "ERROR: dm-consumer-load failed (rc ${rc}) for '${comp_root}'; failing the lane (config present, loader failure is genuine)." >&2
      return "${rc}"
   fi
   printf '%s' "${line#apt_packages=}"
}

## Assert PATH carries no '=' before it is handed as the command word to
## 'sudo env NAME=VALUE... <PATH> ...'. env parses leading NAME=VALUE operands until
## the first '='-free word, which it takes as the command. A '=' in <PATH> (a checkout
## path containing '=') is mis-read as yet another assignment; env then takes the NEXT
## arg as the command and the intended one never execs -- a 0 exit reading as success
## (a silent false-green of the root suite, or the first untrusted apt token run as
## root). Applied at EVERY such call site (the apt installer AND the -tests-root
## runner). Our checkout path never contains '='; fail closed if it ever does.
## Source-able so the unit test can assert the guard without the privileged body.
assert_env_safe_path() {
   local path="$1"
   case "${path}" in
      *=*)
         printf '%s\n' "FATAL: path contains '=', refusing (sudo env would mis-parse it as an assignment and never exec it): ${path}" >&2
         return 1
         ;;
   esac
   return 0
}

## The variable that tells a suite where the checkout of a repo is. '.' and '-' are
## not valid in a shell identifier: such an export would be dropped silently.
repo_variable() {
   printf '%s\n' "$(printf '%s' "$1" | tr 'a-z.-' 'A-Z__')_REPO"
}

## Check out the repos that a root suite needs besides its component, named in its
## file 'ci-siblings', one per line. Prints an assignment for 'env' per repo.
## Usage: checkout_siblings FILE DIRECTORY
checkout_siblings() {
   local file="$1" directory="$2" name
   ## read fails on a last line without a newline, but sets the variable.
   while read -r name || [ -n "${name}" ]; do
      git clone --quiet --depth=1 --branch=ai -- \
         "${DIST_AI_ROOT_SIBLING_BASE:-https://github.com/org-ai-assisted}/${name}" "${directory}/${name}" >&2
      printf '%s\n' "$(repo_variable "${name}")=${directory}/${name}"
   done < "${file}"
}

main() {
   local component
   component="${DIST_AI_ROOT_COMPONENT:-}"
   if [ -z "${component}" ]; then
      ## GITHUB_REPOSITORY is a reserved CI variable an 'env:' block cannot set,
      ## so DIST_AI_ROOT_COMPONENT is the off-CI / unit-test hook.
      : "${GITHUB_REPOSITORY:?set DIST_AI_ROOT_COMPONENT, or run under CI}"
      component="${GITHUB_REPOSITORY##*/}"
   fi
   ## The component is interpolated into a runner path executed as root; a stray
   ## '/' or '..' (a typo'd override) would traverse out of usr/bin. Constrain it
   ## to the GitHub repo-name charset before it reaches any path.
   if [[ ! "${component}" =~ ^[a-z0-9][a-z0-9._-]*$ ]]; then
      printf '%s\n' "FATAL: refusing suspicious component name '${component}' (expected [a-z0-9._-])." >&2
      return 1
   fi

   local script_dir dist_ai_root runner
   script_dir="$(dirname -- "$(readlink --canonicalize -- "$0")")"
   dist_ai_root="${script_dir}/.."
   runner="${dist_ai_root}/usr/bin/${component}-tests-root"
   if [ ! -x "${runner}" ]; then
      printf '%s\n' "no '${component}-tests-root' suite; root lane is a no-op."
      return 0
   fi

   local comp_root hs_root
   comp_root="${DIST_AI_ROOT_COMPONENT_ROOT:-${GITHUB_WORKSPACE:?set DIST_AI_ROOT_COMPONENT_ROOT, or run under CI}/component}"
   hs_root="${DIST_AI_ROOT_HELPER_SCRIPTS:-${GITHUB_WORKSPACE:-}/helper-scripts}"
   ## '<COMPONENT>_REPO' is the subject-wiring convention dist-ai-tests-all uses
   ## (uppercase, '-' -> '_'); the component's '-tests-root' runner reads it.

   ## Privileges the root suites need. Best-effort: a given component's suite may
   ## need neither, and the suite itself skips a test whose capability is absent.
   sudo sysctl --write kernel.apparmor_restrict_unprivileged_userns=0 || true
   sudo modprobe uinput || true

   ## Baseline + the component's own declared apt deps. yq backs dm-consumer-load.
   ## DEBIAN_FRONTEND=noninteractive so a debconf prompt cannot hang/fail the run
   ## on a bare runner.
   local -a apt_get=( sudo env DEBIAN_FRONTEND=noninteractive apt-get )
   local -a apt_base=( python3-pytest util-linux safe-rm yq )
   local comp_pkgs
   "${apt_get[@]}" update --quiet
   "${apt_get[@]}" install --yes --no-install-recommends -- "${apt_base[@]}"
   ## Fixed secure root PATH (not the unprivileged caller's) so sbin-only root tools
   ## (modprobe/sysctl/setcap) resolve and no user-writable dir is inherited. Also
   ## carries the component apt install below: dm-apt-install-best-effort calls the
   ## apt-get-noninteractive helper-scripts wrapper, which lives in the checkout
   ## (hs_root/usr/bin), NOT on sudo's secure_path -- without it on PATH every apt
   ## call 127s and the installer silently classifies all packages as unavailable.
   local root_path='/usr/local/sbin:/usr/local/bin:/usr/sbin:/sbin:/usr/bin:/bin'

   ## Link the helper-scripts runtime at the absolute /usr/libexec path BEFORE the
   ## component apt install below. That install reaches apt-get-noninteractive (via
   ## dm-apt-install-best-effort), which UNCONDITIONALLY sources the ABSOLUTE
   ## /usr/libexec/helper-scripts/strings.bsh (no ${HELPER_SCRIPTS_PATH} override). On
   ## a bare runner that path does not exist until this link, so install-before-link
   ## makes every wrapper call die sourcing a missing strings.bsh; the installer
   ## swallows it, classifies ALL packages unavailable, and exits 0 -- the component's
   ## declared deps SILENTLY uninstalled and the -tests-root suite run without them
   ## (false coverage on a green lane). The base apt install above uses plain apt-get,
   ## not the wrapper, so it is fine before the link. Some subjects (e.g.
   ## permission-hardener) also source this absolute path at suite time.
   ## helper-scripts is CHECKOUT-provided in this lane (this symlink plus the per-suite
   ## PATH/PYTHONPATH/HELPER_SCRIPTS_PATH wiring), NEVER apt-installed. Keep it so: do not
   ## add 'helper-scripts' to a component's dist-ai-tests.apt-packages, nor a Kicksecure
   ## apt source to this lane -- with this symlink in place dpkg would unpack the packaged
   ## copy THROUGH it into the checkout, corrupting the source tree under test.
   local hs_linked=0
   if [ -d "${hs_root}/usr/libexec/helper-scripts" ]; then
      sudo bash -- "${dist_ai_root}/ci/dist-ai-tests-ci-hs-runtime.sh" "${hs_root}"
      hs_linked=1
   fi

   ## Component-declared deps (untrusted dm-consumer.yml) go through the canonical
   ## regex-immune installer: it gates each name AND resolves via 'apt-get satisfy',
   ## so an interior-'.'/'+' operand (a typo'd 'g.t', or a legit 'python3-pyqt5.sip')
   ## is matched as a dependency RELATION -- an unsatisfiable name is skipped, never
   ## POSIX-regex-expanded into an unbounded root install. Reused, not reimplemented.
   ## read -r -a (not an unquoted expansion): splits on whitespace WITHOUT pathname
   ## expansion (a '*' value would otherwise glob to CWD names at the root apt), and a
   ## whitespace-only value yields zero elements -> skipped, not a $#==0 usage abort.
   comp_pkgs="$(consumer_apt_packages "${comp_root}" "${dist_ai_root}")"
   local -a comp_pkg_arr=()
   read -r -a comp_pkg_arr <<< "${comp_pkgs}"
   if [ "${#comp_pkg_arr[@]}" -gt 0 ]; then
      local installer="${dist_ai_root}/usr/bin/dm-apt-install-best-effort"
      assert_env_safe_path "${installer}" || return 1
      sudo env PATH="${hs_root}/usr/bin:${root_path}" \
         "${installer}" "${comp_pkg_arr[@]}"
   fi

   ## Per-suite env bases for the runner.
   ## DIST_AI_ROOT_LANE=1: this lane loads the root capabilities (userns, uinput),
   ## so a '<component>-tests-root' suite that finds a capability it NEEDS absent
   ## must FAIL loud, never skip (mirrors the userns lane's DIST_AI_USERNS_LANE).
   local -a run_env=( "$(repo_variable "${component}")=${comp_root}" "DIST_AI_ROOT_LANE=1" )
   local siblings sibling siblings_file="${dist_ai_root}/usr/share/${component}-tests-root/ci-siblings"
   if [ -f "${siblings_file}" ]; then
      siblings="$(checkout_siblings "${siblings_file}" "$(mktemp --directory)")"
      while read -r sibling; do
         run_env+=( "${sibling}" )
      done <<< "${siblings}"
   fi
   if [ "${hs_linked}" -eq 1 ]; then
      run_env+=(
         "HELPER_SCRIPTS_PATH=${hs_root}"
         "PATH=${hs_root}/usr/bin:${root_path}"
         "PYTHONPATH=${hs_root}/usr/lib/python3/dist-packages"
      )
   else
      run_env+=( "PATH=${root_path}" )
   fi

   ## Run the component's root suite AS ROOT with the subject + helper bases wired.
   ## Guard the runner path for the SAME env '=' mis-parse hazard as the installer:
   ## an unguarded '=' here makes env print the environment and exit 0 without ever
   ## running the suite -- a silent false-green of the real-root tests.
   assert_env_safe_path "${runner}" || return 1
   sudo env "${run_env[@]}" "${runner}"
}

if [ "${BASH_SOURCE[0]}" = "${0}" ]; then
   main "$@"
fi
