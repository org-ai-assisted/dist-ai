#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003 -- 3-space to match sibling helper-scripts-lib-tests.

## helper-scripts-env.bsh: the shared PATH/PYTHONPATH set-up fragment that
## run-via-helper-scripts AND the derivative-maker build set-sites source, so a
## bare helper name resolves into the target tree and the in-tree Python helpers
## (which 'import' their module, they do not self-locate) find it. Asserts that
## sourcing the fragment alone makes the tools work:
##   (1) a bare helper name resolves into the target usr/bin,
##   (2) a bare Python helper runs + sanitizes end-to-end (sanitize-string strips a
##       tag). Where helper-scripts is NOT installed system-wide (CI-clean checkout)
##       a PATH-only set-site would resolve the script but die with ImportError;
##       where it IS installed the system module satisfies the import, so this
##       cannot alone prove PYTHONPATH -- (3)/(4) are the deterministic guards.
##   (3) PYTHONPATH is EXPORTED with the target dist-packages (a child inherits it).
##   (4) idempotent: re-sourcing does not re-prepend PATH or PYTHONPATH.
##   (5) an empty PATH yields no trailing colon (cwd on PATH).
##   (6) an in-tree root comes first, an installed root keeps the order of PATH.
##   (7) run-via-helper-scripts runs the command with the locale of the caller.
##
## Subject = the INSTALLED fragment by default; HELPER_SCRIPTS_REPO overrides to a
## checkout (orchestrated monorepo runs set it; detect_software_rendering_test.sh,
## persistent_boot_test.sh use the same fallback). If the fragment/sanitize-string
## is absent in both places (standalone run, helper-scripts predating the fragment)
## the lane SKIPs (exit 77, waived) -- nothing to test, not a false pass.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

[ -v HELPER_SCRIPTS_REPO ] || HELPER_SCRIPTS_REPO=""
if [ -n "${HELPER_SCRIPTS_REPO}" ]; then
   frag="${HELPER_SCRIPTS_REPO}/usr/libexec/helper-scripts/helper-scripts-env.bsh"
else
   frag="/usr/libexec/helper-scripts/helper-scripts-env.bsh"
fi
## The dirs the fragment prepends, from HELPER_SCRIPTS_PATH (= the repo, or empty
## -> /usr): the checkout when set, the installed tree otherwise.
bin_dir="${HELPER_SCRIPTS_REPO}/usr/bin"
pp_dir="${HELPER_SCRIPTS_REPO}/usr/lib/python3/dist-packages"
subject_bin="${bin_dir}/sanitize-string"
## An absent SUBJECT (the fragment / sanitize-string) is the one SKIP: a standalone
## installed run on a helper-scripts predating helper-scripts-env.bsh has nothing to
## test. Orchestrated runs set HELPER_SCRIPTS_REPO, so it never skips there. A missing
## real dependency (awk, bash) is still a hard error, not this skip.
if [ ! -r "${frag}" ] || [ ! -x "${subject_bin}" ]; then
   printf '%s\n' "SKIP: helper-scripts-env.bsh / sanitize-string absent; set HELPER_SCRIPTS_REPO to a checkout, or install helper-scripts" >&2
   exit 77  ## style-ok: allow-skip: subject absent (no checkout / helper-scripts not installed)
fi

fail_count=0
check() {
   local label="$1" got="$2" want="$3"
   if [ "${got}" = "${want}" ]; then
      printf '%s\n' "ok   ${label}"
   else
      printf '%s\n' "FAIL ${label}: got [${got}] want [${want}]" >&2
      fail_count=$(( fail_count + 1 ))
   fi
}

## HELPER_SCRIPTS_PATH drives the fragment: the checkout when set, empty -> /usr
## (installed). Start PYTHONPATH clean so (3)/(4) measure only the fragment.
export HELPER_SCRIPTS_PATH="${HELPER_SCRIPTS_REPO}"
PATH=/usr/bin:/bin
unset PYTHONPATH || true

## The fragment is a non-strict sourced fragment; this strict shell owns strict-mode.
# shellcheck disable=SC1090
source "${frag}"

## (1) bare name resolves into the checkout.
check "bare sanitize-string resolves to checkout" "$(type -P sanitize-string || true)" "${subject_bin}"

## (2) the bare Python helper imports its in-tree module (regression guard).
import_rc=0
out="$(printf '%s' 'hello<tag>world' | sanitize-string nolimit)" || import_rc="$?"
check "python helper exit 0 (module imported, no ImportError)" "${import_rc}" "0"
check "python helper sanitized output" "${out}" "helloworld"

## (3) PYTHONPATH is EXPORTED with the checkout dist-packages -- read it from a
## child process, not the shell-local value: a child inherits it only if the
## fragment exported it, and the child is exactly what the Python helpers are.
## A set-but-not-exported PYTHONPATH would pass a shell-local check yet leave
## child helpers without the checkout (relying on the installed module).
pythonpath_has="no"
child_pythonpath="$(bash -c 'printf "%s" "${PYTHONPATH:-}"')"
case ":${child_pythonpath}:" in
   *":${pp_dir}:"*)
      pythonpath_has="yes"
      ;;
esac
check "PYTHONPATH exported with checkout dist-packages (child inherits)" "${pythonpath_has}" "yes"

## (4) idempotent: re-sourcing does not grow PATH.
path_before="${PATH}"
# shellcheck disable=SC1090
source "${frag}"
# shellcheck disable=SC1090
source "${frag}"
check "PATH unchanged after re-source" "${PATH}" "${path_before}"
bin_entry_count="$(awk -v p="${PATH}" -v e="${bin_dir}" \
   'BEGIN{ n=split(p,a,":"); c=0; for(i=1;i<=n;i++) if(a[i]==e) c++; print c }')"
check "exactly one checkout bin entry on PATH" "${bin_entry_count}" "1"
## PYTHONPATH must be idempotent too (the build re-sources repeatedly) -- the
## three sources above must leave exactly one checkout dist-packages entry.
pp_entry_count="$(awk -v p="${PYTHONPATH:-}" -v e="${pp_dir}" \
   'BEGIN{ n=split(p,a,":"); c=0; for(i=1;i<=n;i++) if(a[i]==e) c++; print c }')"
check "exactly one checkout dist-packages entry on PYTHONPATH" "${pp_entry_count}" "1"

## (5) empty PATH must not leave a trailing colon / empty element (cwd on PATH).
## A ':' anywhere in ":${PATH}:" marks a leading, trailing or internal empty
## element; a clean result has none. Checked in a subshell so an empty PATH does
## not break the test shell's own command resolution.
empty_path_elem="$(
   ## deliberate: exercise the fragment with an empty PATH.
   # shellcheck disable=SC2123
   PATH=""
   # shellcheck disable=SC1090
   source "${frag}"
   case ":${PATH}:" in
      *::*)
         printf '%s' "has-empty-element"
         ;;
      *)
         printf '%s' "clean"
         ;;
   esac
)"
check "empty PATH yields no cwd-on-PATH empty element" "${empty_path_elem}" "clean"

## (6) PATH after sourcing the fragment with a given root and PATH.
path_with() {
   local -x HELPER_SCRIPTS_PATH="${1}"
   local PATH="${2}"
   # shellcheck disable=SC1090
   source "${frag}"
   printf '%s' "${PATH}"
}
check "in-tree root moves in front of an installed helper" \
   "$(path_with /tree /usr/bin:/tree/usr/bin)" "/tree/usr/bin:/tree/usr/sbin:/usr/bin:/tree/usr/bin"
for installed_root in '' '/'; do
   check "installed root '${installed_root}' keeps an admin override first" \
      "$(path_with "${installed_root}" /usr/local/bin:/usr/bin)" "/usr/local/bin:/usr/bin:/usr/sbin"
done

pythonpath_with() {
   local -x HELPER_SCRIPTS_PATH="${1}" PYTHONPATH="${2}"
   # shellcheck disable=SC1090
   source "${frag}"
   printf '%s' "${PYTHONPATH}"
}
modules='/usr/lib/python3/dist-packages'
check "in-tree modules move in front of installed ones" \
   "$(pythonpath_with /tree "${modules}:/tree${modules}")" "/tree${modules}:${modules}:/tree${modules}"
check "installed modules stay behind an override" \
   "$(pythonpath_with / "/override:${modules}")" "/override:${modules}"
check "missing installed modules are added behind an override" \
   "$(pythonpath_with / /override)" "/override:${modules}"
check "modules of another tree do not count as installed ones" \
   "$(pythonpath_with / "/other${modules}")" "/other${modules}:${modules}"

## (7)
runner="${HELPER_SCRIPTS_REPO}/usr/bin/run-via-helper-scripts"
# shellcheck disable=SC2016
show_locale='printf "%s" "${LC_ALL-unset}"'
check "command keeps the locale of the caller" \
   "$(LC_ALL=C.UTF-8 "${runner}" bash -c "${show_locale}")" "C.UTF-8"
check "command keeps an unset locale" \
   "$(env --unset=LC_ALL caller_lc_all=C.UTF-8 "${runner}" bash -c "${show_locale}")" "unset"

if [ "${fail_count}" -ne 0 ]; then
   printf '%s\n' "helper_scripts_env_test: ${fail_count} FAILED" >&2
   exit 1
fi
printf '%s\n' "helper_scripts_env_test: all checks passed"
