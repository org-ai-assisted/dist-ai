#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003 -- 3-space to match sibling helper-scripts-lib-tests.

## helper-scripts-env.bsh: the shared PATH/PYTHONPATH set-up fragment that
## run-via-helper-scripts AND the derivative-maker build set-sites source, so a
## bare helper name resolves into THIS tree and the in-tree Python helpers
## (which 'import' their module, they do not self-locate) find it. Asserts,
## against a CLEAN environment (helper-scripts NOT installed-visible, no checkout
## on PATH), that sourcing the fragment alone makes the tools work:
##   (1) a bare helper name resolves into the checkout usr/bin,
##   (2) a bare Python helper runs + sanitizes end-to-end (sanitize-string strips a
##       tag). This BITES only where helper-scripts is NOT installed system-wide
##       (CI-clean, fresh checkout): there a PATH-only set-site resolves the script
##       but dies with ImportError. Where it IS installed the system module
##       satisfies the import, so this check cannot by itself prove PYTHONPATH --
##       which is why (3) is the deterministic, host-independent guard.
##   (3) PYTHONPATH contains the checkout dist-packages -- the regression guard: a
##       PATH-only fragment fails HERE on any host (proven by a PATH-only canary).
##   (4) idempotent: re-sourcing does not re-prepend (the build re-sources it).
##
## A missing subject (helper-scripts checkout via HELPER_SCRIPTS_REPO) is a FATAL
## environment bug, never a skip (R-220), matching the sibling lanes.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

[ -v HELPER_SCRIPTS_REPO ] || HELPER_SCRIPTS_REPO=""
if [ -z "${HELPER_SCRIPTS_REPO}" ]; then
   printf '%s\n' "FATAL: set HELPER_SCRIPTS_REPO to a helper-scripts checkout" >&2
   exit 1
fi
frag="${HELPER_SCRIPTS_REPO}/usr/libexec/helper-scripts/helper-scripts-env.bsh"
subject_bin="${HELPER_SCRIPTS_REPO}/usr/bin/sanitize-string"
if [ ! -r "${frag}" ]; then
   printf '%s\n' "FATAL: fragment not readable at '${frag}'" >&2
   exit 1
fi
if [ ! -x "${subject_bin}" ]; then
   printf '%s\n' "FATAL: sanitize-string not executable at '${subject_bin}'" >&2
   exit 1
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

## Clean environment: helper-scripts neither installed-visible nor on PATH, so
## the fragment is the ONLY thing that can make the tools resolve and import.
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
   *":${HELPER_SCRIPTS_REPO}/usr/lib/python3/dist-packages:"*)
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
bin_entry_count="$(awk -v p="${PATH}" -v e="${HELPER_SCRIPTS_REPO}/usr/bin" \
   'BEGIN{ n=split(p,a,":"); c=0; for(i=1;i<=n;i++) if(a[i]==e) c++; print c }')"
check "exactly one checkout bin entry on PATH" "${bin_entry_count}" "1"
## PYTHONPATH must be idempotent too (the build re-sources repeatedly) -- the
## three sources above must leave exactly one checkout dist-packages entry.
pp_entry_count="$(awk -v p="${PYTHONPATH:-}" -v e="${HELPER_SCRIPTS_REPO}/usr/lib/python3/dist-packages" \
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

if [ "${fail_count}" -ne 0 ]; then
   printf '%s\n' "helper_scripts_env_test: ${fail_count} FAILED" >&2
   exit 1
fi
printf '%s\n' "helper_scripts_env_test: all checks passed"
