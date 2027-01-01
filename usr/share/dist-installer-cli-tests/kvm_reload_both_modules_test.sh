#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003 -- 3-space to match the dist-installer-cli-tests siblings.

## dist-installer-cli unloads and reloads the KVM modules. Afterwards both 'kvm' and the
## module of the CPU vendor must be loaded again. 'modprobe kvm kvm_amd' loads only 'kvm':
## without '--all', modprobe takes every further name as a module parameter and succeeds.
##
## SUBJECT: the real disable_kvm_virt_at_load, sourced from usr/bin/dist-installer-cli.
## Only root_cmd and the query for loaded modules are replaced, by a model of loaded
## modules that follows the argument rules of modprobe(8). No root, no module is touched.
##
## Exit: 0 pass | 1 fail. A missing subject is FATAL (exit 1), never a skip.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

repo="${USABILITY_MISC_REPO:-${HOME}/derivative-maker/packages/kicksecure/usability-misc}"
installer="${repo}/usr/bin/dist-installer-cli"
if [ ! -r "${installer}" ]; then
   printf '%s\n' "FATAL: not readable: '${installer}'; set USABILITY_MISC_REPO to a usability-misc checkout." >&2
   exit 1
fi

# shellcheck disable=SC1090  # the subject
source "${installer}"

set -o errexit
set -o nounset
set -o pipefail

## Called by the subject.
# shellcheck disable=SC2317
log() { :; }

# shellcheck disable=SC2317
kernel_module_loaded_check() {
   case " ${loaded} " in
      *" $1 "*)
         return 0
         ;;
   esac
   return 1
}

# shellcheck disable=SC2317
root_cmd() {
   local all='false' remove='false' word
   if [ "$1" != 'modprobe' ]; then
      cat >/dev/null
      return 0
   fi
   shift
   while [ "$#" -gt 0 ]; do
      case "$1" in
         --all)
            all='true'
            ;;
         --remove)
            remove='true'
            ;;
         --)
            shift
            break
            ;;
         *)
            ## Guessing here could turn a broken reload into a pass.
            printf '%s\n' "FATAL: this model of modprobe does not know '$1'; extend it." >&2
            exit 1
            ;;
      esac
      shift
   done
   if [ "${remove}" = 'true' ]; then
      for word in "$@"; do
         loaded=" ${loaded} "
         loaded="${loaded/ ${word} / }"
         unloaded="${unloaded} ${word}"
      done
      return 0
   fi
   [ "${all}" = 'true' ] || set -- "$1"
   loaded="${loaded} $*"
}

fail_count=0
for variant in kvm_amd kvm_intel; do
   loaded="kvm ${variant}"
   unloaded=""
   disable_kvm_virt_at_load </dev/null >/dev/null
   for module in kvm "${variant}"; do
      ## Without an unload the check below would pass for any reload.
      case " ${unloaded} " in
         *" ${module} "*)
            printf '%s\n' "PASS: ${variant}: '${module}' was unloaded"
            ;;
         *)
            printf '%s\n' "FAIL: ${variant}: '${module}' was never unloaded" >&2
            fail_count=$(( fail_count + 1 ))
            ;;
      esac
      if kernel_module_loaded_check "${module}"; then
         printf '%s\n' "PASS: ${variant}: '${module}' is loaded again"
      else
         printf '%s\n' "FAIL: ${variant}: '${module}' is not loaded after the reload" >&2
         fail_count=$(( fail_count + 1 ))
      fi
   done
done

printf '%s\n' "${0##*/}: ${fail_count} failed"
[ "${fail_count}" -eq 0 ]
