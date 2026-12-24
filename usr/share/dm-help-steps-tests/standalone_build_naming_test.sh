#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Regression test for the --standalone build option (single Whonix VM as its
## own named artifact, instead of the unified Gateway+Workstation archive).
##
## Resolves the REAL help-steps/pre + help-steps/variables for whonix-gateway
## and whonix-workstation, with and without --standalone, and asserts:
##
##   default (no flag):
##     gateway     -> vm_multiple=false, vm_names="none", unified name (Whonix-${desktop}-...)
##     workstation -> vm_multiple=true,  vm_names="Whonix-Gateway-... Whonix-Workstation-...",
##                    unified name (Whonix-${desktop}-...)
##   --standalone true:
##     gateway     -> vm_multiple=false, vm_names="Whonix-Gateway-${desktop}",
##                    per-VM name (Whonix-Gateway-${desktop}-...)
##     workstation -> vm_multiple=false, vm_names="Whonix-Workstation-${desktop}",
##                    per-VM name (Whonix-Workstation-${desktop}-...)
##
## The per-VM name guards the standalone-gateway collision: without the fix a
## standalone gateway archive is named after the unified name (Whonix-${desktop}),
## colliding with the unified workstation archive.
##
## No network, no build; needs root / dist_build_allow_root=true (the suite
## elevates) because sourcing variables shells out to sudo. Reuses the single-
## variable reporter variables_precedence_inner.sh.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

test_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

# shellcheck source=./help_steps_test_lib.bsh
source "${test_dir}/help_steps_test_lib.bsh"

if [ ! -r "${dm_checkout}/help-steps/variables" ]; then
  printf '%s\n' "FATAL: help-steps/variables not found at '${dm_checkout}' (set DERIVATIVE_MAKER_DIR)." >&2
  exit 1
fi

inner="${test_dir}/variables_precedence_inner.sh"
if [ ! -r "${inner}" ]; then
  printf '%s\n' "FATAL: inner runner not found at '${inner}'." >&2
  exit 1
fi

inner_out="$(mktemp)"
# shellcheck disable=SC2317  # reached via the EXIT trap
cleanup() {
  safe-rm --force -- "${inner_out}"
}
trap cleanup EXIT

## Resolve one variable for one flavor under an optional --standalone value.
## Prints the resolved value to stdout (empty on failure) and RETURNS the inner
## build exit code, so callers do: run_rc=0; got="$(resolve ...)" || run_rc=$?
## (resolve runs in a command-substitution subshell, so a bare run_rc assignment
## inside it never reaches the parent).
##   resolve <var> <flavor> <standalone-or-empty>
resolve() {
  local var="$1" flavor="$2" standalone="$3"
  local args=( --flavor "${flavor}" --target raw --freshness current --arch amd64 --freedom false --repo false )
  if [ -n "${standalone}" ]; then
    args+=( --standalone "${standalone}" )
  fi
  if ( cd -- "${dm_checkout}" && env -u dist_build_standalone dist_build_allow_root=true dist_build_unlock_dangerous_options=true bash "${inner}" "${var}" "${args[@]}" ) >"${inner_out}" 2>/dev/null; then
    run_rc=0
  else
    run_rc=$?
  fi
  grep '^RESULT=' "${inner_out}" | head -1 | cut -d= -f2- || true
  return "${run_rc}"
}

## Like resolve, but injects one extra VAR=VALUE into the build environment, to
## prove a DERIVED variable is computed deterministically and ignores an
## inherited value (vm_multiple is on env_vars_keep_list only to carry the
## computed value across the sudo boundary, not to accept external input).
##   resolve_env <var=value> <var> <flavor> <standalone-or-empty>
resolve_env() {
  local injected="$1" var="$2" flavor="$3" standalone="$4"
  local args=( --flavor "${flavor}" --target raw --freshness current --arch amd64 --freedom false --repo false )
  if [ -n "${standalone}" ]; then
    args+=( --standalone "${standalone}" )
  fi
  if ( cd -- "${dm_checkout}" && env -u dist_build_standalone dist_build_allow_root=true dist_build_unlock_dangerous_options=true "${injected}" bash "${inner}" "${var}" "${args[@]}" ) >"${inner_out}" 2>/dev/null; then
    run_rc=0
  else
    run_rc=$?
  fi
  grep '^RESULT=' "${inner_out}" | head -1 | cut -d= -f2- || true
  return "${run_rc}"
}

## Assert resolve_env ignores the injected value and yields <expected>.
##   check_env_ignored <desc> <var=value> <expected> <var> <flavor> <standalone>
check_env_ignored() {
  local desc="$1" injected="$2" expected="$3" var="$4" flavor="$5" standalone="$6"
  local got
  run_rc=0
  got="$(resolve_env "${injected}" "${var}" "${flavor}" "${standalone}")" || run_rc=$?
  if [ "${run_rc}" -ne 0 ]; then
    fail "${desc}: inner build exited ${run_rc} (expected a clean resolve)"
    return
  fi
  if [ "${got}" = "${expected}" ]; then
    pass "${desc}: inherited '${injected}' ignored, ${var}='${got}'"
  else
    fail "${desc}: inherited '${injected}' leaked, ${var}='${got}', expected '${expected}'"
  fi
}

## Assert the resolved value of <var> for <flavor>/<standalone> equals <expected> exactly.
##   check_exact <desc> <expected> <var> <flavor> <standalone>
check_exact() {
  local desc="$1" expected="$2" var="$3" flavor="$4" standalone="$5"
  local got
  run_rc=0
  got="$(resolve "${var}" "${flavor}" "${standalone}")" || run_rc=$?
  if [ "${run_rc}" -ne 0 ]; then
    fail "${desc}: inner build exited ${run_rc} (expected a clean resolve)"
    return
  fi
  if [ "${got}" = "${expected}" ]; then
    pass "${desc}: ${var}='${got}'"
  else
    fail "${desc}: expected ${var}='${expected}', got '${got}'"
  fi
}

## Assert the BASENAME of resolved path <var> starts with <prefix> and NOT <notprefix>.
##   check_name_prefix <desc> <prefix> <notprefix> <var> <flavor> <standalone>
check_name_prefix() {
  local desc="$1" prefix="$2" notprefix="$3" var="$4" flavor="$5" standalone="$6"
  local got base
  run_rc=0
  got="$(resolve "${var}" "${flavor}" "${standalone}")" || run_rc=$?
  if [ "${run_rc}" -ne 0 ]; then
    fail "${desc}: inner build exited ${run_rc} (expected a clean resolve)"
    return
  fi
  base="$(basename -- "${got}")"
  case "${base}" in
    "${prefix}"*)
      pass "${desc}: ${var} basename '${base}' starts with '${prefix}'"
      ;;
    "${notprefix}"*)
      fail "${desc}: ${var} basename '${base}' uses unified name '${notprefix}' (collision; fix missing)"
      ;;
    *)
      fail "${desc}: ${var} basename '${base}' matches neither '${prefix}' nor '${notprefix}'"
      ;;
  esac
}

## --- default (no --standalone): behavior unchanged -------------------------
check_exact "gateway default vm_multiple"        false                                         vm_multiple             whonix-gateway-lxqt     ""
check_exact "gateway default vm_names"           none                                          vm_names_to_be_exported whonix-gateway-lxqt     ""
check_exact "workstation default vm_multiple"    true                                          vm_multiple             whonix-workstation-lxqt ""
check_exact "workstation default vm_names"       "Whonix-Gateway-LXQt Whonix-Workstation-LXQt" vm_names_to_be_exported whonix-workstation-lxqt ""

## --- --standalone true: single VM, per-VM name -----------------------------
check_exact "gateway standalone vm_multiple"     false                   vm_multiple             whonix-gateway-lxqt     true
check_exact "gateway standalone vm_names"        Whonix-Gateway-LXQt     vm_names_to_be_exported whonix-gateway-lxqt     true
check_exact "workstation standalone vm_multiple" false                   vm_multiple             whonix-workstation-lxqt true
check_exact "workstation standalone vm_names"    Whonix-Workstation-LXQt vm_names_to_be_exported whonix-workstation-lxqt true

## --- vm_multiple is DERIVED: an inherited env value must not override it ----
## (canary against a default_if_empty regression that would honor the env.)
check_env_ignored "workstation ignores inherited vm_multiple" vm_multiple=false true  vm_multiple whonix-workstation-lxqt ""
check_env_ignored "gateway ignores inherited vm_multiple"     vm_multiple=true  false vm_multiple whonix-gateway-lxqt     ""

## --- the artifact NAME: per-VM under standalone, unified otherwise ---------
check_name_prefix "gateway standalone ova"        Whonix-Gateway-LXQt-     Whonix-LXQt-         binary_image_ova_file              whonix-gateway-lxqt     true
check_name_prefix "gateway standalone libvirt.xz" Whonix-Gateway-LXQt-     Whonix-LXQt-         libvirt_target_raw_xz_archive_file whonix-gateway-lxqt     true
check_name_prefix "workstation standalone ova"    Whonix-Workstation-LXQt- Whonix-LXQt-         binary_image_ova_file              whonix-workstation-lxqt true
check_name_prefix "gateway default ova (unified)" Whonix-LXQt-             Whonix-Gateway-LXQt- binary_image_ova_file              whonix-gateway-lxqt     ""

if [ "${test_failures}" -ne 0 ]; then
  printf '%s\n' "FAILED: ${test_failures} assertion(s)." >&2
  exit 1
fi
printf '%s\n' "OK: --standalone resolves single-VM packaging with per-VM artifact names; default unchanged."
