#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003 -- 3-space indent matches the dm-help-steps-tests suite + help_steps_test_lib.bsh.

## Regression for derivative-maker 'help-steps/dm-build-official-one' EXPLICIT flavor+target
## selection -- the user-facing contract of the ISO-as-a-target rework:
##   - flavor AND target are REQUIRED (repeatable '--flavor' / '--target'); with neither, the
##     resolution is FAIL-CLOSED: a bare invocation dies (exit 1) with "No flavor selected", and
##     a flavor without a target dies with "No target selected". No implicit default set.
##   - 'iso' is an ORDINARY target, but ISO is flavor-gated (Kicksecure LXQt and the ci-tiny
##     boot-test flavor only; never Whonix) and is SPLIT OUT of the VM-image './derivative-maker'
##     call, routed to its own '--target iso' build/upload.
##   - '--target qcow2' alone builds the VM image with NO ISO build and NO ISO upload (the win:
##     an ISO is no longer forced onto every build).
## Drives the REAL shipped script via its own '--show-steps' hook (TESTING_MODE=1 makes run_cmd
## PRINT each dispatched command instead of running it), cwd = the checkout so './derivative-maker'
## + './build-steps.d/*' resolve. No monkey-patching, no build, no root, no network. The Phase-3
## per-flavor image builds are './derivative-maker ...' lines; the Phase-4 uploads are
## 'dm-upload-images ...' lines (the prep phases emit './build-steps.d/*' lines, never either).
## CANARY: a tool that reinstated an implicit flavor/target default would NOT die on a bare
## invocation; a tool that mixed iso into the VM call, dropped the iso split, or forced an ISO
## onto a VM-only build would emit the wrong per-flavor lines -- all FAIL here.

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

subject="$(locate_help_step dm-build-official-one "${DM_BUILD_OFFICIAL_ONE:-}" "${test_dir}")" \
   || exit 1
## The subject must be a READABLE REGULAR FILE. Check the RAW path (before the dirname/basename
## normalization below strips a trailing '/'), so a directory target or a POSIX-invalid trailing-slash
## path (e.g. '.../dm-build-official-one/') fails CLOSED here (ENOTDIR -> test -f false) rather than
## being normalized into a runnable path or reaching 'bash "${subject}"' as a cryptic 'Is a directory'.
if [ ! -f "${subject}" ] || [ ! -r "${subject}" ]; then
   printf '%s\n' "FATAL: subject '${subject}' is not a readable regular file; point DM_BUILD_OFFICIAL_ONE at <checkout>/help-steps/dm-build-official-one." >&2
   exit 1
fi
## Resolve the subject and its checkout to ONE PHYSICAL tree. drive() cd's into the checkout and runs
## the subject there; dm-build-official-one then loads its helper-scripts via
## "dirname ${BASH_SOURCE}"/../packages/..., which the kernel resolves PHYSICALLY (a symlinked
## help-steps/ is followed before the '..'). So the checkout we cd into must be the subject's PHYSICAL
## grandparent, or a symlinked help-steps/ would load build-steps from one tree and helper-scripts
## from another. Resolve the help-steps dir with 'cd -P' (physical + absolute -- also fixing a
## relative subject that drive()'s cd would otherwise break), keep the script basename
## un-dereferenced, require the help-steps layout, then fail CLOSED unless the checkout holds
## ./derivative-maker -- so a wrong tree is caught here, never dry-planned.
## Physical ('cd -P', not logical 'cd -L') is DELIBERATE: a relative subject through a symlinked cwd
## resolves to the ON-DISK tree, matching how dm-build-official-one itself resolves its helper-scripts
## (kernel symlink resolution), not the shell's logical $PWD -- the two must agree or helpers and
## build-steps load from different trees.
## unset CDPATH in the subshell: with CDPATH set, 'cd' echoes the matched dir to stdout, which would
## be captured alongside 'pwd -P' and corrupt subject_dir.
subject_dir="$(unset CDPATH; cd -P -- "$(dirname -- "${subject}")" && pwd -P)" || {
   printf '%s\n' "FATAL: cannot resolve the directory of subject '${subject}'; point DM_BUILD_OFFICIAL_ONE or DERIVATIVE_MAKER_DIR at a real derivative-maker checkout." >&2
   exit 1
}
if [ "$(basename -- "${subject_dir}")" != "help-steps" ]; then
   printf '%s\n' "FATAL: subject '${subject}' is not at <checkout>/help-steps/dm-build-official-one; point DM_BUILD_OFFICIAL_ONE or DERIVATIVE_MAKER_DIR at a real derivative-maker checkout." >&2
   exit 1
fi
subject="${subject_dir}/$(basename -- "${subject}")"
## Re-check AFTER normalization too: the raw-path check above does not catch a resolved path that
## only now fails -- e.g. one exceeding PATH_MAX (ENAMETOOLONG) once made absolute -- which would
## otherwise reach drive() as a cryptic 'bash: ... File name too long' (rc 126). Both checks are
## needed: the raw check rejects a trailing-slash/dir target, this one the resolved-path failures.
if [ ! -f "${subject}" ] || [ ! -r "${subject}" ]; then
   printf '%s\n' "FATAL: resolved subject '${subject}' is not a readable regular file; point DM_BUILD_OFFICIAL_ONE at <checkout>/help-steps/dm-build-official-one." >&2
   exit 1
fi
dm_checkout="$(dirname -- "${subject_dir}")"
if [ ! -x "${dm_checkout}/derivative-maker" ]; then
   printf '%s\n' "FATAL: resolved checkout '${dm_checkout}' has no ./derivative-maker; point DM_BUILD_OFFICIAL_ONE / DERIVATIVE_MAKER_DIR at a real checkout." >&2
   exit 1
fi

work="$(mktemp --directory)"
cleanup_handler() { safe-rm --recursive --force -- "${work}"; }
trap cleanup_handler EXIT

## drive ARGS... -> OUT=stdout (the printed step list), ERR=stderr (log/trace), RC=exit code of one
## '--show-steps' run with the given --flavor/--target argv. cwd=the checkout so the build-step
## globs + './derivative-maker' resolve. The script ends in exit, so '|| RC=$?' captures a fail-
## closed die without aborting this errexit suite.
OUT=""
ERR=""
RC=0
drive() {
   local outf="${work}/out" errf="${work}/err"
   RC=0
   ## Unset the selection env vars so each case tests EXACTLY its argv: an inherited
   ## flavors_list / dist_build_multi_target_list / dist_build_only_packages would otherwise
   ## feed the orchestrator and defeat the fail-closed (d) assertions below.
   ( cd -- "${dm_checkout}" \
       && env -u flavors_list -u dist_build_multi_target_list -u dist_build_only_packages -u dist_build_standalone \
          bash "${subject}" --show-steps "$@" ) >"${outf}" 2>"${errf}" || RC=$?
   OUT="$(cat -- "${outf}")"
   ERR="$(cat -- "${errf}")"
}

## the Phase-3 './derivative-maker' build lines (may be empty); quiet greps read this via a
## here-string, never a pipe (R-161: a quiet grep must not consume a pipe).
build_lines() { printf '%s\n' "${OUT}" | grep -- './derivative-maker' || true; }
## a Phase-3 per-flavor image build line ('./derivative-maker ...') carrying --target T and flavor F?
build_has() { local l; l="$(build_lines | grep -- "--target $1")" || true; grep --quiet -- "--flavor $2" <<< "${l}"; }
## a Phase-4 upload line ('dm-upload-images ...') carrying --target T?
upload_has_target() { local l; l="$(printf '%s\n' "${OUT}" | grep -- 'dm-upload-images')" || true; grep --quiet -- "--target $1" <<< "${l}"; }
## count of Phase-3 per-flavor image build lines.
build_line_count() { local n; n="$(printf '%s\n' "${OUT}" | grep -c -- './derivative-maker')" || true; printf '%s' "${n:-0}"; }
## does any SINGLE './derivative-maker' line carry an ISO target AND a SECOND, non-ISO target?
## That is the iso-into-VM mix the split must forbid (parse-cmd would set dist_build_iso +
## the VM type together on one invocation). TARGET-AGNOSTIC: a line is "mixed" when it carries
## an iso target ('--target iso' or '--target=iso') AND more than one '--target'/'--target='
## token total -- so a second target of ANY name/form (qcow2, virtualbox, raw, utm, windows;
## space OR equals form) is caught, not just qcow2.
iso_vm_mixed() {
   local line n
   while IFS= read -r line; do
      case "${line}" in
         *'--target iso'*|*'--target=iso'*)
            n="$(grep -o -- '--target[ =]' <<< "${line}" | wc -l)" || true
            [ "${n:-0}" -gt 1 ] && return 0
            ;;
      esac
   done < <(build_lines)
   return 1
}

## --- (c) --target iso alone: ISO-only, no VM './derivative-maker' line ------------------------
drive --flavor kicksecure-lxqt --target iso
if [ "${RC}" -eq 0 ] \
   && [ "$(build_line_count)" = "1" ] \
   && build_has iso kicksecure-lxqt \
   && ! grep --quiet -- '--target qcow2' <<< "$(build_lines)" \
   && ! upload_has_target qcow2; then
   pass "iso-only: a single ISO build for kicksecure-lxqt, no VM build/upload line"
else
   fail "iso-only contract wrong; rc=${RC} builds=<<<$(printf '%s\n' "${OUT}" | grep -- './derivative-maker')>>>"
fi

## --- (b) --target qcow2 alone: the VM image builds, NO ISO build, NO ISO upload (the win) -----
drive --flavor kicksecure-lxqt --target qcow2
if [ "${RC}" -eq 0 ] \
   && [ "$(build_line_count)" = "1" ] \
   && build_has qcow2 kicksecure-lxqt \
   && ! grep --quiet -- '--target iso' <<< "$(build_lines)" \
   && ! upload_has_target iso; then
   pass "qcow2-only: the VM image builds with NO ISO build and NO ISO upload (the win)"
else
   fail "qcow2-only forced an ISO or failed; rc=${RC} builds=<<<$(printf '%s\n' "${OUT}" | grep -- './derivative-maker')>>> uploads=<<<$(printf '%s\n' "${OUT}" | grep -- 'dm-upload-images')>>>"
fi

## --- (a) a full explicit set across an ISO + a non-ISO flavor: ISO is flavor-gated to LXQt -----
## kicksecure-lxqt (ISO-capable) + whonix-gateway-cli (never ISO), both getting qcow2. The ISO
## build must appear for kicksecure-lxqt ONLY; both flavors get the qcow2 VM build.
drive --flavor kicksecure-lxqt --flavor whonix-gateway-cli --target iso --target qcow2
## EXACTLY 3 build lines (lxqt-iso, lxqt-qcow2, whonix-qcow2) and NO single line mixing iso
## with a VM target -- so a tool that mixed iso into the VM call (one line with both) or
## dropped the iso split is caught, not just the per-(target,flavor) presence checks.
if [ "${RC}" -eq 0 ] \
   && [ "$(build_line_count)" = "3" ] \
   && ! iso_vm_mixed \
   && build_has iso kicksecure-lxqt \
   && ! build_has iso whonix-gateway-cli \
   && build_has qcow2 kicksecure-lxqt \
   && build_has qcow2 whonix-gateway-cli; then
   pass "full set: ISO built for kicksecure-lxqt only (flavor-gated, split out); qcow2 for both flavors"
else
   fail "ISO flavor-gating or VM fan-out wrong; rc=${RC} builds=<<<$(printf '%s\n' "${OUT}" | grep -- './derivative-maker')>>>"
fi

## --- (d) fail-closed: no --flavor dies "No flavor selected" -----------------------------------
drive --target iso
if [ "${RC}" -eq 1 ] && grep --quiet --fixed-strings -- 'No flavor selected' <<< "${ERR}" \
   && ! grep --quiet -- './derivative-maker' <<< "${OUT}"; then
   pass "no --flavor -> fail-closed (die 1, 'No flavor selected'), no build dispatched"
else
   fail "missing --flavor did not fail closed; rc=${RC} err=<<<$(printf '%s\n' "${ERR}" | tail -3)>>>"
fi

## --- (d) fail-closed: a flavor without a target dies "No target selected" ---------------------
drive --flavor kicksecure-lxqt
if [ "${RC}" -eq 1 ] && grep --quiet --fixed-strings -- 'No target selected' <<< "${ERR}" \
   && ! grep --quiet -- './derivative-maker' <<< "${OUT}"; then
   pass "--flavor without --target -> fail-closed (die 1, 'No target selected'), no build dispatched"
else
   fail "missing --target did not fail closed; rc=${RC} err=<<<$(printf '%s\n' "${ERR}" | tail -3)>>>"
fi

## --- (e) '--target windows' alone builds something only for a unified Whonix LXQt set ---------
refuses_windows() {
   local label="$1"
   shift
   drive "$@"
   if [ "${RC}" -eq 1 ] && grep --quiet --fixed-strings -- 'No Windows installer would be built' <<< "${ERR}" \
      && ! grep --quiet --fixed-strings --regexp='build-steps.d' --regexp='./derivative-maker' <<< "${OUT}"; then
      pass "${label} -> refused before any build step"
   else
      fail "${label} -> not refused; rc=${RC} err=<<<$(printf '%s\n' "${ERR}" | tail -3)>>>"
   fi
}
accepts_windows() {
   local label="$1"
   shift
   drive "$@"
   if [ "${RC}" -eq 0 ] && build_has windows whonix-workstation-lxqt; then
      pass "${label} -> built"
   else
      fail "${label} -> not built; rc=${RC} err=<<<$(printf '%s\n' "${ERR}" | tail -3)>>>"
   fi
}
refuses_windows 'windows-only standalone' --flavor whonix-workstation-lxqt --target windows --standalone true
refuses_windows 'windows-only Whonix CLI' --flavor whonix-workstation-cli --target windows
refuses_windows 'windows-only Kicksecure' --flavor kicksecure-lxqt --target windows
refuses_windows 'windows-only gateway without a workstation' --flavor whonix-gateway-lxqt --target windows
accepts_windows 'windows-only gateway and workstation' --flavor whonix-gateway-lxqt --flavor whonix-workstation-lxqt --target windows
drive --flavor kicksecure-lxqt --target iso --target windows
if [ "${RC}" -eq 0 ] && build_has iso kicksecure-lxqt; then
   pass "iso plus windows -> the ISO is still built"
else
   fail "iso plus windows -> no ISO build; rc=${RC} err=<<<$(printf '%s\n' "${ERR}" | tail -3)>>>"
fi
drive --flavor kicksecure-lxqt --target qcow2 --only-packages ''
if [ "${RC}" -eq 0 ] && build_has qcow2 kicksecure-lxqt; then
   pass "an empty --only-packages -> normal build"
else
   fail "an empty --only-packages -> no normal build; rc=${RC} err=<<<$(printf '%s\n' "${ERR}" | tail -3)>>>"
fi
accepts_windows 'windows-only unified Whonix LXQt' --flavor whonix-workstation-lxqt --target windows
accepts_windows 'windows plus virtualbox standalone' --flavor whonix-workstation-lxqt --target windows --target virtualbox --standalone true

if [ "${test_failures}" -ne 0 ]; then
   printf '%s\n' "FAILED: ${test_failures} assertion(s)." >&2
   exit 1
fi
printf '%s\n' "OK: dm-build-official-one requires explicit flavor+target (fail-closed), splits the flavor-gated ISO out of the VM-image build, and forces no ISO onto a VM-only build."
