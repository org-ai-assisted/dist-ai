#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Regression for dm-image-build's `--arch`, `--target` and `--smbios-reader` passthrough:
##   - default (no flags) -> dist_build_target_arch=<native>, dist_build_multi_target_list='iso'
##     (single-image default), NO top-level --target forwarded, dist_build_smbios_reader=false
##   - --arch arm64           -> dist_build_target_arch=arm64 (CROSS-build on an amd64 host)
##   - --target virtualbox    -> dist_build_multi_target_list='virtualbox' (the chosen single target
##     replaces the default 'iso')
##   - --target virtualbox --target qcow2 -> repeatable; the set accumulates to 'virtualbox qcow2'
##   - --arch bogus does NOT crash the parser (dm/parse-cmd validates the arch itself)
##   - --smbios-reader true -> '--smbios-reader true' forwarded to dm-build-official AND
##     dist_build_unlock_dangerous_options=true exported, i.e. routed through the build's
##     dangerous-option gate exactly as CI does (unlock alone WITHOUT the forwarded arg would
##     SKIP error_dangerous_option_maybe); false/absent -> neither
##   - dist_build_smbios_reader is ALWAYS exported from the flag (default false): the var is on
##     dm's env-keep list and 10_misc.bsh only default_if_empty's it, so an inherited
##     dist_build_smbios_reader=true from the caller MUST be clobbered or it would bake the reader
##     in with the gate skipped. A non-boolean --smbios-reader errors (exit 2), never reaching the
##     build spine
## Drives the REAL main() (sourced define-only), with the build spine as a recorder stub that
## captures the EXPORTED env (not just argv), in a fake checkout. No VM, no root, no git repo.
## CANARY: a flag dm-image-build does not recognize errors as an unknown argument (exit 2) and
## never reaches the recorder, so the arch / target-set / smbios assertions below would FAIL -- the
## suite catches a tool that lost a flag or stopped reaching the build spine.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

test_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

subject=""
for candidate in "${DM_IMAGE_BUILD:-}" \
   "${test_dir}/../../bin/dm-image-build" \
   "/usr/bin/dm-image-build"; do
   [ -n "${candidate}" ] || continue
   if [ -x "${candidate}" ]; then
      subject="$(readlink --canonicalize -- "${candidate}")"
      break
   fi
done
[ -n "${subject}" ] || { printf '%s\n' "FATAL: dm-image-build not found (set DM_IMAGE_BUILD)." >&2; exit 1; }

work="$(mktemp --directory)"
# shellcheck disable=SC2317  ## runs via the EXIT trap
cleanup() { safe-rm --recursive --force -- "${work}"; }
trap cleanup EXIT

## Fake checkout: a .git dir (so the checkout guard passes) + recorder build-spine stubs. The
## dm-build-official recorder captures the two env vars this suite asserts on.
fakedir="${work}/dm"
mkdir -p -- "${fakedir}/.git" "${fakedir}/help-steps"
export DMBO_ARCH="${work}/dmbo.arch"
export DMBO_MULTI="${work}/dmbo.multi"
export DMBO_UNLOCK="${work}/dmbo.unlock"
export DMBO_SMBIOS="${work}/dmbo.smbios"
export DMBO_ARGV="${work}/dmbo.argv"
printf '%s\n' '#!/bin/bash' 'exit 0' > "${fakedir}/help-steps/signing-key-create"
printf '%s\n' '#!/bin/bash' 'exit 0' > "${fakedir}/help-steps/sign-and-tag"
# shellcheck disable=SC2016  ## recorder body: the dist_build_* vars + $* expand when the STUB runs
printf '%s\n' '#!/bin/bash' \
   'printf "%s" "${dist_build_target_arch:-UNSET}" > "${DMBO_ARCH}"' \
   'printf "%s" "${dist_build_multi_target_list-UNSET}" > "${DMBO_MULTI}"' \
   'printf "%s" "${dist_build_unlock_dangerous_options-UNSET}" > "${DMBO_UNLOCK}"' \
   'printf "%s" "${dist_build_smbios_reader-UNSET}" > "${DMBO_SMBIOS}"' \
   'printf "%s\n" "$*" > "${DMBO_ARGV}"' \
   'sleep 0.1; touch -- "${HOME}/derivative-binary/kicksecure-lxqt_amd64/Kicksecure.iso"' \
   'exit 0' > "${fakedir}/help-steps/dm-build-official"
chmod +x -- "${fakedir}/help-steps/"*

## main()'s post-build image listing globs "${HOME}/derivative-binary"; point HOME at a fake output
## tree where the stub build creates one flavor image, so the Guard-2 backstop (rc=0 yet no flavor image) stays satisfied
## deterministically, independent of the real home. Without this the MAIN_RC==0 assertions would
## silently depend on a primed host.
fakehome="${work}/home"
mkdir -p -- "${fakehome}/derivative-binary/kicksecure-lxqt_amd64"
export HOME="${fakehome}"
## The fixture above is UNSLOTTED; dm-image-build globs "${HOME}/derivative-binary/${effective_slot}/*/*",
## so an inherited dist_build_slot would miss it and trip the no-flavor-image guard. Neutralize it
## (matches build_slot_test.sh / no_flavor_image_guard_test.sh).
unset dist_build_slot

## Stub the host-poking commands main() runs in its cascade. dpkg --print-architecture returns a
## fixed native arch so the default-arch assertion is deterministic.
# shellcheck disable=SC2317  ## called by the sourced main()
git() { case "$*" in "rev-parse HEAD") printf '%s\n' deadbeefdeadbeef ;; *) : ;; esac; }
# shellcheck disable=SC2317
sudo() { return 0; }
# shellcheck disable=SC2317
dpkg() { if [ "${1:-}" = "--print-architecture" ]; then printf '%s\n' amd64; fi; }

# shellcheck disable=SC1090
source "${subject}"

## Simulate the OVH build host: the build path is refused inside a Qubes qube (the suite's
## own environment), so override the host guard to let main() reach the build spine.
# shellcheck disable=SC2317  ## called by the sourced main()
running_in_qube() { return 1; }

pass=0
fail=0
check() { if [ "$2" -eq 0 ]; then pass=$(( pass + 1 )); printf '%s\n' "PASS: $1"; else fail=$(( fail + 1 )); printf '%s\n' "FAIL: $1"; fi; }

## run_main ARGS... -> sets MAIN_RC and the DMBO_ARCH / DMBO_MULTI recorder files (empty if the
## build spine was never reached). main() ends in `exit`, so run it in a subshell.
run_main() {
   true > "${DMBO_ARCH}"
   true > "${DMBO_MULTI}"
   true > "${DMBO_UNLOCK}"
   true > "${DMBO_SMBIOS}"
   true > "${DMBO_ARGV}"
   MAIN_RC=0
   ( main --dir "${fakedir}" "$@" ) >/dev/null 2>&1 || MAIN_RC=$?
}
has() { case "$2" in *"$1"*) return 0 ;; *) return 1 ;; esac }

## run_main_env NAME=VAL ... -- ARGS...: run main() with the given vars EXPORTED in the caller
## environment (the subshell inherits them), to prove dm-image-build clobbers an inherited
## dist_build_smbios_reader instead of letting it survive into the build.
run_main_env() {
   local -a env_assign=()
   while [ "$#" -gt 0 ] && [ "$1" != "--" ]; do env_assign+=("$1"); shift; done
   shift  ## drop the "--"
   true > "${DMBO_ARCH}"
   true > "${DMBO_MULTI}"
   true > "${DMBO_UNLOCK}"
   true > "${DMBO_SMBIOS}"
   true > "${DMBO_ARGV}"
   MAIN_RC=0
   ( export "${env_assign[@]}"; main --dir "${fakedir}" "$@" ) >/dev/null 2>&1 || MAIN_RC=$?
}

## --- default: native arch, single-image 'iso' target set, no top-level --target -----------------
run_main
rc=0; [ "$(cat -- "${DMBO_ARCH}")" = "amd64" ] || rc=1
check 'default -> dist_build_target_arch=<native> (amd64 stub)' "${rc}"
rc=0; [ "$(cat -- "${DMBO_MULTI}")" = "iso" ] || rc=1
check 'default -> dist_build_multi_target_list=iso (single-image default)' "${rc}"
## Default forwards NO top-level --target; the target set rides in dist_build_multi_target_list.
rc=0; if has '--target' "$(cat -- "${DMBO_ARGV}")"; then rc=1; fi
check 'default -> no top-level --target forwarded (target set rides in the env)' "${rc}"
## Default MUST NOT enable the reader: no --smbios-reader arg, no dangerous-option unlock.
rc=0; if has '--smbios-reader' "$(cat -- "${DMBO_ARGV}")"; then rc=1; fi
check 'default -> no --smbios-reader forwarded (reader off by default)' "${rc}"
rc=0; [ "$(cat -- "${DMBO_UNLOCK}")" != "true" ] || rc=1
check 'default -> dangerous options NOT unlocked' "${rc}"
## Default MUST export dist_build_smbios_reader=false explicitly (clobber any inherited value).
rc=0; [ "$(cat -- "${DMBO_SMBIOS}")" = "false" ] || rc=1
check 'default -> dist_build_smbios_reader exported false (not UNSET)' "${rc}"

## --- --arch arm64: cross-build arch forwarded -------------------------------------------------
run_main --arch arm64
rc=0; [ "$(cat -- "${DMBO_ARCH}")" = "arm64" ] || rc=1
check '--arch arm64 -> dist_build_target_arch=arm64' "${rc}"

## --- --target virtualbox: the chosen single target replaces the default 'iso' -------------------
run_main --target virtualbox
rc=0; [ "$(cat -- "${DMBO_MULTI}")" = "virtualbox" ] || rc=1
check '--target virtualbox -> dist_build_multi_target_list=virtualbox' "${rc}"
## MUST NOT leak a top-level --target into "$@": dm-build-official-one appends "$@" to the per-flavor
## VM build, so a leaked --target iso would make the OVA build ALSO build an ISO.
rc=0; if has '--target' "$(cat -- "${DMBO_ARGV}")"; then rc=1; fi
check '--target build does NOT forward a top-level --target' "${rc}"

## --- the arm64 VirtualBox OVA case: arch + target together ------------------------------------
run_main --flavor kicksecure-cli --arch arm64 --target virtualbox
rc=0; [ "$(cat -- "${DMBO_ARCH}")" = "arm64" ] && [ "$(cat -- "${DMBO_MULTI}")" = "virtualbox" ] || rc=1
check 'arm64 + virtualbox together -> both env vars set' "${rc}"

## --- a repeatable --target accumulates into a multi-value set --------------------------------
run_main --target virtualbox --target qcow2
rc=0; [ "$(cat -- "${DMBO_MULTI}")" = "virtualbox qcow2" ] || rc=1
check '--target virtualbox --target qcow2 -> set accumulates to "virtualbox qcow2"' "${rc}"

## --- arch validation is dm/parse-cmd's job, not this wrapper's: any arch string is forwarded,
## the build does not crash early (parse-cmd rejects an invalid arch downstream) ----------------
run_main --arch bogus
rc=0; [ "${MAIN_RC}" -eq 0 ] && [ "$(cat -- "${DMBO_ARCH}")" = "bogus" ] || rc=1
check '--arch <any> forwarded verbatim (parse-cmd validates, not dm-image-build)' "${rc}"

## --- --smbios-reader true: bakes in the GRUB SMBIOS cmdline reader (boot-test images only) ------
run_main --smbios-reader true
rc=0; [ "${MAIN_RC}" -eq 0 ] && has '--smbios-reader true' "$(cat -- "${DMBO_ARGV}")" \
   && [ "$(cat -- "${DMBO_UNLOCK}")" = "true" ] \
   && [ "$(cat -- "${DMBO_SMBIOS}")" = "true" ] || rc=1
check '--smbios-reader true -> forwarded as build arg + dangerous options unlocked' "${rc}"

## --- --smbios-reader false: explicit off is honored (same as default) -------------------------
run_main --smbios-reader false
rc=0
[ "${MAIN_RC}" -eq 0 ] || rc=1
[ "$(cat -- "${DMBO_UNLOCK}")" != "true" ] || rc=1
[ "$(cat -- "${DMBO_SMBIOS}")" = "false" ] || rc=1
if has '--smbios-reader' "$(cat -- "${DMBO_ARGV}")"; then rc=1; fi
check '--smbios-reader false -> not forwarded, dangerous options not unlocked' "${rc}"

## --- --smbios-reader bogus: a non-boolean errors (exit 2) and never reaches the build spine ----
run_main --smbios-reader bogus
rc=0; [ "${MAIN_RC}" -eq 2 ] && [ "$(cat -- "${DMBO_ARGV}")" = "" ] || rc=1
check '--smbios-reader <non-boolean> -> exit 2, build spine not reached' "${rc}"

## --- the arm64 VirtualBox boot-test case: arch + multi-target + smbios-reader together ---------
run_main --flavor kicksecure-cli --arch arm64 --target virtualbox --smbios-reader true
rc=0; [ "$(cat -- "${DMBO_ARCH}")" = "arm64" ] \
   && [ "$(cat -- "${DMBO_MULTI}")" = "virtualbox" ] \
   && has '--smbios-reader true' "$(cat -- "${DMBO_ARGV}")" \
   && [ "$(cat -- "${DMBO_UNLOCK}")" = "true" ] || rc=1
check 'arm64 + virtualbox + smbios-reader together -> arch/multi env + reader arg + unlock' "${rc}"

## --- CANARY: an inherited dist_build_smbios_reader=true must NOT survive when the flag is off ---
## dist_build_smbios_reader is on dm's env-keep list (95_env-vars-keep.bsh) and 10_misc.bsh only
## default_if_empty's it, so without an explicit export the caller's inherited `true` would cross
## into the build and bake the GRUB SMBIOS reader in -- with the dangerous-option gate SKIPPED,
## since the off path forwards no --smbios-reader arg for parse-cmd to gate on. dm-image-build must
## clobber the inherited value to the flag default (false). FAILS on code that only unlocks-on-true.
run_main_env dist_build_smbios_reader=true --
rc=0
[ "$(cat -- "${DMBO_SMBIOS}")" = "false" ] || rc=1
if has '--smbios-reader' "$(cat -- "${DMBO_ARGV}")"; then rc=1; fi
[ "$(cat -- "${DMBO_UNLOCK}")" != "true" ] || rc=1
check 'inherited dist_build_smbios_reader=true + flag OFF -> clobbered false, no arg, no unlock' "${rc}"

run_main_env dist_build_smbios_reader=true -- --smbios-reader false
rc=0
[ "$(cat -- "${DMBO_SMBIOS}")" = "false" ] || rc=1
if has '--smbios-reader' "$(cat -- "${DMBO_ARGV}")"; then rc=1; fi
[ "$(cat -- "${DMBO_UNLOCK}")" != "true" ] || rc=1
check 'inherited dist_build_smbios_reader=true + --smbios-reader false -> clobbered false' "${rc}"

## An inherited false must not block an explicit --smbios-reader true: the gate still runs via the
## forwarded arg, the reader is enabled, dangerous options unlocked.
run_main_env dist_build_smbios_reader=false -- --smbios-reader true
rc=0
[ "$(cat -- "${DMBO_SMBIOS}")" = "true" ] || rc=1
has '--smbios-reader true' "$(cat -- "${DMBO_ARGV}")" || rc=1
[ "$(cat -- "${DMBO_UNLOCK}")" = "true" ] || rc=1
check 'inherited dist_build_smbios_reader=false + --smbios-reader true -> true, arg forwarded, unlock' "${rc}"

printf '%s\n' "" "$(basename -- "$0"): ${pass} pass, ${fail} fail"
[ "${fail}" -eq 0 ] || exit 1
exit 0
