#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Regression for dm-image-build's `--build-slot`: opt-in COMPLETE per-slot isolation so
## concurrent SAME-USER builds (e.g. the legs of a --release-set) never collide. dm-image-build
## force-exports an EXPLICIT cowbuilder_cache_dir, honored FIRST by variables.d/70_cowbuilder.bsh
## (before its dist_build_slot branch), so an unqualified per-user value silently DEFEATED slot
## isolation for cowbuilder while output/apt were already slotted via dist_build_slot. The flag
## must therefore:
##   - export dist_build_slot=NAME (-> slot-qualifies output/apt/pbuilder.conf via
##     05_load-config.bsh + the directly-invoked signing-key-create's GPG home);
##   - qualify the forced cowbuilder_cache_dir by the EFFECTIVE slot (--build-slot, else an
##     inherited dist_build_slot) -> /var/cache/pbuilder/<user>/NAME, keeping cross-user isolation
##     AND adding per-slot;
##   - DEFAULT (no flag): per-user, unslotted (dist_build_slot empty,
##     cowbuilder_cache_dir=/var/cache/pbuilder/<user>) -- unchanged for dm-release-run;
##   - validate NAME ([A-Za-z0-9_-], non-empty, no leading '-') and reject otherwise, exit 2;
##   - compose with --release-set (orthogonal isolation axis, NOT mutually exclusive);
##   - slot-qualify the pre-build leaked-loop cleanup prefix too (release_leaked_build_loops),
##     so a peer SLOT's in-flight loops under derivative-binary/<other-slot>/ are NOT detached.
## Drives the REAL main() (sourced define-only); the build spine is a recorder stub capturing the
## EXPORTED cowbuilder_cache_dir / dist_build_slot / flavors_list + argv, and release_leaked_build_loops
## is a recorder capturing the cleanup prefix, in a fake checkout. No VM, no root, no git repo.
## CANARY: pre-change dm-image-build has no --build-slot flag, so `--build-slot foo` is an unknown
## argument (exit 2, "unknown argument") and never reaches the recorder; and without the effective-
## slot qualification it forces an UNSLOTTED /var/cache/pbuilder/<user> even with an inherited
## dist_build_slot, AND passes the UNSLOTTED "${HOME}/derivative-binary/" cleanup prefix -- so the
## slot/footgun/loop-cleanup assertions below do not hold on the old tool.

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

me_user="$(id -un)"

work="$(mktemp --directory)"
# shellcheck disable=SC2317  ## runs via the EXIT trap
cleanup() { safe-rm --recursive --force -- "${work}"; }
trap cleanup EXIT

## Fake checkout: a .git dir (so the checkout guard passes) + recorder build-spine stubs. The
## dm-build-official recorder captures the slot-relevant env dm-image-build exported (with `-UNSET`
## so UNSET and set-empty are DISTINGUISHED) plus the forwarded argv.
fakedir="${work}/dm"
mkdir -p -- "${fakedir}/.git" "${fakedir}/help-steps"
export DMBO_SLOT="${work}/dmbo.slot"
export DMBO_COW="${work}/dmbo.cow"
export DMBO_FLAVORS="${work}/dmbo.flavors"
export DMBO_ARGV="${work}/dmbo.argv"
export DMBO_LOOP="${work}/dmbo.loop"
printf '%s\n' '#!/bin/bash' 'exit 0' > "${fakedir}/help-steps/signing-key-create"
printf '%s\n' '#!/bin/bash' 'exit 0' > "${fakedir}/help-steps/sign-and-tag"
# shellcheck disable=SC2016  ## recorder body: the vars + $* expand when the STUB runs
printf '%s\n' '#!/bin/bash' \
  'printf "%s" "${dist_build_slot-UNSET}" > "${DMBO_SLOT}"' \
  'printf "%s" "${cowbuilder_cache_dir-UNSET}" > "${DMBO_COW}"' \
  'printf "%s" "${flavors_list-UNSET}" > "${DMBO_FLAVORS}"' \
  'printf "%s\n" "$*" > "${DMBO_ARGV}"' \
  'imgdir="${HOME}/derivative-binary${dist_build_slot:+/${dist_build_slot}}/recorder_amd64"' \
  'sleep 0.1; mkdir -p -- "${imgdir}" && touch -- "${imgdir}/recorder.iso"' \
  'exit 0' > "${fakedir}/help-steps/dm-build-official"
chmod +x -- "${fakedir}/help-steps/"*

## main()'s post-build image listing globs "${HOME}/derivative-binary"; point HOME at a fake output
## tree and have the recorder stub drop a flavor image at the EFFECTIVE-slot depth (the same
## dist_build_slot main() exports to the build spine), so the Guard-2 backstop (rc=0 yet no flavor
## image) stays satisfied for every run_main case regardless of slot, independent of the real home.
## run_main_listing overrides HOME with its own tree per call.
export HOME="${work}/home"

## Stub the host-poking commands main() runs in its cascade. No git repo/root needed.
# shellcheck disable=SC2317  ## called by the sourced main()
git() { case "$*" in "rev-parse HEAD") printf '%s\n' deadbeefdeadbeef ;; *) : ;; esac; }
# shellcheck disable=SC2317
sudo() { return 0; }
# shellcheck disable=SC2317
dpkg() { if [ "${1:-}" = "--print-architecture" ]; then printf '%s\n' amd64; fi; }

# shellcheck disable=SC1090
source "${subject}"

## Simulate the OVH build host: the build path is refused inside a Qubes qube (the suite's own
## environment), so override the host guard to let main() reach the build spine.
# shellcheck disable=SC2317  ## called by the sourced main()
running_in_qube() { return 1; }

## Recorder for the pre-build leaked-loop cleanup: capture the prefix main() passes, instead of
## shelling out to sudo/losetup. The prefix must be slot-qualified (derivative-binary/<slot>/) so a
## peer slot's loops are never matched; the unslotted default stays derivative-binary/.
# shellcheck disable=SC2317  ## called by the sourced main()
release_leaked_build_loops() {
  printf '%s' "$1" > "${DMBO_LOOP}"
}

pass=0
fail=0
check() { if [ "$2" -eq 0 ]; then pass=$(( pass + 1 )); printf '%s\n' "PASS: $1"; else fail=$(( fail + 1 )); printf '%s\n' "FAIL: $1"; fi; }

## run_main ARGS... -> sets MAIN_RC, records the recorder files (empty if the build spine was never
## reached). dist_build_slot is UNSET in the subshell so the default path is deterministic. main()
## ends in `exit`, so run it in a subshell.
run_main() {
  true > "${DMBO_SLOT}"
  true > "${DMBO_COW}"
  true > "${DMBO_FLAVORS}"
  true > "${DMBO_ARGV}"
  true > "${DMBO_LOOP}"
  MAIN_RC=0
  ( unset dist_build_slot; main --dir "${fakedir}" "$@" ) >/dev/null 2>&1 || MAIN_RC=$?
}

## run_main_slot VALUE ARGS...: run main() with dist_build_slot=VALUE EXPORTED in the caller
## environment (the subshell inherits it), to prove the forced cowbuilder path is qualified by an
## INHERITED slot too -- not only by --build-slot.
run_main_slot() {
  local slot_value="$1"; shift
  true > "${DMBO_SLOT}"
  true > "${DMBO_COW}"
  true > "${DMBO_FLAVORS}"
  true > "${DMBO_ARGV}"
  true > "${DMBO_LOOP}"
  MAIN_RC=0
  ( export dist_build_slot="${slot_value}"; main --dir "${fakedir}" "$@" ) >/dev/null 2>&1 || MAIN_RC=$?
}

## --- default: per-user, unslotted (unchanged for dm-release-run) ----------------------------------
run_main
rc=0; [ "${MAIN_RC}" -eq 0 ] || rc=1
check 'default -> build spine reached' "${rc}"
rc=0; [ "$(cat -- "${DMBO_SLOT}")" = "UNSET" ] || rc=1
check 'default -> dist_build_slot UNSET (no slot exported)' "${rc}"
rc=0; [ "$(cat -- "${DMBO_COW}")" = "/var/cache/pbuilder/${me_user}" ] || rc=1
check 'default -> cowbuilder_cache_dir is per-user, unslotted' "${rc}"
rc=0; [ "$(cat -- "${DMBO_LOOP}")" = "${HOME}/derivative-binary/" ] || rc=1
check 'default -> leaked-loop cleanup prefix is per-user, unslotted' "${rc}"

## --- --build-slot foo: complete per-slot isolation ------------------------------------------------
run_main --build-slot foo
rc=0; [ "${MAIN_RC}" -eq 0 ] || rc=1
check '--build-slot foo -> build spine reached' "${rc}"
rc=0; [ "$(cat -- "${DMBO_SLOT}")" = "foo" ] || rc=1
check '--build-slot foo -> dist_build_slot=foo (slots output/apt/pbuilder.conf/gpg)' "${rc}"
rc=0; [ "$(cat -- "${DMBO_COW}")" = "/var/cache/pbuilder/${me_user}/foo" ] || rc=1
check '--build-slot foo -> cowbuilder_cache_dir slot-qualified per-user+per-slot' "${rc}"
## CANARY: the leaked-loop cleanup prefix must be slot-qualified, so slot foo's cleanup cannot
## match a peer slot's loops under derivative-binary/<other>/. The old tool passed the unslotted
## "${HOME}/derivative-binary/", which matched every slot (the cross-slot clobber).
rc=0; [ "$(cat -- "${DMBO_LOOP}")" = "${HOME}/derivative-binary/foo/" ] || rc=1
check '--build-slot foo -> leaked-loop cleanup prefix slot-qualified (no cross-slot clobber)' "${rc}"

## --- inherited dist_build_slot (no flag) must ALSO slot cowbuilder (the footgun) ------------------
run_main_slot bar
rc=0; [ "$(cat -- "${DMBO_SLOT}")" = "bar" ] || rc=1
check 'inherited dist_build_slot=bar -> reaches the build (bar)' "${rc}"
rc=0; [ "$(cat -- "${DMBO_COW}")" = "/var/cache/pbuilder/${me_user}/bar" ] || rc=1
check 'inherited dist_build_slot=bar -> cowbuilder slot-qualified (env footgun closed)' "${rc}"
rc=0; [ "$(cat -- "${DMBO_LOOP}")" = "${HOME}/derivative-binary/bar/" ] || rc=1
check 'inherited dist_build_slot=bar -> leaked-loop cleanup prefix slot-qualified too' "${rc}"

## --- inherited dist_build_slot with a TRAVERSAL value must be rejected (not routed into paths) ----
## An inherited value skips the --build-slot parse-time guard; it still flows into the root-run
## cowbuilder path + the listing glob, so a '..' / '../x' / '.' must exit 2 before the build spine.
for bad in "../x" ".." "."; do
  run_main_slot "${bad}"
  rc=0
  [ "${MAIN_RC}" -eq 2 ] || rc=1
  [ ! -s "${DMBO_ARGV}" ] || rc=1
  check "inherited dist_build_slot='${bad}' -> rejected (exit 2, spine not reached)" "${rc}"
done

## --- the inherited-slot check runs on the read-only --check-only path too -------------------------
## Regression: the effective-slot validation sits BEFORE the --check-only early exit, so an inherited
## traversal value fails CONSISTENTLY whether or not a build follows. Previously the check lived in
## the build block (after the --check-only exit), so `--check-only` wrongly reported args "validated"
## and exited 0 for the same invalid value a real build rejected.
run_main_slot "../x" --check-only
rc=0
[ "${MAIN_RC}" -eq 2 ] || rc=1
[ ! -s "${DMBO_ARGV}" ] || rc=1
check 'inherited dist_build_slot=../x + --check-only -> rejected (exit 2, not a false "validated")' "${rc}"

## --- invalid slot names rejected, build spine NOT reached -----------------------------------------
for bad in "../x" "-x" ""; do
  run_main --build-slot "${bad}"
  rc=0
  [ "${MAIN_RC}" -eq 2 ] || rc=1
  [ ! -s "${DMBO_ARGV}" ] || rc=1
  check "--build-slot '${bad}' -> rejected (exit 2, spine not reached)" "${rc}"
done

## run_main_listing SLOT_DIR ARGS...: pre-create a fake ${HOME}/derivative-binary[/SLOT]/<flavor>/img
## tree, run main() with that HOME (build spine stubbed -> build_rc 0), and capture the post-build
## image listing (stdout) into MAIN_OUT. Proves the listing glob matches the ACTUAL output depth --
## a slot nests one directory deeper (derivative-binary/<slot>/<flavor>/img), so a bare two-level
## glob would miss a SUCCESSFUL slotted build and print a false "no image found".
run_main_listing() {
  local slot_dir="$1"; shift
  local fakehome="${work}/home"
  safe-rm --recursive --force -- "${fakehome}"
  local img_dir="${fakehome}/derivative-binary${slot_dir:+/${slot_dir}}/kicksecure-lxqt_amd64"
  mkdir -p -- "${img_dir}"
  true > "${img_dir}/Kicksecure.iso"
  MAIN_RC=0
  MAIN_OUT="$( export HOME="${fakehome}"; unset dist_build_slot; main --dir "${fakedir}" "$@" 2>/dev/null )" || MAIN_RC=$?
}

## --- post-build listing finds the (slot-nested) image -- no false "no image found" ---------------
run_main_listing foo --build-slot foo
rc=0; case "${MAIN_OUT}" in *"/derivative-binary/foo/kicksecure-lxqt_amd64/Kicksecure.iso"*) ;; *) rc=1 ;; esac
check '--build-slot foo -> listing finds the slot-nested image (glob depth matches output)' "${rc}"
run_main_listing ""
rc=0; case "${MAIN_OUT}" in *"/derivative-binary/kicksecure-lxqt_amd64/Kicksecure.iso"*) ;; *) rc=1 ;; esac
check 'default -> listing finds the unslotted image (default depth unbroken)' "${rc}"

## --- composes with --release-set (orthogonal; NOT mutually exclusive) -----------------------------
run_main --build-slot rel --release-set
rc=0; [ "${MAIN_RC}" -eq 0 ] || rc=1
check '--build-slot rel --release-set -> accepted (not mutually exclusive)' "${rc}"
rc=0; [ "$(cat -- "${DMBO_SLOT}")" = "rel" ] || rc=1
check '--build-slot rel --release-set -> dist_build_slot=rel' "${rc}"
## --release-set still drives: flavors_list = the explicit full release flavor list.
rc=0; [ "$(cat -- "${DMBO_FLAVORS}")" = "kicksecure-lxqt kicksecure-cli whonix-gateway-lxqt whonix-workstation-lxqt whonix-gateway-cli whonix-workstation-cli" ] || rc=1
check '--build-slot rel --release-set -> release-set still applies (explicit flavor list)' "${rc}"

printf '%s\n' "" "$(basename -- "$0"): ${pass} pass, ${fail} fail"
[ "${fail}" -eq 0 ] || exit 1
exit 0
