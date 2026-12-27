#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: no-has -- self-contained e2e; dep presence is checked with command -v (helper-scripts
## has.bsh is not sourced here, to keep the throwaway-sshd harness standalone).

## e2e for the derivative-maker REAL image-upload path: drives the ACTUAL dm-upload-images
## show_files + upload_files (sourced from the dm tree -- it is source-able: main() does not
## auto-run, and dist_build_source_run=true tells the sourced bootstrap this is a source run)
## against a THROWAWAY localhost sshd, authenticated with a
## freshly auto-generated ed25519 key, via real `rsync` over ssh in --dry-run (rsync's own -n, so
## nothing is written). This exercises the real file-list build + the real rsync-over-ssh loop +
## ssh key auth end to end, which the simulate-by-default build mocks. No root, no network beyond
## localhost; teardown kills the sshd and removes the scratch tree.
##
## SOURCE-ABILITY GUARD: the was_executed grep below + the show_files/upload_files function-defined
## checks after sourcing fail loud on a dm-upload-images whose main() auto-runs instead of being
## guarded -- so this test also guards the source-able refactor.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

case_dir="$(dirname -- "$(readlink --canonicalize -- "${BASH_SOURCE[0]}")")"

## To STDOUT, not stderr: dist-ai-tests-all captures a failing suite's STDOUT into its shown
## "captured output" block and drops stderr to a per-suite log it removes on exit, so a
## stderr-only reason is invisible in CI. Print the reason where the failure block will show it.
fail() { printf '%s\n' "FAIL: $1"; exit 1; }

## --- subject: the dm tree's REAL dm-upload-images (wired via DERIVATIVE_MAKER_DIR) ---
dm_dir="${DERIVATIVE_MAKER_DIR:-}"
[ -n "${dm_dir}" ] || fail "DERIVATIVE_MAKER_DIR is unset (dist-ai-tests-all wire)"
subject="${dm_dir}/packages/kicksecure/developer-meta-files/usr/bin/dm-upload-images"
[ -f "${subject}" ] || fail "no dm-upload-images at ${subject}"

## Hard dependencies (an absent one is an ENVIRONMENT bug -> FATAL, never a skip).
sshd_bin=""
for cand in /usr/sbin/sshd /usr/bin/sshd; do
   if [ -x "${cand}" ]; then
      sshd_bin="${cand}"
      break
   fi
done
[ -n "${sshd_bin}" ] || fail "sshd not found (openssh-server)"
command -v rsync >/dev/null || fail "rsync not found"
command -v ssh-keygen >/dev/null || fail "ssh-keygen not found (openssh-client)"
command -v ssh >/dev/null || fail "ssh not found (openssh-client)"
command -v python3 >/dev/null || fail "python3 not found (free-port picker)"

## --- pin dist_build_version BEFORE sourcing ---------------------------------------------------
## variables.d/40_version-paths.bsh RESPECTS a pre-set dist_build_version but COMPUTES one via
## `git describe` when it is unset -- a real version string (so a real versioned build dir, and an
## ABORT if the resolved tag carries a char outside [A-Za-z0-9._-]). Pin it so the source is
## deterministic. It does not need ${work}, so it is safe before the leakable resources exist.
## NOTE the asymmetry: vars the bootstrap FORCE-overrides during the source (rsync_cmd ->
## `echo simulate-only rsync` under CI/build_dry_run; error(); colors) must be set AFTER the
## source to win -- see the drive-time block below. Only a RESPECTED pre-set belongs here.
# shellcheck disable=SC2034
dist_build_version="testver"

## Pin the derivative-binary OUTPUT ROOT to a THROWAWAY dir (a RESPECTED pre-set --
## variables.d/05_load-config.bsh keeps a pre-set binary_build_folder_dist even when a
## dist_build_slot is set; its default is the HOME-relative ~/derivative-binary[/<slot>], which on a
## shared/CI host is often root-owned from a prior root build -> the source-time effects
## (99_effects.bsh: `mkdir --parents ${binary_build_folder_dist}` + the pbuilder.conf atomic-write)
## hit Permission denied). pbuilder.conf and the per-build dist_binary_build_folder both derive from
## this ROOT (70_cowbuilder.bsh:31; 40_version-paths.bsh:79), so pinning the root alone keeps every
## SOURCE-WRITTEN path under the temp dir -- pinning only the per-build child (as this did before)
## still left pbuilder.conf landing in the real ~/derivative-binary. The derived dist_binary_build_folder
## keeps 'derivative-binary' for the source's anti-traversal guard (40_version-paths.bsh:84). Not
## key-bearing, so creating it before the leakable ${work} exists is safe.
binary_build_root="$(mktemp --directory)"
## Canonicalize now: a symlinked TMPDIR makes mktemp return a path THROUGH the symlink, but the
## variables.d-derived child paths are realpath-resolved in the canary below -- the prefix test
## must compare against the same canonical root, or valid in-root paths spuriously fail.
binary_build_root="$(realpath -- "${binary_build_root}")"
# shellcheck disable=SC2034
binary_build_folder_dist="${binary_build_root}/derivative-binary"

## --- source the REAL dm-upload-images, before any leakable resource exists --------------------
## The bootstrap can EXIT mid-source (root_check runs `sudo --non-interactive -- test -d /usr`; on
## a non-root, no-passwordless-sudo, CI=true host it fails and pre's handler exits 1 WHILE pre's
## own `trap exithandler EXIT` is active, NOT ours). Sourcing BEFORE we create the sshd + the
## key-bearing ${work} means such a mid-source exit has nothing to leak. dist_build_source_run=true
## is parse-cmd's documented source-run signal (skips its "No option chosen!" arg check).
# shellcheck disable=SC2034
dist_build_source_run=true
## Fail fast if the subject is NOT source-able: match the ACTUAL main-guard invocation
## (`was_executed "${BASH_SOURCE`), not a bare 'was_executed' word a comment or error string could
## carry. SCOPE: this catches the realistic regression -- a STALE / un-refactored dm-upload-images
## that has no such guard at all (its main() auto-runs on source and, with no -n/wrapper yet set,
## could upload for REAL). It is a static heuristic, NOT proof: a subject carrying this exact text
## in a COMMENT while ALSO running `main "$@"` unguarded would pass -- that crafted shape is out of
## scope (an accidental stale subject has no guard text and IS caught; a hard guarantee would need
## sourcing in an isolated subprocess first, as swap_file_creator_source_probe.sh does).
## -F: the pattern is a LITERAL (the `${BASH_SOURCE` is a dollar-brace, not a regex/expansion).
# shellcheck disable=SC2016
grep --quiet -F -e 'was_executed "${BASH_SOURCE' "${subject}" || fail "dm-upload-images is not source-able (no was_executed main-guard) -- is the developer-meta-files gitlink bumped to the refactor?"
## Hermetic: clear any AMBIENT derived build paths so they derive SOLELY from our pinned
## binary_build_folder_dist root. variables.d default_if_empty RESPECTS a non-empty pre-set, so an
## inherited dist_binary_build_folder / pbuilder.conf path would otherwise make the source-time
## mkdir + pbuilder.conf write land OUTSIDE our throwaway root before the canary below could reject it.
## NOT cowbuilder_cache_dir: the cowbuilder BASE cache is never written during this source (no build
## runs; 70_cowbuilder.bsh only computes its path + defines set_cowbuilder_folders, called at build
## time in build-steps.d/1300), and on a real host with a --build-slot it legitimately resolves to
## /var/cache/pbuilder/<slot> -- a shared, persistent base chroot cache that does NOT belong in an
## ephemeral test root. So it is neither cleared here nor canary-checked below.
unset dist_binary_build_folder dist_build_pbuilder_config_file
# shellcheck disable=SC1090
source "${subject}"

## The bootstrap ran `set +o errexit` and installed its OWN EXIT + ERR + INT/TERM traps during the
## source. DROP all of them (our cleanup EXIT trap is claimed below, once ${work} exists) and
## re-assert OUR strict mode -- otherwise the sshd/keygen below would run under pre's ERR handler
## (auto-retry, an interactive prompt on a TTY, and an eval of dist_build_dispatch_before_retry).
trap - ERR INT TERM EXIT
set -o errexit
set -o nounset
set -o pipefail
set -o errtrace

[ "$(type -t show_files)" = "function" ] || fail "sourcing dm-upload-images did not define show_files (not source-able?)"
[ "$(type -t upload_files)" = "function" ] || fail "sourcing dm-upload-images did not define upload_files"

## Canary (fails on the old child-only pin): the leak this guards is pinning only the per-build
## child while the OUTPUT ROOT (binary_build_folder_dist) defaults to ~/derivative-binary, so the
## SOURCE-WRITTEN pbuilder.conf + the mkdir'd per-build folder (99_effects.bsh) land in the real
## (often root-owned) tree -> Permission denied. Assert every SOURCE-WRITTEN build path lives under
## our throwaway root. (cowbuilder_cache_dir is excluded on purpose -- see the unset note above: it
## is not written during this source and is legitimately /var/cache/pbuilder/<slot> on a real host.)
for leak_var in dist_build_pbuilder_config_file dist_binary_build_folder; do
   leak_val="${!leak_var:-}"
   [ -n "${leak_val}" ] || continue
   ## realpath -m canonicalizes `..` / symlink escapes lexically (no existence needed) so a
   ## non-literal path cannot slip past the prefix test; the prefix's trailing '/' stops a sibling
   ## like <root>-evil from matching <root>.
   leak_real="$(realpath -m -- "${leak_val}")"
   if [ "${leak_real#"${binary_build_root}/"}" = "${leak_real}" ]; then
      fail "${leak_var} leaked outside the test root (${binary_build_root}): ${leak_val} -> ${leak_real}"
   fi
done

work="$(mktemp --directory)"
sshd_pid=""
# shellcheck disable=SC2317  ## runs via the EXIT trap
cleanup() {
   trap "" EXIT INT TERM
   [ -z "${sshd_pid}" ] || kill "${sshd_pid}" 2>/dev/null || true
   ## Best-effort: a cleanup failure must not become the script's exit status (errexit +
   ## inherit_errexit are on) and so flip a PASS to a failure. Not a safe-rm||rm fallback.
   safe-rm --recursive --force -- "${work}" || true
   [ -z "${binary_build_root:-}" ] || safe-rm --recursive --force -- "${binary_build_root}" || true
   return 0
}
trap cleanup EXIT
## Clean up on a signal too (e.g. a suite-level timeout SIGTERM, or Ctrl-C): we dropped pre's
## INT/TERM handlers after the source, and an EXIT trap alone does NOT fire on an untrapped
## signal. Route each signal through `exit` -- which DOES run the EXIT trap -- so the sshd + the
## key-bearing ${work} are never orphaned. (128 + signal number: SIGTERM 15, SIGINT 2.)
# shellcheck disable=SC2317  ## runs via the signal traps below
## Run cleanup EXPLICITLY, then reset the handler and RE-RAISE, so the process dies BY the
## signal (WIFSIGNALED) and a parent can tell a signal-kill from a normal exit -- a bare
## `exit 143/130` cannot. cleanup() disarms the EXIT/INT/TERM traps (trap "" ...) so it does
## not re-run; it MUST run here because re-raising alone would skip it (an EXIT trap does not
## fire on signal death), orphaning the sshd + the key-bearing ${work}.
# shellcheck disable=SC2317  ## runs via the signal traps below
on_term() {
   cleanup
   trap - TERM
   kill -TERM "$$"
}
# shellcheck disable=SC2317  ## runs via the signal traps below
on_int() {
   cleanup
   trap - INT
   kill -INT "$$"
}
trap on_term TERM
trap on_int INT

## --- throwaway sshd on a free port, authorized with a freshly auto-gen ed25519 key ------------
## The build key idiom (ssh_key_create): `ssh-keygen -o -a 100 -t ed25519 -N ''`.
ssh-keygen -q -o -a 100 -t ed25519 -N '' -C "dm-upload-images-e2e" -f "${work}/id"
ssh-keygen -q -t ed25519 -N '' -f "${work}/hostkey"
cp -- "${work}/id.pub" "${work}/authorized_keys"
chmod 600 "${work}/authorized_keys"

## Kernel-picked free port (standalone helper run via its own shebang, not an inline python -c).
port="$("${case_dir}/pick-free-port.py")"

## PermitRootLogin prohibit-password, NOT 'no': in CI the suite runs AS ROOT, so the pre-flight +
## upload loop below authenticate to THIS sshd as root with the auto-gen key. 'no' refuses every
## root login (sshd logs "ROOT LOGIN REFUSED"), failing the test for an environment reason only.
## 'prohibit-password' allows the key-based root login while PasswordAuthentication/KbdInteractive
## no keep every password path closed -- the key is the sole credential, root or not.
cat > "${work}/sshd_config" <<EOF
Port ${port}
ListenAddress 127.0.0.1
HostKey ${work}/hostkey
AuthorizedKeysFile ${work}/authorized_keys
PidFile ${work}/sshd.pid
UsePAM no
StrictModes no
PermitRootLogin prohibit-password
PasswordAuthentication no
KbdInteractiveAuthentication no
AllowUsers $(id -un)
EOF

"${sshd_bin}" -f "${work}/sshd_config" -D &
sshd_pid=$!

## Readiness-wait on the port via bash /dev/tcp (no inline python), until-loop not a fixed sleep.
## Check sshd is still ALIVE each cycle: if it exited (e.g. its port was already taken -> bind
## failed), fail FAST instead of eventually connecting to an impostor listener and letting the
## upload retry loop below spin for hours.
waited=0
until (exec 3<>"/dev/tcp/127.0.0.1/${port}") 2>/dev/null; do
   kill -0 "${sshd_pid}" 2>/dev/null || fail "sshd exited before opening port ${port} (bind failed / port taken?)"
   sleep 0.3
   waited=$(( waited + 1 ))
   [ "${waited}" -lt 100 ] || fail "sshd did not open port ${port} within 30s"
done
exec 3>&- 2>/dev/null || true

## ssh transport wrapper (no spaces reach dm's unquoted ${rsync_opts}: rsync gets `-e <wrapper>`).
## -F /dev/null: ignore the user/system ssh_config entirely, so a stray ~/.ssh/config (e.g. a
## ProxyCommand/HostName for localhost on the runner) cannot redirect or hijack the connection --
## the test is hermetic, keyed only by the flags here.
cat > "${work}/ssh-wrap" <<EOF
#!/bin/bash
exec ssh -F /dev/null -i "${work}/id" -p "${port}" -o UserKnownHostsFile="${work}/known_hosts" -o StrictHostKeyChecking=accept-new -o BatchMode=yes "\$@"
EOF
chmod +x "${work}/ssh-wrap"

## --- a dummy image + the sidecars show_files() expects (test -f the image; the rest are rsync'd) ---
img_dir="${work}/img"
mkdir -p -- "${img_dir}"
img="${img_dir}/Test-Image.iso"
for ext in '' .asc .sig .torrent .torrent.asc .torrent.sig .sha512sums .sha512sums.asc .sha512sums.sig \
   .dm-buildinfo .dm-buildinfo.asc .dm-buildinfo.sig .cdx.json .cdx.json.asc .cdx.json.sig \
   .gateway.cdx.json .gateway.cdx.json.asc .gateway.cdx.json.sig; do
   printf '%s\n' dummy > "${img}${ext}"
done

## remote dest (localhost == this host): a real dir rsync targets. --dry-run writes nothing into it.
dest="${work}/dest"
mkdir -p -- "${dest}"

## --- the vars the sourced functions read AT DRIVE TIME -- set AFTER the source on purpose ------
## shellcheck cannot see these are read by the sourced dm-upload-images functions at runtime.
## These MUST come after the source: the bootstrap FORCE-overrides them during it, so a pre-source
## value loses.
##  - rsync_cmd: variables.d/35_rsync.bsh fail-closed-replaces it with `echo simulate-only rsync`
##    whenever CI=true (ambient in GitHub Actions) / build_dry_run / build_remote_derivative_pkgs.
##    If we did not reclaim it here, upload_files would word-split that echo, exit 0, write nothing,
##    and the e2e would PASS without ever running rsync or the ssh key -- a vacuous no-op.
##  - error(): help-steps/pre defines its own error() that does NOT exit (it trips the ERR trap,
##    which we cleared above). Ours must win so a failed upload actually aborts the test (exit 1)
##    instead of returning 0 and letting upload_files retry ~100x with growing backoff.
# shellcheck disable=SC2034
rsync_cmd="rsync"
# shellcheck disable=SC2034,SC2317
error() { printf '%s\n' "dm-upload-images-e2e: dm error(): $*" >&2; exit 1; }
# shellcheck disable=SC2034
cyan=""
# shellcheck disable=SC2034
reset=""
# shellcheck disable=SC2034
bold=""
# shellcheck disable=SC2034
red=""
# shellcheck disable=SC2034
build_upload_noninteractive="true"
# shellcheck disable=SC2034
dist_build_installer_dist="false"
## -n: BOTH dm's --dry-run pass AND its subsequent "real" pass stay dry-run (nothing written).
## -e <wrapper>: ssh with the auto-gen key + the test port + a throwaway known_hosts.
# shellcheck disable=SC2034
rsync_opts="--archive -n -e ${work}/ssh-wrap"
## The rsync target base + the DNS-probe list (dm appends /${dist_build_version}/).
# shellcheck disable=SC2034
dist_server_with_upload_location_item="$(id -un)@localhost:${dest}"
# shellcheck disable=SC2034
dist_build_upload_locations=("$(id -un)@localhost:${dest}")

## --- drive the REAL file-list build + the REAL rsync-over-ssh upload loop ----------------------
upload_file_list=()
show_files "${img}"
[ "${#upload_file_list[@]}" -ge 2 ] || fail "show_files built an empty/short upload_file_list"

## Pre-flight: confirm ssh key auth + the port work BEFORE upload_files. Otherwise a broken
## connection sends dm's upload_files into its 100x linear-backoff retry (~7h, far past the suite
## timeout) rather than failing here.
preflight_rc=0
preflight_out="$("${work}/ssh-wrap" "$(id -un)@localhost" true 2>&1)" || preflight_rc=$?
[ "${preflight_rc}" -eq 0 ] || fail "pre-flight ssh to localhost failed (key/sshd/port) rc=${preflight_rc}: ${preflight_out}"

## The ssh check does NOT exercise rsync, yet upload_files word-splits ${rsync_cmd}/${rsync_opts}
## and retries a FAILED rsync attempts_max=100 times with linear backoff (~7h, far past the suite
## timeout) before it calls error(). A broken rsync (wrong binary, bad opts, dead transport) would
## therefore HANG the suite, not fail it. Do one real rsync --dry-run over the SAME transport the
## loop uses, so any broken-rsync condition fails here in seconds. -n (in rsync_opts) writes nothing.
rsync_preflight_rc=0
# shellcheck disable=SC2086  ## rsync_cmd + rsync_opts are word-split on purpose, exactly as upload_files runs them
rsync_preflight_out="$(${rsync_cmd} ${rsync_opts} "${img}" "$(id -un)@localhost:${dest}/" 2>&1)" || rsync_preflight_rc=$?
[ "${rsync_preflight_rc}" -eq 0 ] || fail "pre-flight rsync over localhost ssh failed (rsync/opts/transport) rc=${rsync_preflight_rc}: ${rsync_preflight_out}"

rc=0
upload_out="$(upload_files 2>&1)" || rc=$?
[ "${rc}" -eq 0 ] || fail "upload_files (real rsync --dry-run over localhost ssh) returned ${rc}: ${upload_out}"

## --- assert it was a genuine dry-run: nothing actually transferred into the dest ---------------
written="$(find "${dest}" -type f | wc -l)"
[ "${written}" -eq 0 ] || fail "dry-run wrote ${written} file(s) into the dest -- expected none"

printf '%s\n' "PASS: real show_files + upload_files rsync-over-ssh to localhost with auto-gen key (dry-run, nothing written)"
printf '%s\n' "" "$(basename -- "$0"): 1 pass, 0 fail"
exit 0
