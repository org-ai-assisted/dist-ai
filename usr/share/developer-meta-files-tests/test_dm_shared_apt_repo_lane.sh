#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## dm-shared-apt-repo shares a built apt repo from dm's shared repo base under
## /srv/derivative-maker/<user>. A laned build writes under its <slot> subfolder; a flat
## build writes directly under it. This READER must resolve ONE share base
## (repo-path, attach, expose, cache-path all agree on it) matching whatever lane the build
## ACTUALLY used -- it must NOT follow an ambient dist_build_slot to a slot dir the build never
## populated (the flat-build + slotted-run 404 this guards). LOCAL_APT_REPOSITORY_BASE overrides
## outright. The existence probe keys on <slot>/aptrepo_local (only a real build creates it), so
## `expose`'s <slot>/aptcache side-effect cannot fool it into picking an empty slot.
##
## Drives the REAL script's `repo-path` / `cache-path` end to end (exercises the full
## repo_parent selection: ${repo_parent}/aptrepo_local/<deriv>); DM_SHARED_APT_REPO_ROOT
## relocates the repo root onto a temp fixture tree so slot-vs-flat selection is tested with
## no root and no /srv writes.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

## Hermetic: the resolver reads these from the environment, so a case that does not set one
## must not inherit a caller's value (a dm build shell exports dist_build_slot). Each case
## sets exactly what it needs; everything else starts cleared.
unset LOCAL_APT_REPOSITORY_BASE dist_build_slot DM_SHARED_APT_REPO_ROOT

if [ -n "${DIST_AI_REPO:-}" ]; then
   subject="${DIST_AI_REPO}/usr/bin/dm-shared-apt-repo"
else
   here="$( cd -- "$( dirname -- "${BASH_SOURCE[0]}" )" && pwd )"
   subject="${here}/../../bin/dm-shared-apt-repo"
   [ -f "${subject}" ] || subject='/usr/bin/dm-shared-apt-repo'
fi
[ -f "${subject}" ] || { printf '%s\n' "FATAL: dm-shared-apt-repo not found" >&2; exit 1; }

pass_count=0
fail_count=0
pass() { pass_count=$(( pass_count + 1 )); printf '%s\n' "PASS: $*"; }
fail() { fail_count=$(( fail_count + 1 )); printf '%s\n' "FAIL: $*"; }

## Fixture repo root: a flat repo, a populated laned repo, a slot dir that holds ONLY aptcache
## (the shape `expose` leaves behind when the build was actually flat), a slot dir carrying
## only the OTHER derivative, and a slot dir whose NAME holds a disallowed byte.
tmp="$(mktemp --directory)"
# shellcheck disable=SC2317  # reached only via the EXIT trap
cleanup() { safe-rm --recursive --force -- "${tmp}"; }
trap cleanup EXIT
mkdir --parents -- "${tmp}/aptrepo_local/whonix"               # flat build output
mkdir --parents -- "${tmp}/laned/aptrepo_local/whonix"         # a laned build output
mkdir --parents -- "${tmp}/cache-only/aptcache"                # expose side-effect, no repo
mkdir --parents -- "${tmp}/kick-only/aptrepo_local/kicksecure" # slot holds only the OTHER deriv
mkdir --parents -- "${tmp}/has space/aptrepo_local/whonix"     # slot name with a disallowed byte
mkdir --parents -- "${tmp}/sub"                                # a repo_root for the traversal case
mkdir --parents -- "${tmp}/evil/aptrepo_local/whonix"          # a '..' escape target outside ${tmp}/sub

## 1. LOCAL_APT_REPOSITORY_BASE overrides outright (slot + root ignored).
got="$(LOCAL_APT_REPOSITORY_BASE=/custom/root dist_build_slot=ignored DM_SHARED_APT_REPO_ROOT="${tmp}" "${subject}" repo-path whonix 2>/dev/null || true)"
if [ "${got}" = "/custom/root/aptrepo_local/whonix" ]; then pass "LOCAL_APT_REPOSITORY_BASE overrides outright"; else fail "override not honored (got '${got}')"; fi

## 1b. The default folder is that of the build user: the caller of sudo for root, else the
## user itself (SUDO_USER is then only who started it).
expected_user="$(id --user --name)"
[ "${EUID}" != "0" ] || expected_user="games"
got="$(SUDO_USER=games "${subject}" repo-path whonix 2>/dev/null || true)"
if [ "${got}" = "/srv/derivative-maker/${expected_user}/aptrepo_local/whonix" ]; then pass "default folder is per build user"; else fail "wrong default folder (got '${got}')"; fi

## 1c. Root without sudo: the login user.
if [ "${EUID}" = "0" ]; then
   mkdir -- "${tmp}/bin"
   printf '%s\n' '#!/bin/bash' 'printf "%s\n" games' > "${tmp}/bin/logname"
   chmod 0755 -- "${tmp}/bin/logname"
   got="$(env --unset=SUDO_USER PATH="${tmp}/bin:${PATH}" "${subject}" repo-path whonix 2>/dev/null || true)"
   if [ "${got}" = "/srv/derivative-maker/games/aptrepo_local/whonix" ]; then pass "root without sudo: folder of the login user"; else fail "root without sudo: wrong folder (got '${got}')"; fi
fi

## 2. Slot set AND the slotted repo exists -> slotted (a laned build is matched).
got="$(DM_SHARED_APT_REPO_ROOT="${tmp}" dist_build_slot=laned "${subject}" repo-path whonix 2>/dev/null || true)"
if [ "${got}" = "${tmp}/laned/aptrepo_local/whonix" ]; then pass "slot with a populated slotted repo -> slotted"; else fail "laned repo not followed (got '${got}')"; fi

## 3. CANARY: slot set but the slotted repo is ABSENT, flat repo present -> flat. The exact
## flat-build + slotted-run shape. OLD code returned the nonexistent <root>/<slot> path
## (blind slot follow) -> this FAILS on old, passes on new.
got="$(DM_SHARED_APT_REPO_ROOT="${tmp}" dist_build_slot=no-such-slot "${subject}" repo-path whonix 2>/dev/null || true)"
if [ "${got}" = "${tmp}/aptrepo_local/whonix" ]; then pass "slot set but slotted repo absent -> flat (flat build matched)"; else fail "invented a slot a flat build never populated (got '${got}')"; fi

## 4. CANARY: slot dir exists with ONLY aptcache (expose's side-effect), no aptrepo_local ->
## flat. The probe must key on <slot>/aptrepo_local, not the bare slot dir. FAILS on old.
got="$(DM_SHARED_APT_REPO_ROOT="${tmp}" dist_build_slot=cache-only "${subject}" repo-path whonix 2>/dev/null || true)"
if [ "${got}" = "${tmp}/aptrepo_local/whonix" ]; then pass "slot dir with only aptcache (no repo) -> flat"; else fail "aptcache-only slot fooled the probe (got '${got}')"; fi

## 5. No slot -> flat (does NOT invent a slot).
got="$(DM_SHARED_APT_REPO_ROOT="${tmp}" "${subject}" repo-path whonix 2>/dev/null || true)"
if [ "${got}" = "${tmp}/aptrepo_local/whonix" ]; then pass "no slot -> flat root"; else fail "wrong flat default (got '${got}')"; fi

## 6. CANARY (single-share invariant): repo-path and cache-path MUST agree on ONE base. A slot
## holding a built repo is chosen deriv-AGNOSTICALLY, so cache-path's aptcache sits beside the
## repo under the SAME base and the single 'shared' vboxsf carries both. OLD (per-deriv probe)
## picked the base PER derivative, so a slot holding only kicksecure sent repo-path whonix to
## flat while cache-path stayed slotted -> the share split, guest aptcache 404. The repo base
## (strip trailing /aptrepo_local/<deriv>) must equal the cache base (strip trailing /aptcache).
repo_whonix="$(DM_SHARED_APT_REPO_ROOT="${tmp}" dist_build_slot=kick-only "${subject}" repo-path whonix 2>/dev/null || true)"
cache_path="$(DM_SHARED_APT_REPO_ROOT="${tmp}" dist_build_slot=kick-only "${subject}" cache-path 2>/dev/null || true)"
repo_base="${repo_whonix%/aptrepo_local/whonix}"
cache_base="${cache_path%/aptcache}"
## Both outputs must actually carry their suffix (strip changed the string) before comparing --
## else two failed (empty) commands would strip to '' == '' and PASS vacuously. Pin the shared
## base to the expected kick-only slot too: agreement alone passes two WRONG-but-equal bases (both
## fell to the flat root), which this slot fixture must reject.
if [ "${repo_whonix}" != "${repo_base}" ] && [ "${cache_path}" != "${cache_base}" ] && [ -n "${repo_base}" ] && [ "${repo_base}" = "${cache_base}" ] && [ "${repo_base}" = "${tmp}/kick-only" ]; then pass "repo-path and cache-path share the expected kick-only base (single-share invariant)"; else fail "share split or invalid path: repo '${repo_whonix}' cache '${cache_path}'"; fi

## 7. CANARY: a dist_build_slot with a disallowed byte (here a space) is REJECTED -> flat, never
## concatenated into a shared/mounted path. OLD (segment check that only rejected ''/./../ and
## '*/*') ACCEPTED 'has space' and shared "${tmp}/has space" -> this FAILS on old, passes on new.
got="$(DM_SHARED_APT_REPO_ROOT="${tmp}" dist_build_slot='has space' "${subject}" repo-path whonix 2>/dev/null || true)"
if [ "${got}" = "${tmp}/aptrepo_local/whonix" ]; then pass "slot with a disallowed byte rejected -> flat"; else fail "slot charset not enforced (got '${got}')"; fi

## 8. CANARY: a '..' slot must not escape repo_root. Rejected -> flat (repo_root=${tmp}/sub),
## never the ${tmp}/evil target. A no-segment-check build concatenated and followed the escape.
got="$(DM_SHARED_APT_REPO_ROOT="${tmp}/sub" dist_build_slot=../evil "${subject}" repo-path whonix 2>/dev/null || true)"
if [ "${got}" = "${tmp}/sub/aptrepo_local/whonix" ]; then pass "traversal slot rejected -> flat (no repo_root escape)"; else fail "slot '..' escaped repo_root (got '${got}')"; fi

## 9. CANARY: a non-absolute LOCAL_APT_REPOSITORY_BASE is rejected (dies, no stdout) rather than
## rooting the share/mount at a relative path.
got="$(LOCAL_APT_REPOSITORY_BASE=relative/path "${subject}" repo-path whonix 2>/dev/null || true)"
if [ -z "${got}" ]; then pass "non-absolute LOCAL_APT_REPOSITORY_BASE rejected"; else fail "accepted a non-absolute base (got '${got}')"; fi

## 10. CANARY: a LOCAL_APT_REPOSITORY_BASE carrying whitespace is rejected (dies, no stdout). An
## embedded newline would survive command substitution mid-string and a space would split an
## unquoted mount path; dm forbids whitespace in this base too. OLD (absolute check only)
## ACCEPTED '/a b' and printed it -> this FAILS on old, passes on new.
got="$(LOCAL_APT_REPOSITORY_BASE='/a b' "${subject}" repo-path whonix 2>/dev/null || true)"
if [ -z "${got}" ]; then pass "whitespace LOCAL_APT_REPOSITORY_BASE rejected"; else fail "accepted a whitespace base (got '${got}')"; fi

## 11. 'prepare' DELIVERS the guest-side enabler into the share root. repo-add-local is dev-only
## (not shipped in the image), so the guest gets it over the SAME shared folder; a missing copy
## would leave the printed 'sudo bash /mnt/shared/repo-add-local' step with no file to run. Point
## DEBIAN_MIRROR_DIR at an absent path so expose_cache skips its root bind-mount (no sudo, no root);
## the fixture flat repo (${tmp}/aptrepo_local/whonix) satisfies the 'repo not found' guard. Assert
## the delivered copy is byte-identical to the source (not an empty touch).
## It delivers BOTH repo-add-local AND its dist-ai Debian-base stanza lib (local-apt-repo-base.bsh,
## dev-only, not installed on a stock guest) -- repo-add-local sources the latter from beside
## itself, so a missing delivery would silently drop the Debian-base local upgrade in the guest.
subject_bindir="$( cd -- "$( dirname -- "${subject}" )" && pwd )"
repo_add_local_src="${subject_bindir}/repo-add-local"
base_lib_src="${subject_bindir}/../libexec/dist-ai/local-apt-repo-base.bsh"
if [ ! -r "${repo_add_local_src}" ] || [ ! -r "${base_lib_src}" ]; then
   fail "delivery sources missing: repo-add-local='${repo_add_local_src}' base-lib='${base_lib_src}'"
else
   DM_SHARED_APT_REPO_ROOT="${tmp}" DEBIAN_MIRROR_DIR="${tmp}/no-such-mirror" \
      "${subject}" prepare whonix >/dev/null 2>&1 || true
   if [ -r "${tmp}/repo-add-local" ] && cmp --quiet -- "${repo_add_local_src}" "${tmp}/repo-add-local"; then
      pass "prepare delivers repo-add-local into the share root (byte-identical)"
   else
      fail "prepare did not deliver repo-add-local to the share root"
   fi
   if [ -r "${tmp}/local-apt-repo-base.bsh" ] && cmp --quiet -- "${base_lib_src}" "${tmp}/local-apt-repo-base.bsh"; then
      pass "prepare delivers local-apt-repo-base.bsh into the share root (byte-identical)"
   else
      fail "prepare did not deliver local-apt-repo-base.bsh to the share root"
   fi
fi

## --- attach backend cases (VM-free): the backend binaries are recorded via the VIRSH /
## VIRT_XML / VBOXMANAGE seams, so the backend-dispatch + command construction are exercised
## with no hypervisor. stub_dir lives under ${tmp} so the EXIT trap already reaps it.
stub_dir="${tmp}/stubs"; mkdir --parents -- "${stub_dir}"
attach_repo="${tmp}/attachrepo"; mkdir --parents -- "${attach_repo}"
log="${stub_dir}/calls.log"

cat > "${stub_dir}/virsh" <<'STUB'
#!/bin/bash
printf 'virsh %s\n' "$*" >> "${STUB_LOG}"
case "$*" in
   *domstate*) printf '%s\n' "${STUB_DOMSTATE:-shut off}" ;;
   *dumpxml*)
      if [ "${STUB_HAS_SHARED:-false}" = "true" ]; then
         printf '%s\n' "<filesystem type='mount'><source dir='/old'/><target dir='shared'/></filesystem>"
      fi
      ;;
esac
STUB
cat > "${stub_dir}/virt-xml" <<'STUB'
#!/bin/bash
printf 'virt-xml %s\n' "$*" >> "${STUB_LOG}"
STUB
cat > "${stub_dir}/vboxmanage" <<'STUB'
#!/bin/bash
printf 'VBoxManage %s\n' "$*" >> "${STUB_LOG}"
case "$*" in *showvminfo*) printf 'VMState="%s"\n' "${STUB_VMSTATE:-poweroff}" ;; esac
STUB
chmod +x "${stub_dir}/virsh" "${stub_dir}/virt-xml" "${stub_dir}/vboxmanage"

## 12. --target bogus is rejected (neither backend selected).
got="$("${subject}" --target bogus attach testdom 2>&1 || true)"
if grep --quiet --fixed-strings "must be 'virtualbox' or 'kvm'" <<< "${got}"; then pass "--target bogus rejected"; else fail "bad --target not rejected (got '${got}')"; fi

## 13. kvm attach on a POWERED-OFF domain adds the 'shared' 9p mapped filesystem pointing at
## repo_parent, read-write mapped (NOT read-only: mount-shared kvm writes the mount root), and
## does NOT needlessly remove when no prior 'shared' device exists.
true > "${log}"
STUB_LOG="${log}" STUB_DOMSTATE="shut off" STUB_HAS_SHARED=false \
   VIRSH="${stub_dir}/virsh" VIRT_XML="${stub_dir}/virt-xml" LOCAL_APT_REPOSITORY_BASE="${attach_repo}" \
   "${subject}" --target kvm attach testdom >/dev/null 2>&1 || true
if grep --quiet --fixed-strings -- "--add-device --filesystem source=${attach_repo},target=shared,type=mount,accessmode=mapped,fmode=0640,dmode=0750" "${log}" \
   && ! grep --quiet --fixed-strings -- "--remove-device" "${log}" \
   && ! grep --quiet --fixed-strings -- "readonly" "${log}"; then
   pass "kvm attach (poweroff): adds the 'shared' 9p mapped rw filesystem, no needless remove"
else fail "kvm attach add-device wrong (log: $(tr '\n' '|' < "${log}"))"; fi

## 14. CANARY: kvm attach is idempotent on the 'shared' TARGET TAG -- a pre-existing 'shared'
## device is REMOVED before the re-add (a second target='shared' makes the domain fail to start).
true > "${log}"
STUB_LOG="${log}" STUB_DOMSTATE="shut off" STUB_HAS_SHARED=true \
   VIRSH="${stub_dir}/virsh" VIRT_XML="${stub_dir}/virt-xml" LOCAL_APT_REPOSITORY_BASE="${attach_repo}" \
   "${subject}" --target kvm attach testdom >/dev/null 2>&1 || true
if grep --quiet --fixed-strings -- "--remove-device --filesystem target=shared" "${log}" \
   && grep --quiet --fixed-strings -- "--add-device --filesystem source=${attach_repo},target=shared" "${log}" \
   && awk '/--remove-device/{r=NR} /--add-device/{a=NR} END{exit !(r>0 && a>0 && r<a)}' "${log}"; then
   pass "kvm attach idempotent: removes an existing 'shared' device before re-adding (tag-keyed)"
else fail "kvm attach idempotency wrong (log: $(tr '\n' '|' < "${log}"))"; fi

## 15. CANARY: kvm has NO transient attach -- libvirt cannot hotplug a 9p filesystem, and writing
## the persistent config would not be session-scoped -- so `--target kvm attach --transient` is
## REJECTED: nothing is written and the message directs to a powered-off permanent attach. OLD
## code wrote a permanent share under the transient flag (ran --add-device) -> FAILS on old.
true > "${log}"
got="$(STUB_LOG="${log}" STUB_DOMSTATE="running" STUB_HAS_SHARED=false \
   VIRSH="${stub_dir}/virsh" VIRT_XML="${stub_dir}/virt-xml" LOCAL_APT_REPOSITORY_BASE="${attach_repo}" \
   "${subject}" --target kvm attach testdom --transient 2>&1 || true)"
if ! grep --quiet --fixed-strings -- "--add-device" "${log}" \
   && grep --quiet --ignore-case "cannot be attached to a RUNNING domain" <<< "${got}"; then
   pass "kvm --transient is rejected (no live 9p attach; nothing written)"
else fail "kvm --transient not rejected (log: $(tr '\n' '|' < "${log}"); out: ${got})"; fi

## 16. kvm PERMANENT attach on a RUNNING domain is refused (needs poweroff), nothing attached.
true > "${log}"
got="$(STUB_LOG="${log}" STUB_DOMSTATE="running" STUB_HAS_SHARED=false \
   VIRSH="${stub_dir}/virsh" VIRT_XML="${stub_dir}/virt-xml" LOCAL_APT_REPOSITORY_BASE="${attach_repo}" \
   "${subject}" --target kvm attach testdom 2>&1 || true)"
if ! grep --quiet --fixed-strings -- "--add-device" "${log}" && grep --quiet --ignore-case "powered off" <<< "${got}"; then
   pass "kvm permanent attach on a RUNNING domain refused (no device added)"
else fail "running-domain permanent attach not refused (got '${got}', log: $(tr '\n' '|' < "${log}"))"; fi

## 17. CANARY: the vbox attach arm is unchanged -- sharedfolder add --readonly on a poweroff vm.
true > "${log}"
STUB_LOG="${log}" STUB_VMSTATE="poweroff" VBOXMANAGE="${stub_dir}/vboxmanage" LOCAL_APT_REPOSITORY_BASE="${attach_repo}" \
   "${subject}" --target virtualbox attach testvm >/dev/null 2>&1 || true
if grep --quiet --fixed-strings -- "sharedfolder add testvm --name shared" "${log}" \
   && grep --quiet --fixed-strings -- "--hostpath ${attach_repo} --readonly" "${log}"; then
   pass "vbox attach arm unchanged (sharedfolder add --readonly)"
else fail "vbox attach regressed (log: $(tr '\n' '|' < "${log}"))"; fi

## 18. CANARY: a share path with a comma (or quote) is REJECTED for kvm -- it would mis-parse in
## virt-xml's comma-delimited shlex option string (e.g. '/a,source=/etc' makes source= lose its
## value and export /etc). Nothing attached. OLD code spliced it in raw -> FAILS on old.
comma_repo="${tmp}/evil,source=/etc"; mkdir --parents -- "${comma_repo}"
true > "${log}"
got="$(STUB_LOG="${log}" STUB_DOMSTATE="shut off" STUB_HAS_SHARED=false \
   VIRSH="${stub_dir}/virsh" VIRT_XML="${stub_dir}/virt-xml" LOCAL_APT_REPOSITORY_BASE="${comma_repo}" \
   "${subject}" --target kvm attach testdom 2>&1 || true)"
if ! grep --quiet --fixed-strings -- "--add-device" "${log}" && grep --quiet --ignore-case "virt-xml cannot carry" <<< "${got}"; then
   pass "kvm attach rejects a comma in the share path (virt-xml injection guard)"
else fail "comma in share path not rejected (got '${got}', log: $(tr '\n' '|' < "${log}"))"; fi

## 19. CANARY: a share path with a BACKSLASH is rejected for kvm -- virtinst's POSIX shlex treats
## backslash as an escape (/a\b parses as /ab; a trailing \ escapes the appended comma and drops
## target=shared), silently exporting the wrong host dir. OLD guard (comma/quote only) accepted
## it -> FAILS on old.
bs_path="${tmp}/ev\\il"; mkdir --parents -- "${bs_path}"
true > "${log}"
got="$(STUB_LOG="${log}" STUB_DOMSTATE="shut off" STUB_HAS_SHARED=false \
   VIRSH="${stub_dir}/virsh" VIRT_XML="${stub_dir}/virt-xml" LOCAL_APT_REPOSITORY_BASE="${bs_path}" \
   "${subject}" --target kvm attach testdom 2>&1 || true)"
if ! grep --quiet --fixed-strings -- "--add-device" "${log}" && grep --quiet --ignore-case "virt-xml cannot carry" <<< "${got}"; then
   pass "kvm attach rejects a backslash in the share path (shlex escape guard)"
else fail "backslash in share path not rejected (got '${got}', log: $(tr '\n' '|' < "${log}"))"; fi

printf '%s\n' "" "${pass_count} pass, ${fail_count} fail, 0 skip"
[ "${fail_count}" -eq 0 ]
