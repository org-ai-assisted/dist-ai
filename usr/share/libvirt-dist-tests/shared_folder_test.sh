#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## dist-ai behaviour test for libvirt-dist's per-user setup (user-setup) + root
## install, HOST side, no boot. The per-vm + per-account isolation model: the root
## libvirt-dist install creates the shared-folder ROOT at ${LIBVIRT_DIST_SHARED_DIR
## :-/mnt/shared} owned user:user mode 0700 and hands it to the desktop user.
## user-setup (per user, qemu:///session) then creates a PER-VM subdir
## ${shared_dir}/<domain> (0700) and attaches ONLY that subtree as the source to
## its domain, so each guest is isolated from the others. There is NO shared group:
## inside each guest the per-account 0700 subdirs (made by mount-shared) keep the
## accounts isolated. 9p attach uses accessmode='mapped,fmode=0640,dmode=0750'.
##
## Two lanes:
##   ROOT lane (CI/sandbox only, root_host_checks) -- runs the REAL install against
##   a throwaway LIBVIRT_DIST_SHARED_DIR (never real /mnt/shared) and asserts:
##     - install makes the share root user:user 0700;
##     - install is idempotent: a second run leaves it user:user 0700 and exits 0,
##       and install.service carries no run-once guard (so ExecStart re-applies the
##       owner/mode every boot).
##   UNPRIVILEGED lane (also the dev-host path) -- drives only user-setup's attach
##   via qemu:///session, non-invasive (no real /mnt mutation):
##     - the shared root keeps mode 0700 (no world bit); user-setup only attaches;
##     - user-setup attaches ONE 9p accessmode='mapped' filesystem per domain whose
##       source is that domain's OWN per-vm subtree ${shared_dir}/<domain>;
##     - the attach emits fmode=0640,dmode=0750 on that per-vm device;
##     - a same-source re-run adds no duplicate device (dup guard);
##     - a DIFFERENT-source re-run adds no second <target dir='shared'/> device
##       (the guard keys on the target mount tag, not the source);
##     - user-setup FAILS LOUD (non-zero) when the shared root is missing.
##
## Drives the REAL user-setup via qemu:///session (define/attach never open an
## image, so no VM images and no KVM are needed; user-setup rewrites 'kvm' ->
## 'qemu' itself when KVM is absent). qemu:///session auto-spawns a per-USER
## libvirtd, so it must NOT run as root; when invoked as root the ROOT lane runs
## first, then it re-execs via runuser as a throwaway unprivileged user for the
## attach lane. The heavy guest-side boot lives in boot_shared_mount_test.sh.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

## Resolve the shipped user-setup: a checkout via LIBVIRT_DIST_REPO, else the
## installed package. user-setup honours LIBVIRT_DIST_REPO for its own XML too.
if [ -n "${LIBVIRT_DIST_REPO:-}" ] && [ -x "${LIBVIRT_DIST_REPO}/usr/libexec/libvirt-dist/user-setup" ]; then
  user_setup="${LIBVIRT_DIST_REPO}/usr/libexec/libvirt-dist/user-setup"
  install_script="${LIBVIRT_DIST_REPO}/usr/libexec/libvirt-dist/install"
  install_service="${LIBVIRT_DIST_REPO}/usr/lib/systemd/system/libvirt-dist-install.service"
elif [ -n "${LIBVIRT_DIST_REPO:-}" ]; then
  ## An explicit LIBVIRT_DIST_REPO is authoritative and REQUIRED (the wire always
  ## sets it): absent user-setup is a broken/stale checkout, not an optional
  ## target -> FAIL loud. A skip would silently pass the gate, and the host-tree
  ## fallthrough would test a different subject (a false green).
  printf '%s\n' "FATAL: LIBVIRT_DIST_REPO set but user-setup absent/non-executable there (broken or stale checkout)." >&2
  exit 1
elif [ -x /usr/libexec/libvirt-dist/user-setup ]; then
  user_setup='/usr/libexec/libvirt-dist/user-setup'
  install_script='/usr/libexec/libvirt-dist/install'
  install_service='/usr/lib/systemd/system/libvirt-dist-install.service'
else
  printf '%s\n' "SKIP: libvirt-dist user-setup not found (set LIBVIRT_DIST_REPO or install libvirt-dist)" >&2
  exit 77  ## style-ok: allow-skip: libvirt/qemu stack is an opt-in apt set, absent in the core lane
fi

## The SUBJECT (user-setup) is present. Its same-package siblings MUST be too: a
## present-subject-but-missing-tool is a BROKEN env, not an optional absence --
## FAIL (never SKIP, which would hide an incomplete test environment).
if [ ! -x "${install_script}" ] || [ ! -r "${install_service}" ]; then
  printf '%s\n' "FATAL: user-setup found but install (${install_script}) or install.service (${install_service}) missing -- broken libvirt-dist checkout" >&2
  exit 1
fi

## The libvirt/qemu stack is an opt-in apt set; a lane without it SKIPs (77),
## never fails. Self-contained -- sources no helper-scripts, so it detects tools
## with command -v rather than has():
## style-ok: no-has
missing=''
for cmd in virsh virt-xml qemu-img runuser safe-rm; do
  command -v "${cmd}" >/dev/null 2>&1 || missing="${missing} ${cmd}"
done
if [ -n "${missing}" ]; then
  printf '%s\n' "SKIP: missing required command(s):${missing}" >&2
  exit 77  ## style-ok: allow-skip: libvirt/qemu stack is an opt-in apt set, absent in the core lane
fi

## Privileged host-logic lane (CI/sandbox): the REAL install creates the shared
## root owned user:user 0700. Needs root, runs against a throwaway
## LIBVIRT_DIST_SHARED_DIR (never the real /mnt/shared). Exits non-zero on any
## failure; returns 0 otherwise.
root_host_checks() {
  local idem_parent idem_dir owner mode inst_rc rc=0
  ## install presence is guaranteed by the top-level FATAL check. The owner/mode
  ## assertions need the 'user' account (install chowns to it only when present).
  if ! getent passwd user >/dev/null; then
    printf '%s\n' "NOTE: account 'user' absent; skipping the root install lane"
    return 0
  fi
  ## Nothing non-root traverses idem_dir, so the default mktemp base is fine.
  idem_parent="$(mktemp --directory)"
  idem_dir="${idem_parent}/shared"

  ## A. install makes the shared ROOT user:user 0700 (no shared group, no world).
  ## rc captured EXPLICITLY: this function is called under `if !`, which disables
  ## errexit inside it, so a failing install would otherwise be silently ignored.
  inst_rc=0
  LIBVIRT_DIST_SHARED_DIR="${idem_dir}" "${install_script}" || inst_rc="$?"
  if [ "${inst_rc}" -ne 0 ]; then
    printf '%s\n' "FAIL: install exited ${inst_rc} (first run)" >&2
    rc=1
  fi
  owner="$(stat --format='%U' -- "${idem_dir}")"
  mode="$(stat --format='%a' -- "${idem_dir}")"
  if [ "${owner}" = 'user' ] && [ "${mode}" = '700' ]; then
    printf '%s\n' "PASS: install made ${idem_dir} owner user, mode 0700 (no world, no shared group)"
  else
    printf '%s\n' "FAIL: install left ${idem_dir} owner=${owner} mode=${mode} (want user 700)" >&2
    rc=1
  fi

  ## B. Idempotent re-apply: install.service carries no run-once guard, so
  ##    ExecStart re-runs every boot and must re-assert owner/mode without error.
  ##    Perturb owner+mode, then re-run install and confirm it heals back.
  chown root:root -- "${idem_dir}"
  chmod 0755 -- "${idem_dir}"
  inst_rc=0
  LIBVIRT_DIST_SHARED_DIR="${idem_dir}" "${install_script}" || inst_rc="$?"
  if [ "${inst_rc}" -ne 0 ]; then
    printf '%s\n' "FAIL: install exited ${inst_rc} (idempotent re-run)" >&2
    rc=1
  fi
  owner="$(stat --format='%U' -- "${idem_dir}")"
  mode="$(stat --format='%a' -- "${idem_dir}")"
  if [ "${owner}" = 'user' ] && [ "${mode}" = '700' ]; then
    printf '%s\n' "PASS: re-running install re-asserts owner user, mode 0700 (self-heal)"
  else
    printf '%s\n' "FAIL: re-run left ${idem_dir} owner=${owner} mode=${mode} (self-heal broken)" >&2
    rc=1
  fi

  ## B (static). The self-heal depends on install.service having NO run-once guard
  ##    (ConditionPathExists / an install.done touch would stop re-runs).
  if [ -r "${install_service}" ] \
    && ! grep --extended-regexp --quiet 'ConditionPathExists|install\.done' "${install_service}"; then
    printf '%s\n' "PASS: install.service has no run-once guard (re-applies each boot)"
  else
    printf '%s\n' "FAIL: install.service carries a run-once guard (self-heal defeated)" >&2
    rc=1
  fi

  safe-rm --recursive --force -- "${idem_parent}"
  return "${rc}"
}

## ACL grant/revoke so the throwaway user can read the LIBVIRT_DIST_REPO checkout
## (sibling test-common lib, like boot-lib.bash -- not a helper-scripts dependency).
# shellcheck source=../dist-ai-tests-common/repo-acl-lib.bash
source "$(dirname -- "$(readlink --canonicalize -- "$0")")/../dist-ai-tests-common/repo-acl-lib.bash"

## qemu:///session needs a non-root user; re-exec as a throwaway one when root.
if [ "$(id -u)" -eq 0 ]; then
  if ! root_host_checks; then
    printf '%s\n' "FAILED: root host-logic assertions" >&2
    exit 1
  fi
  test_user='libvirtdisttest'
  if ! id -u "${test_user}" >/dev/null 2>&1; then
    adduser --disabled-password --gecos '' "${test_user}" >/dev/null 2>&1 \
      || { printf '%s\n' "SKIP: cannot create a non-root user for qemu:///session" >&2; exit 77; }  ## style-ok: allow-skip: qemu:///session needs a non-root user; unprivileged lane cannot create one
  fi
  runtime_dir="/run/user/$(id -u "${test_user}")"
  install -d -m 0700 -o "${test_user}" -g "${test_user}" "${runtime_dir}"
  ## TMPDIR=/tmp: when invoked as root, libpam-tmpdir leaves TMPDIR pointing at
  ## root's private /tmp/user/0, which the throwaway user cannot write -- its
  ## mktemp would fail. /tmp (sticky, world-writable) is always reachable.
  ## Revoke on ANY exit (error or signal included). Armed BEFORE the grant so a grant
  ## that fails partway under errexit still cleans up (revoke tolerates an empty/partial
  ## grant), never leaving the throwaway user's ACL on the checkout.
  # shellcheck disable=SC2317  # invoked indirectly via the EXIT trap below
  acl_revoke_on_exit() { acl_revoke_repo_access "${test_user}" "${LIBVIRT_DIST_REPO:-}"; }
  trap acl_revoke_on_exit EXIT
  acl_grant_repo_access "${test_user}" "${LIBVIRT_DIST_REPO:-}"
  reexec_rc=0
  runuser -u "${test_user}" -- env \
    LIBVIRT_DIST_REPO="${LIBVIRT_DIST_REPO:-}" \
    XDG_RUNTIME_DIR="${runtime_dir}" \
    TMPDIR=/tmp \
    "$(readlink --canonicalize -- "$0")" "$@" || reexec_rc="$?"
  exit "${reexec_rc}"
fi

## --- running as an unprivileged user with a session runtime dir ---

domain_list=(Whonix-Gateway Whonix-Workstation Kicksecure)
test_home=''
test_failures=0
pass_count=0

pass() {
  pass_count=$(( pass_count + 1 ))
  printf '%s\n' "PASS: $*"
}
fail() {
  test_failures=$(( test_failures + 1 ))
  printf '%s\n' "FAIL: $*" >&2
}

cleanup() {
  local vm
  for vm in "${domain_list[@]}"; do
    virsh -c qemu:///session undefine "${vm}" &>/dev/null || true
  done
  [ -z "${test_home}" ] || safe-rm --recursive --force -- "${test_home}"
}

## Count filesystem devices on a domain whose source dir is the given path.
shared_fs_count() {
  local vm="$1" dir="$2"
  virsh -c qemu:///session dumpxml --inactive "${vm}" \
    | grep --fixed-strings "dir='${dir}'" \
    | grep --count --fixed-strings 'source' || true
}

## Count filesystem devices by the <target dir='shared'/> MOUNT TAG (what the
## dup-guard keys on; libvirt requires it unique or the domain fails to start).
shared_target_count() {
  local vm="$1"
  virsh -c qemu:///session dumpxml --inactive "${vm}" \
    | grep --count --fixed-strings "target dir='shared'" || true
}

main() {
  local vm

  ## Refuse to touch a real Whonix / Kicksecure host's domains.
  for vm in "${domain_list[@]}"; do
    if virsh -c qemu:///session dominfo "${vm}" &>/dev/null; then
      printf '%s\n' "FAIL: refusing to overwrite existing qemu:///session domain '${vm}'" >&2
      exit 1
    fi
  done

  trap cleanup EXIT
  test_home="$(mktemp --directory)"
  local shared_dir="${test_home}/shared"

  ## Stand in for the root install WITHOUT touching real /mnt: a temp dir at the
  ## model's mode 0700, owned by this (test) user -- exactly what install hands to
  ## the desktop user. user-setup then creates the per-vm subdirs under it and
  ## attaches each as its domain's source.
  install --directory --mode 0700 -- "${shared_dir}"
  export LIBVIRT_DIST_SHARED_DIR="${shared_dir}"

  ## Drive the real user-setup (attach only) with an isolated HOME.
  HOME="${test_home}" XDG_STATE_HOME="${test_home}/.local/state" "${user_setup}"

  ## 1. Shared root keeps mode 0700 (no world bit); user-setup only ATTACHES and
  ##    must not alter the root it was handed.
  local mode
  mode="$(stat --format='%a' -- "${shared_dir}")"
  if [ "${mode}" = "700" ]; then
    pass "shared root ${shared_dir} is mode 0700 (no world bit); user-setup left it unchanged"
  else
    fail "shared root mode is ${mode}, want 700 (no world)"
  fi

  ## 2. Attached once per domain, accessmode='mapped', source = the domain's OWN
  ##    per-vm subtree ${shared_dir}/<domain> (per-vm isolation).
  for vm in "${domain_list[@]}"; do
    local xml count vm_src
    vm_src="${shared_dir}/${vm}"
    xml="$(virsh -c qemu:///session dumpxml --inactive "${vm}")"
    count="$(shared_fs_count "${vm}" "${vm_src}")"
    if [ "${count}" = "1" ] \
      && grep --quiet --fixed-strings "accessmode='mapped'" <<< "${xml}"; then
      pass "${vm}: one mapped filesystem on its per-vm source ${vm_src}"
    else
      fail "${vm}: want 1 mapped filesystem on ${vm_src}, got count=${count}"
    fi
  done

  ## 2b. user-setup's attach must EMIT fmode=0640,dmode=0750 in the domain XML.
  ##     Without this the boot test's fmode check would only exercise the test's
  ##     OWN qemu line, never catching user-setup dropping fmode (so a guest-
  ##     written host inode would be 0600 instead of the host-hardening 0640).
  ##     ANCHORED: extract the <filesystem> block whose <source dir> is the per-vm
  ##     source and assert BOTH attrs ON THAT element -- unanchored whole-XML greps
  ##     would false-pass if fmode/dmode landed on a different device or were absent
  ##     from the shared one. Quote-agnostic: libvirt may emit single or double
  ##     quotes.
  for vm in "${domain_list[@]}"; do
    local xml fsblock vm_src
    vm_src="${shared_dir}/${vm}"
    xml="$(virsh -c qemu:///session dumpxml --inactive "${vm}")"
    fsblock="$(awk -v sd="${vm_src}" '
      index($0, "<filesystem") { infs = 1; buf = $0; hassrc = 0; next }
      infs { buf = buf ORS $0 }
      infs && (index($0, "dir=\"" sd "\"") || index($0, "dir=\047" sd "\047")) { hassrc = 1 }
      index($0, "</filesystem>") { if (infs && hassrc) { print buf } infs = 0 }
    ' <<< "${xml}")"
    if [ -n "${fsblock}" ] \
      && grep --quiet --extended-regexp "fmode=['\"]0640['\"]" <<< "${fsblock}" \
      && grep --quiet --extended-regexp "dmode=['\"]0750['\"]" <<< "${fsblock}"; then
      pass "${vm}: user-setup emitted fmode=0640,dmode=0750 on the per-vm mapped device"
    else
      fail "${vm}: the per-vm <filesystem> device is missing fmode=0640/dmode=0750 in the domain XML"
    fi
  done

  ## 3. Dup guard: a second run adds no duplicate filesystem device.
  HOME="${test_home}" XDG_STATE_HOME="${test_home}/.local/state" "${user_setup}"
  for vm in "${domain_list[@]}"; do
    local count vm_src
    vm_src="${shared_dir}/${vm}"
    count="$(shared_fs_count "${vm}" "${vm_src}")"
    if [ "${count}" = "1" ]; then
      pass "${vm}: re-run did not duplicate the filesystem device"
    else
      fail "${vm}: re-run left ${count} filesystem device(s), want 1"
    fi
  done

  ## 3b. Target-tag dup guard: the guard keys on the <target dir='shared'/> MOUNT
  ##     TAG, not the source. Re-running with a DIFFERENT root must NOT add a second
  ##     target='shared' device (two would make the domain fail to start: "target
  ##     'shared' duplicated"). A count of 1 also confirms virsh dumpxml actually
  ##     emits <target dir='shared'/>.
  local shared_dir2="${test_home}/shared2"
  install --directory --mode 0700 -- "${shared_dir2}"
  HOME="${test_home}" XDG_STATE_HOME="${test_home}/.local/state" \
    LIBVIRT_DIST_SHARED_DIR="${shared_dir2}" "${user_setup}"
  for vm in "${domain_list[@]}"; do
    local tcount
    tcount="$(shared_target_count "${vm}")"
    if [ "${tcount}" = "1" ]; then
      pass "${vm}: different-source re-run added no second target='shared' device"
    else
      fail "${vm}: ${tcount} target='shared' device(s) after different-source re-run, want 1"
    fi
  done

  ## 4. Fail loud: user-setup must refuse a missing shared root (the root install
  ##    is a prerequisite), not attach a dangling source. Sub-run pointed at a
  ##    nonexistent path; user-setup exits non-zero before defining/attaching.
  local missing_dir="${test_home}/absent" missing_rc=0
  HOME="${test_home}" XDG_STATE_HOME="${test_home}/.local/state" \
    LIBVIRT_DIST_SHARED_DIR="${missing_dir}" "${user_setup}" >/dev/null 2>&1 || missing_rc="$?"
  if [ "${missing_rc}" -ne 0 ]; then
    pass "user-setup fails loud (rc=${missing_rc}) when the shared root is missing"
  else
    fail "user-setup did not fail on a missing shared root (want non-zero)"
  fi

  if [ "${test_failures}" -ne 0 ]; then
    printf '%s\n' "FAILED: ${test_failures} assertion(s) (${pass_count} passed)." >&2
    exit 1
  fi
  printf '%s\n' "OK: shared-folder host-side behaviour (${pass_count} assertions)."
}

main "$@"
