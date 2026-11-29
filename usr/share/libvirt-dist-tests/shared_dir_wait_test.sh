#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Regression test for libvirt-dist user-setup's first-boot shared-folder wait.
##
## libvirt-dist-install.service (root, multi-user.target oneshot) creates
## /mnt/shared but is NOT ordered before user sessions, so the user manager can run
## user-setup before the share exists. user-setup must WAIT for the share rather than
## failing the whole per-user setup (defining no domains) on that race. This creates
## the share only AFTER user-setup has started and asserts it proceeds to completion.
##
## virsh/virt-xml are stubbed; nothing touches a real VM or libvirt stack.
##
## Self-contained (sources no helper-scripts): detects tools with command -v.
## style-ok: no-has

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

## Resolve the shipped scripts: a checkout via LIBVIRT_DIST_REPO, else the
## installed package.
if [ -n "${LIBVIRT_DIST_REPO:-}" ] && [ -d "${LIBVIRT_DIST_REPO}/usr/libexec/libvirt-dist" ]; then
   libexec_source="${LIBVIRT_DIST_REPO}/usr/libexec/libvirt-dist"
elif [ -d /usr/libexec/libvirt-dist ]; then
   libexec_source='/usr/libexec/libvirt-dist'
else
   printf '%s\n' "SKIP: libvirt-dist libexec not found (set LIBVIRT_DIST_REPO or install libvirt-dist)" >&2
   exit 77  ## style-ok: allow-skip: libvirt/qemu stack is an opt-in apt set, absent in the core lane
fi

for cmd in bash timeout sed safe-rm; do
   if ! command -v "${cmd}" >/dev/null 2>&1; then
      printf '%s\n' "FATAL: '${cmd}' missing; a hard requirement of this test." >&2
      exit 1
   fi
done

work_dir="$(mktemp --directory)"
cleanup() {
   safe-rm --recursive --force -- "${work_dir}"
}
trap cleanup EXIT

## Stubs shadow virsh/virt-xml via PATH, which splits on ':', so a ':' in the temp
## path would silently route to the real binary. Fail loud on a non-shell-safe dir.
case "${work_dir}" in
   *:*)
      printf '%s\n' "FATAL: TMPDIR yields a ':'-containing path '${work_dir}'; PATH-based stubs cannot shadow virsh." >&2
      exit 1
      ;;
esac

stubs="${work_dir}/stubs"
sandbox_home="${work_dir}/home"
shared_dir="${work_dir}/shared"
## Deliberately do NOT create shared_dir yet -- it appears only after user-setup is
## already running and waiting, reproducing the first-boot installer race.
mkdir --parents -- "${stubs}" "${sandbox_home}"

cat > "${stubs}/virsh" <<'VIRSH_STUB'
#!/bin/bash
for arg in "$@"; do
   case "${arg}" in
      __stub_selftest__) printf '%s\n' "STUB-OK"; exit 0 ;;
      capabilities) printf '%s\n' "<domain type='kvm'/>"; exit 0 ;;
      dominfo) exit 0 ;;
      dumpxml) printf '%s\n' "<filesystem><target dir='shared'/></filesystem>"; exit 0 ;;
   esac
done
exit 0
VIRSH_STUB

cat > "${stubs}/virt-xml" <<'VIRTXML_STUB'
#!/bin/bash
exit 0
VIRTXML_STUB

chmod 0755 -- "${stubs}/virsh" "${stubs}/virt-xml"

## A noexec TMPDIR (common hardening on Kicksecure/Whonix hosts) leaves the stubs
## mode 0755 but un-executable, so PATH search silently falls through to the REAL
## virsh/virt-xml -- a false pass that also mutates the caller's live qemu:///session.
## Confirm the stub actually runs before driving user-setup; fail loud otherwise.
if [ "$(PATH="${stubs}:${PATH}" virsh __stub_selftest__ 2>/dev/null)" != "STUB-OK" ]; then
   printf '%s\n' "FATAL: virsh stub did not execute (TMPDIR on a noexec mount?); refusing to run against a possibly-real virsh." >&2
   exit 1
fi

done_marker="${sandbox_home}/.local/state/libvirt-dist/setup.done"

## Launch user-setup with the share ABSENT; it must BLOCK in the wait loop rather
## than complete. Backgrounded so the test can observe that it does NOT finish while
## the share is missing, then create the share and confirm it proceeds. This proves
## the wait is actually exercised -- a subject that ignores the share (or creates it
## itself) would complete during the grace window and be caught.
env -u XDG_CONFIG_HOME -u XDG_STATE_HOME \
   HOME="${sandbox_home}" \
   LIBVIRT_DIST_SHARED_DIR="${shared_dir}" \
   LIBVIRT_DIST_SHARED_WAIT=30 \
   PATH="${stubs}:${PATH}" \
   timeout --kill-after=15 30 bash "${libexec_source}/user-setup" \
   > "${work_dir}/run.log" 2>&1 &
setup_pid="$!"

failures=0

## Grace window: while the share is absent, user-setup must not reach completion.
## A marker appearing here means it completed WITHOUT the share -- it did not wait.
completed_without_share=0
grace_deadline=$(( SECONDS + 3 ))
while [ "${SECONDS}" -lt "${grace_deadline}" ]; do
   if [ -e "${done_marker}" ]; then
      completed_without_share=1
      break
   fi
   sleep 1
done

## Provide the share; the wait loop must observe it and user-setup must finish.
mkdir --parents -- "${shared_dir}"

status=0
wait "${setup_pid}" || status="$?"

if [ "${completed_without_share}" -ne 0 ]; then
   printf '%s\n' "FAIL: user-setup completed while the shared folder was still absent; it did not wait." >&2
   failures=$(( failures + 1 ))
fi
if [ "${status}" -ne 0 ]; then
   printf '%s\n' "FAIL: user-setup exited ${status}; it did not wait for the shared folder to appear." >&2
   failures=$(( failures + 1 ))
fi
if [ ! -f "${done_marker}" ]; then
   printf '%s\n' "FAIL: setup.done marker absent; user-setup did not complete after the share appeared." >&2
   failures=$(( failures + 1 ))
fi

if [ "${failures}" -ne 0 ]; then
   printf '%s\n' "--- user-setup output ---" >&2
   sed 's/^/    /' -- "${work_dir}/run.log" >&2
   exit 1
fi

printf '%s\n' "OK: user-setup waited for the shared folder, then completed."
