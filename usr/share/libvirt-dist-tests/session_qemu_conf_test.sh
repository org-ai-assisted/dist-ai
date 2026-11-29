#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Regression test for libvirt-dist user-setup's session core-limit workaround.
##
## libvirt sets RLIMIT_CORE (default unlimited) for each qemu process; on a host
## whose HARD core limit is 0 that EPERMs under the qemu:///session daemon and the
## domain fails to start ("cannot limit core file size ... Operation not permitted").
## user-setup pins it by writing ~/.config/libvirt/qemu.conf (max_core = 0,
## dump_guest_core = 0) BEFORE its first virsh call, so the session daemon reads it
## on socket-activation -- no restart. libvirt's virConf is first-occurrence-wins, so
## the keys are PREPENDED. This asserts they land as the first two lines (hence
## authoritative over an earlier ';'-separated duplicate) and that operator content
## is preserved verbatim, not clobbered or line-rewritten.
##
## virsh/virt-xml are stubbed; nothing touches a real VM or libvirt stack, and it
## runs as any user on any host.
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

for cmd in bash timeout grep sed safe-rm; do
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
mkdir --parents -- "${stubs}" "${sandbox_home}" "${shared_dir}"

## Pre-seed an operator-authored qemu.conf, including a ';'-separated statement that
## carries an EARLIER max_core -- which libvirt's first-wins parser would honor over
## a later duplicate. The write must make max_core=0 authoritative (prepend) without
## overwriting or line-rewriting the operator's content.
seeded_libvirt_dir="${sandbox_home}/.config/libvirt"
mkdir --parents -- "${seeded_libvirt_dir}"
printf '%s\n' 'user = "qemu"; max_core = "unlimited"' 'security_driver = "none"' > "${seeded_libvirt_dir}/qemu.conf"

## Minimal virsh stub: 'capabilities' reports KVM (so no kvm->qemu rewrite runs),
## 'dominfo' reports the domain present (so define is skipped), 'dumpxml' reports the
## shared filesystem already attached (so virt-xml is skipped). The config write
## under test happens BEFORE any of these, so the exact virsh behaviour is immaterial
## beyond letting user-setup complete.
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

status=0
env -u XDG_CONFIG_HOME -u XDG_STATE_HOME \
   HOME="${sandbox_home}" \
   LIBVIRT_DIST_SHARED_DIR="${shared_dir}" \
   PATH="${stubs}:${PATH}" \
   timeout --kill-after=15 15 bash "${libexec_source}/user-setup" \
   > "${work_dir}/run.log" 2>&1 || status="$?"

qemu_conf="${sandbox_home}/.config/libvirt/qemu.conf"

failures=0
if [ "${status}" -ne 0 ]; then
   printf '%s\n' "FAIL: user-setup exited ${status}, expected 0." >&2
   failures=$(( failures + 1 ))
fi
if [ ! -f "${qemu_conf}" ]; then
   printf '%s\n' "FAIL: ${qemu_conf} was not written; the session core-limit workaround is absent." >&2
   failures=$(( failures + 1 ))
else
   ## First-wins: our keys must be the FIRST two lines to override the earlier
   ## ';'-separated max_core the seed placed above them.
   if [ "$(sed -n '1p' -- "${qemu_conf}")" != "max_core = 0" ]; then
      printf '%s\n' "FAIL: line 1 is not 'max_core = 0'; not authoritative under libvirt's first-wins parser." >&2
      failures=$(( failures + 1 ))
   fi
   if [ "$(sed -n '2p' -- "${qemu_conf}")" != "dump_guest_core = 0" ]; then
      printf '%s\n' "FAIL: line 2 is not 'dump_guest_core = 0'." >&2
      failures=$(( failures + 1 ))
   fi
   ## Operator content preserved verbatim -- no clobber, no line-rewrite/deletion.
   if ! grep --line-regexp --fixed-strings 'user = "qemu"; max_core = "unlimited"' -- "${qemu_conf}" >/dev/null 2>&1; then
      printf '%s\n' "FAIL: the operator's ';'-separated line was dropped or rewritten." >&2
      failures=$(( failures + 1 ))
   fi
   if ! grep --line-regexp --fixed-strings 'security_driver = "none"' -- "${qemu_conf}" >/dev/null 2>&1; then
      printf '%s\n' "FAIL: pre-existing qemu.conf directive was clobbered." >&2
      failures=$(( failures + 1 ))
   fi
fi

if [ "${failures}" -ne 0 ]; then
   printf '%s\n' "--- user-setup output ---" >&2
   sed 's/^/    /' -- "${work_dir}/run.log" >&2
   exit 1
fi

printf '%s\n' "OK: session qemu.conf written with max_core=0 and dump_guest_core=0."
