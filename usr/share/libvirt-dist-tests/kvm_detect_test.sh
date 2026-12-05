#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Regression test for libvirt-dist user-setup's KVM detection.
##
## user-setup gates "is this a real KVM host" on 'virsh capabilities'. libvirt
## emits the SELF-CLOSING element <domain type='kvm'/>, so a needle carrying a
## trailing '>' (<domain type='kvm'>) NEVER matches: the else branch then rewrites
## every domain template kvm->qemu, silently forcing unaccelerated TCG on every
## real KVM host. This drives detection with a 'virsh capabilities' that emits the
## real self-closing form and asserts the domains are defined as type='kvm'.
##
## Observable: the XML handed to 'virsh define'. On a KVM host the rewrite branch
## must not fire, so each domain is defined unchanged (type='kvm'). The broken
## needle takes the else branch, rewrites to type='qemu', and this test goes RED.
##
## Only the VM layer is stubbed (virsh, virt-xml) -- no real libvirt stack, no VM,
## runs as any user on any host, KVM or not. str_replace (user-setup's rewrite
## helper) is intentionally NOT stubbed: the KVM-detected path never calls it.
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
## installed package. Guard on the user-setup SUBJECT being executable (not just
## the libexec dir existing): a checkout that predates the per-user KVM feature
## has the dir but no user-setup, and running a non-existent file exits 127 --
## a false failure where the siblings cleanly skip.
if [ -n "${LIBVIRT_DIST_REPO:-}" ] && [ -x "${LIBVIRT_DIST_REPO}/usr/libexec/libvirt-dist/user-setup" ]; then
   libexec_source="${LIBVIRT_DIST_REPO}/usr/libexec/libvirt-dist"
elif [ -n "${LIBVIRT_DIST_REPO:-}" ]; then
   ## An explicit LIBVIRT_DIST_REPO is authoritative and REQUIRED (the test wire
   ## always sets it to the libvirt-dist checkout): an absent/non-executable
   ## user-setup there is a broken or stale checkout, NOT an optional target.
   ## FAIL loud -- a skip would silently pass the gate (the exact silent-pass the
   ## exit-77 rule forbids), and the host-tree fallthrough below would test a
   ## DIFFERENT subject than the one pointed at (a false green).
   printf '%s\n' "FATAL: LIBVIRT_DIST_REPO set but user-setup absent/non-executable there (broken or stale checkout)." >&2
   exit 1
elif [ -x /usr/libexec/libvirt-dist/user-setup ]; then
   libexec_source='/usr/libexec/libvirt-dist'
else
   printf '%s\n' "SKIP: libvirt-dist user-setup not found (set LIBVIRT_DIST_REPO or install libvirt-dist)" >&2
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
defined_xml="${work_dir}/defined.xml"
mkdir --parents -- "${stubs}" "${sandbox_home}" "${shared_dir}"
touch -- "${defined_xml}"

## Real libvirt capabilities list the kvm domain in its self-closing form; the
## qemu-only (no-KVM) host simply omits the kvm element.
cat > "${work_dir}/capabilities.xml" <<'CAPS'
<capabilities>
  <host><cpu><arch>x86_64</arch></cpu></host>
  <guest>
    <os_type>hvm</os_type>
    <arch name='x86_64'>
      <wordsize>64</wordsize>
      <emulator>/usr/bin/qemu-system-x86_64</emulator>
      <domain type='qemu'/>
      <domain type='kvm'/>
    </arch>
  </guest>
</capabilities>
CAPS

## virsh stub: 'capabilities' emits the self-closing XML; 'dominfo' reports the
## domain absent (exit 1) so define_domain proceeds; 'define' records the XML it
## is handed (the detection observable); 'dumpxml' carries no shared filesystem so
## user-setup reaches the virt-xml add-device path too.
## Config paths arrive via the environment (KVM_DETECT_*), never interpolated into
## this script, so a shell-special character in the temp path cannot break out.
cat > "${stubs}/virsh" <<'VIRSH_STUB'
#!/bin/bash
for arg in "$@"; do
   case "${arg}" in
      __stub_selftest__) printf '%s\n' "STUB-OK"; exit 0 ;;
      capabilities) cat -- "${KVM_DETECT_CAPS}"; exit 0 ;;
      dominfo) exit 1 ;;
      define) cat -- "${@: -1}" >> "${KVM_DETECT_DEFINED}"; exit 0 ;;
      dumpxml) printf '%s\n' "<domain type='kvm'></domain>"; exit 0 ;;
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
env -u XDG_STATE_HOME \
   HOME="${sandbox_home}" \
   LIBVIRT_DIST_SHARED_DIR="${shared_dir}" \
   KVM_DETECT_CAPS="${work_dir}/capabilities.xml" \
   KVM_DETECT_DEFINED="${defined_xml}" \
   PATH="${stubs}:${PATH}" \
   timeout --kill-after=15 15 bash "${libexec_source}/user-setup" \
   > "${work_dir}/run.log" 2>&1 || status="$?"

kvm_count="$(grep --count --fixed-strings "type='kvm'" -- "${defined_xml}" || true)"
qemu_count="$(grep --count --fixed-strings "type='qemu'" -- "${defined_xml}" || true)"
done_marker="${sandbox_home}/.local/state/libvirt-dist/setup.done"

failures=0
if [ "${status}" -ne 0 ]; then
   printf '%s\n' "FAIL: user-setup exited ${status}, expected 0." >&2
   failures=$(( failures + 1 ))
fi
if [ ! -f "${done_marker}" ]; then
   printf '%s\n' "FAIL: setup.done marker absent; user-setup did not complete." >&2
   failures=$(( failures + 1 ))
fi
if [ "${qemu_count}" -ne 0 ]; then
   printf '%s\n' "FAIL: domain defined as type='qemu' (${qemu_count}x) on a KVM host; the capabilities needle missed <domain type='kvm'/> and rewrote kvm->qemu." >&2
   failures=$(( failures + 1 ))
fi
if [ "${kvm_count}" -lt 1 ]; then
   printf '%s\n' "FAIL: no type='kvm' domain was defined; detection path did not run as expected." >&2
   failures=$(( failures + 1 ))
fi

if [ "${failures}" -ne 0 ]; then
   printf '%s\n' "--- user-setup output ---" >&2
   sed 's/^/    /' -- "${work_dir}/run.log" >&2
   exit 1
fi

printf '%s\n' "OK: KVM detected from self-closing capabilities; domains defined type='kvm' (${kvm_count}), no kvm->qemu rewrite."
