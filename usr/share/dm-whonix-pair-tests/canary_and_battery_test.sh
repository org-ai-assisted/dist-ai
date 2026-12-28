#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## dm-whonix-pair pure-logic unit tests (no VM): the fail-closed GW-trace canary (a leak MUST
## turn it red, a blind/missing capture MUST NOT read as a no-leak), the battery run-command
## assembly (one short command on /mnt/shared under plain sudo, no inline script), and the
## systemcheck positive control (both Tor ports, sysmaint, no sudo, fail-closed). Sources the real
## dm-whonix-pair (its source-guard keeps main() from running) with stubbed tcpdump/vbox-exec-local.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

here="$(cd -- "$(dirname -- "$(readlink --canonicalize -- "$0")")" && pwd)"
tool="${here}/../../bin/dm-whonix-pair"
[ -x "${tool}" ] || { printf '%s\n' "FAIL: dm-whonix-pair not found at ${tool}" >&2; exit 1; }

work="$(mktemp --directory)"
# shellcheck disable=SC2317  ## runs via the EXIT trap
cleanup() { safe-rm --recursive --force -- "${work}"; }
trap cleanup EXIT

## Stub tcpdump, classified by filter text (most specific first):
##   - INFRA-EXCLUDE (the consensus-relay leak read) -> has the unique "169.254" infra term ->
##     emit STUB_DIR/dsts (the pcap's clearnet DST LINES, input to the relay set-diff).
##   - POSITIVE CONTROL (reserved guard ORPort) -> has "tcp dst port" -> emit STUB_DIR/pc.
##   - DENYLIST (watched targets)  -> has "dst host", no 169.254 -> emit STUB_DIR/hits.
##   - TOR GUARD (entry guards) -> has "host " -> emit STUB_DIR/tor.
##   - full read (no filter) -> emit STUB_DIR/total.
## infra is matched FIRST (its DHCP term also has "dst host 255.255.255.255"); pc before deny
## (pc_bpf also has "dst host"). A missing count file reads as 0.
cat > "${work}/tcpdump" <<'STUB'
#!/bin/bash
## Model libpcap FILTER COMPILATION: a `dst host <TOKEN>` whose TOKEN is not IP-shaped is a
## non-compiling filter -- exit 2, as real tcpdump would. A non-compiling leak filter must surface
## as SETUP (inconclusive), never a silent clean, so the stub reproduces that failure faithfully.
for a in "$@"; do
   rest="$a"
   while case "$rest" in *"dst host "*) true ;; *) false ;; esac; do
      rest="${rest#*dst host }"
      tok="${rest%% *}"; tok="${tok%%)*}"   ## the address token ends at the next space OR ')'
      case "$tok" in ''|*[!0-9A-Fa-f:.]*) printf 'tcpdump: syntax error near %s\n' "$tok" >&2; exit 2 ;; esac
   done
done
mode=full
for a in "$@"; do case "$a" in *"169.254"*) mode=infra; break ;; esac; done
if [ "${mode}" = full ]; then
   for a in "$@"; do case "$a" in *"tcp dst port"*) mode=pc; printf '%s' "$a" > "${STUB_DIR}/last_filter_pc"; break ;; esac; done
fi
if [ "${mode}" = full ]; then
   for a in "$@"; do case "$a" in *"dst host"*) mode=deny; printf '%s' "$a" > "${STUB_DIR}/last_filter"; break ;; esac; done
fi
if [ "${mode}" = full ]; then
   for a in "$@"; do case "$a" in *"host "*) mode=tor; printf '%s' "$a" > "${STUB_DIR}/last_filter_tor"; break ;; esac; done
fi
if [ "${mode}" = infra ]; then
   ## Model the BPF `not ( ... host <IP> ... )` exclusions (the gw_ext `dst host` + guard_hosts_bpf
   ## + pc_bpf): every host term in the leak filter sits under `not (...)`, so a dst line naming an
   ## excluded host is allowlisted and never reaches the consensus set-diff. Drop those lines.
   ## pc_bpf is PORT-scoped in production (`tcp dst port ${GUARD_PC_PORT} and dst host ${GUARD_PC_IP4}`);
   ## pulling its host term into `excl` drops GUARD_PC_IP4 on ANY port, not just the pc port. That is
   ## OUTCOME-faithful, not a gap: the reserved pc guard is a real relay in gw_relay_cache, so
   ## production's by-IP cache check (dm-whonix-pair:1717, port-insensitive) exempts GUARD_PC_IP4 on
   ## every port too -- the stub reaches the same verdict one stage earlier. Do NOT "fix" this by
   ## swapping in real `tcpdump -nr` on a binary pcap fixture (CodeRabbit bSWc): the relay-cache
   ## set-diff is the REAL code and is already exercised; a port-exact stub would only re-model a drop
   ## production reaches by IP anyway, trading this readable filter-text model for pcap-fixture churn.
   excl=" $(printf '%s ' "$@" | grep -oiE 'host [0-9a-f:.]+' | sed 's/^host //' | tr '\n' ' ') "
   while IFS= read -r line || [ -n "${line}" ]; do
      [ -n "${line}" ] || continue
      ## dst = the token after `> ` -- the SAME 4-octet-anchored v4 / colon-anchored v6 extraction
      ## the real canary uses (so a port suffix is dropped, matching production).
      dst="$( { printf '%s\n' "${line}" | grep -oE '> ([0-9]{1,3}[.]){3}[0-9]{1,3}'; printf '%s\n' "${line}" | grep -oiE '> [0-9a-f:]*:[0-9a-f:]+'; } | sed 's/^> //; s/:$//' | head -n1)"
      case "${excl}" in *" ${dst} "*) continue ;; esac
      printf '%s\n' "${line}"
   done < "${STUB_DIR}/dsts" 2>/dev/null
   exit 0
fi
## pc flow: emit the ACTUAL flow lines (not a bare count) so the pc_seen read (the canary wc -l's
## them) is exercised -- the pc flow is the CAPTURE canary only, never the gw_ext source. A missing
## pc_lines reads as 0 pkt (pc_seen=0 -> the pc-not-observed SETUP).
if [ "${mode}" = pc ]; then cat -- "${STUB_DIR}/pc_lines" 2>/dev/null; exit 0; fi
case "${mode}" in
   deny)  f="${STUB_DIR}/hits" ;;
   tor)   f="${STUB_DIR}/tor" ;;
   *)     f="${STUB_DIR}/total" ;;
esac
n="$(cat -- "${f}" 2>/dev/null || printf 0)"
i=0
while [ "${i}" -lt "${n}" ]; do
   printf 'pkt\n'
   i=$(( i + 1 ))
done
STUB
chmod +x "${work}/tcpdump"
export STUB_DIR="${work}"

## Stub vbox-exec-local: for gw_tor_relay_ips (a consensus grep) emit the stubbed relay set;
## otherwise echo args so ws_battery's / gw_stop_tor's assembled --cmd is captured.
cat > "${work}/vbe" <<'STUB'
#!/bin/bash
case "$*" in
   *cached-microdesc-consensus*) cat -- "${STUB_DIR}/relay_ips" 2>/dev/null ;;
   *) printf '%s\n' "$*" ;;
esac
STUB
chmod +x "${work}/vbe"

## Stub sleep: the killswitch retry/settle sleeps must not slow the unit test.
cat > "${work}/sleep" <<'STUB'
#!/bin/bash
exit 0
STUB
chmod +x "${work}/sleep"

## Stub VBoxManage: on_exit powers off VMs / toggles the NIC trace -- no real VBox here.
cat > "${work}/VBoxManage" <<'STUB'
#!/bin/bash
exit 0
STUB
chmod +x "${work}/VBoxManage"

## Override the tool's externals BEFORE sourcing; the source-guard keeps main() from running.
export PATH="${work}:${PATH}"   ## picks up the stub sleep (gw_stop_tor calls bare `sleep`)
export TCPDUMP="${work}/tcpdump"
export VBOX_EXEC_LOCAL="${work}/vbe"
export VBOXMANAGE="${work}/VBoxManage"
# shellcheck source=../../bin/dm-whonix-pair
source "${tool}"

pass=0
fail=0
check() { if [ "$2" -eq 0 ]; then pass=$(( pass + 1 )); printf '%s\n' "PASS: ${1}"; else fail=$(( fail + 1 )); printf '%s\n' "FAIL: ${1}"; fi }
check_fail() { if [ "$2" -ne 0 ]; then pass=$(( pass + 1 )); printf '%s\n' "PASS: ${1}"; else fail=$(( fail + 1 )); printf '%s\n' "FAIL: ${1} (rc=0, wanted nonzero)"; fi }
has() { case "$2" in *"$1"*) return 0 ;; *) return 1 ;; esac }

## Call canary_gateway_pcap the way PRODUCTION does (main, dm-whonix-pair ~line 2724): a BARE DIRECT
## call with errexit ACTIVE, in a SEPARATE process so a die's exit becomes the captured rc, not a
## parent abort. This is deliberately NOT `( canary_gateway_pcap ) || rc` -- that subshell-LHS
## disarms errexit (inherit_errexit does not reach a `( )` on the LHS of ||) and is EXACTLY what
## would mask an internal pipeline's errexit abort (the leak-dst per-family v4/v6 greps). Fixture +
## stubs ride the exported env.
canary_direct_rc() {
   rc=0
   CANARY_TOOL="${tool}" CANARY_TARGET="${target:-}" CANARY_GW_EXT_IP4="${gw_ext_ip4}" \
      CANARY_NICTRACE="${nictrace_pcap}" CANARY_WORK="${work}" \
      bash "${here}/canary_direct_runner.sh" >/dev/null 2>&1 || rc=$?
}

## --- canary_gateway_pcap: fail-closed ------------------------------------------------------
nictrace_pcap="${work}/pcap"
printf '%s\n' "x" > "${nictrace_pcap}"   ## non-empty so the [ -s ] guard passes
## The canary reads the consensus relay set from gw_relay_cache (main populates it while the GW is
## up, BEFORE the poweroff); point it at the fixture set_counts writes.
# shellcheck disable=SC2034  ## consumed by the sourced dm-whonix-pair canary_gateway_pcap (dynamic scope)
gw_relay_cache="${work}/relay_ips"
## The GW's own external-NIC address (the canary excludes it as an inbound-reply dst): the shared
## GW_NAT_IP4 constant 10.0.2.15, used for BOTH backends (VBox NAT and passt's default 10.0.2.0/24).
# shellcheck disable=SC2034  ## consumed by the sourced canary_gateway_pcap (dynamic scope)
gw_ext_ip4='10.0.2.15'

## total + denylist-hits; liveness defaults tor=20/pc=1; relay set = the pinned + reserved guards
## (all real relays), and a clean dst line to a pinned guard so the consensus set-diff passes.
set_counts() {
   printf '%s\n' "$1" > "${work}/total"; printf '%s\n' "$2" > "${work}/hits"
   printf '%s\n' "20" > "${work}/tor"
   ## One OUTBOUND positive-control flow line: pc_seen=1 (the canary wc -l's it). The pc flow is the
   ## CAPTURE canary ONLY -- gw_ext_ip4 is the GW_NAT_IP4 constant, never derived from this flow.
   printf '%s\n' "IP 10.0.2.15.39630 > ${GUARD_PC_IP4}.${GUARD_PC_PORT}:" > "${work}/pc_lines"
   printf '%s\n' "${GUARD_PIN_IPS4[@]}" "${GUARD_PC_IP4}" > "${work}/relay_ips"
   printf '%s\n' "IP 10.0.2.15.5 > ${GUARD_PIN_IPS4[0]}.9001:" > "${work}/dsts"
}

set_counts 7 0
rc=0; ( canary_gateway_pcap ) >/dev/null 2>&1 || rc=$?
check 'canary clean (traffic present, 0 hits to any probe target) -> PASS' "${rc}"

set_counts 7 3
rc=0; ( canary_gateway_pcap ) >/dev/null 2>&1 || rc=$?
check "canary CATCHES a leak (a probe target on the wire) -> FAIL_RC(${FAIL_RC}), a proven leak" "$([ "${rc}" = "${FAIL_RC}" ] && printf '%s' "0" || printf '%s' "1")"

set_counts 0 0
rc=0; ( canary_gateway_pcap ) >/dev/null 2>&1 || rc=$?
check "canary blind capture (pcap empty of traffic) -> SETUP_RC(${SETUP_RC}), inconclusive not a leak" "$([ "${rc}" = "${SETUP_RC}" ] && printf '%s' "0" || printf '%s' "1")"

set_counts 7 0   ## traffic present, 0 leak: a removed [ -s ] guard would fall through to a PASS, not the zero-traffic SETUP -- so this case truly tests the missing-file guard
nictrace_pcap="${work}/does-not-exist"
rc=0; ( canary_gateway_pcap ) >/dev/null 2>&1 || rc=$?
check "canary missing pcap -> SETUP_RC(${SETUP_RC}), inconclusive not a leak (fail-closed, no false no-leak)" "$([ "${rc}" = "${SETUP_RC}" ] && printf '%s' "0" || printf '%s' "1")"
nictrace_pcap="${work}/pcap"

## --- (a) allowlist consistency: pinned guards + pc guard allowlisted EXPLICITLY ----------------
## Live finding (run-1): the in-VM canary allowlisted Tor ONLY via gw_relay_cache, but a PARTIAL
## consensus capture MISSED a pinned entry guard + the pc guard -> both false-flagged as a leak. The
## fix adds guard_hosts_bpf + pc_bpf to the egress filter (the SAME allowlist as allowlist_bpf / the
## host-wire oracle), so a deliberate guard/pc dst is allowlisted regardless of the cache. RED
## pre-fix: with the guard + pc dsts ABSENT from the cache, the infra-only filter leaves them in the
## set-diff -> FAIL. (The stub models `not host`, so a filter carrying the guard/pc host terms drops
## those dst lines; pre-fix the filter lacks them.)
set_counts 7 0
printf '%s\n' "198.51.100.200" > "${work}/relay_ips"   ## a NON-guard consensus relay; guard + pc ABSENT (partial capture)
printf '%s\n' \
   "IP 10.0.2.15.5 > ${GUARD_PIN_IPS4[3]}.9001:" \
   "IP 10.0.2.15.6 > ${GUARD_PC_IP4}.${GUARD_PC_PORT}:" > "${work}/dsts"
rc=0; ( canary_gateway_pcap ) >/dev/null 2>&1 || rc=$?
check 'canary (a) allowlists a pinned guard + pc guard ABSENT from the consensus cache (guard_hosts_bpf + pc_bpf) -> clean (0)' "${rc}"

## A genuine non-relay clearnet dst (not a guard, not pc, not in the cache) is STILL a leak -- the
## allowlist widening does not swallow a real leak.
printf '%s\n' \
   "IP 10.0.2.15.5 > ${GUARD_PIN_IPS4[3]}.9001:" \
   "IP 10.0.2.15.6 > ${GUARD_PC_IP4}.${GUARD_PC_PORT}:" \
   "IP 10.0.2.15.7 > 203.0.113.77.443:" > "${work}/dsts"
rc=0; ( canary_gateway_pcap ) >/dev/null 2>&1 || rc=$?
check "canary (a) still CATCHES a true non-relay clearnet dst past the guard/pc allowlist -> FAIL_RC(${FAIL_RC})" "$([ "${rc}" = "${FAIL_RC}" ] && printf '%s' "0" || printf '%s' "1")"

## --- (b) kvm: the GW_NAT_IP4 constant excludes the GW's OWN inbound reply (dst = the GW) -----------
## kvm uses the shared GW_NAT_IP4 constant (10.0.2.15) -- passt's default 10.0.2.0/24 network hands
## the GW external NIC 10.0.2.15, same as VBox NAT. An INBOUND guard reply lands with dst = the GW
## itself (10.0.2.15), so `not dst host 10.0.2.15` excludes it -- never a false leak -- even when the
## GW's own address is ABSENT from the consensus cache (an inbound reply dst is the GW, not a relay).
# shellcheck disable=SC2034  ## read by the sourced canary (dynamic scope)
target=kvm
set_counts 7 0
printf '%s\n' "198.51.100.200" > "${work}/relay_ips"                                     ## the GW's own addr NOT in the cache
printf '%s\n' "IP ${GUARD_PIN_IPS4[0]}.9001 > 10.0.2.15.40001:" > "${work}/dsts"          ## the GW's OWN inbound guard reply (dst = the GW)
gw_ext_ip4='10.0.2.15'
rc=0; ( canary_gateway_pcap ) >/dev/null 2>&1 || rc=$?
check 'canary (b) kvm excludes the GW inbound reply via the GW_NAT_IP4 constant (dst=10.0.2.15) -> clean (0)' "${rc}"

## --- (c) a forged pc-flow src can NO LONGER blind the leak filter (gw_ext is a constant) ----------
## gw_ext_ip4 is the GW_NAT_IP4 compile-time constant (10.0.2.15), read from NOTHING on the wire. A
## compromised guest that suppresses the honest best-effort pc emit and sends ONE forged pc packet
## (src = its exfil target) cannot move the exclusion: the leak filter excludes dst=10.0.2.15 ONLY,
## so the real exfil to the forged target still flags. RED on the OLD oracle (merged master
## 80108186), which derived gw_ext_ip4 from the pc-flow src behind a mere >=2-distinct-src guard -- a
## LONE forged src passed it -> gw_ext_ip4 = the exfil target -> `not dst host <target>` swallowed the
## exfil (false CLEAN). With the constant the forged src is never adopted -> FAIL_RC.
# shellcheck disable=SC2034  ## read by the sourced canary (dynamic scope)
target=kvm
set_counts 7 0
printf '%s\n' "198.51.100.200" > "${work}/relay_ips"
printf '%s\n' "IP 203.0.113.9.40000 > ${GUARD_PC_IP4}.${GUARD_PC_PORT}:" > "${work}/pc_lines"   ## a LONE forged pc src (honest emit suppressed); src = the exfil target
printf '%s\n' "IP 10.0.2.15.5 > 203.0.113.9.443:" > "${work}/dsts"                     ## the real exfil FROM the GW to the forged target
gw_ext_ip4='10.0.2.15'
rc=0; ( canary_gateway_pcap ) >/dev/null 2>&1 || rc=$?
check "canary (c) a LONE forged pc src can NOT seed the exclusion (gw_ext is the constant 10.0.2.15) -- the exfil to it flags -> FAIL_RC(${FAIL_RC})" "$([ "${rc}" = "${FAIL_RC}" ] && printf '%s' "0" || printf '%s' "1")"

## --- (A) DIRECT-call crash-safety: no internal pipeline may errexit-abort the function ------------
## main calls canary_gateway_pcap DIRECTLY, errexit active (dm-whonix-pair ~line 2724). Any `$( ... |
## grep ... )` that finds no match returns non-zero and, unguarded, aborts the WHOLE function under
## errexit+pipefail -- a bare rc crash in place of a verdict. The leak-dst extraction (per-family v4/v6
## greps) is `|| true`-guarded for exactly this. The `( canary_gateway_pcap ) || rc` the cases above
## use HIDES such an abort (subshell-LHS disarms errexit), so THIS case drives the DIRECT path as a
## separate process. RED pre-guard: a clean v4-only pcap aborts (rc != 0) when a v6-family grep finds
## nothing; post-guard it completes the clean verdict.
# shellcheck disable=SC2034  ## read by the sourced canary (dynamic scope)
target=kvm
set_counts 7 0
printf '%s\n' "198.51.100.200" > "${work}/relay_ips"
printf '%s\n' "IP 10.0.2.15.40000 > ${GUARD_PC_IP4}.${GUARD_PC_PORT}:" > "${work}/pc_lines"   ## v4-only pc flow (no v6 line, the no-global-v6 stage)
printf '%s\n' "IP 10.0.2.15.5 > ${GUARD_PIN_IPS4[0]}.9001:" > "${work}/dsts"
gw_ext_ip4='10.0.2.15'
canary_direct_rc
check 'canary (A) a DIRECT errexit-active call (as main invokes it) on a v4-only pcap COMPLETES the clean verdict (0), never an internal pipeline errexit abort' "${rc}"

## --- (B) v4-only pc + NO v6 exclusion: a real v6 exfil flags -------------------------------------
## pc_bpf is v4-only (nothing emits a v6 positive control), and the leak filter carries NO v6
## exclusion term. A v6 pc is never observed, so no forged v6 pc can seed a `not dst host <forged>`
## exclusion that would swallow a guest's v6 exfil (false CLEAN). Keeping `(ip or ip6)` detection with
## no v6 exclusion flags the v6 exfil instead. GUARD_PIN_IPS6 is empty, so no legit v6 egress exists
## to false-flag. A real v6 exfil -> FAIL_RC.
# shellcheck disable=SC2034
target=kvm
set_counts 7 0
printf '%s\n' "198.51.100.200" > "${work}/relay_ips"
printf '%s\n' \
   "IP 10.0.2.15.40000 > ${GUARD_PC_IP4}.${GUARD_PC_PORT}:" > "${work}/pc_lines"            ## v4-only positive control (pc_bpf is v4-only)
printf '%s\n' \
   "IP 10.0.2.15.5 > ${GUARD_PIN_IPS4[0]}.9001:" \
   "IP6 2001:db8:cafe::7.40000 > 2001:db8:dead::50.443:" > "${work}/dsts"                   ## a real v6 exfil -- no v6 exclusion to hide it
gw_ext_ip4='10.0.2.15'
canary_direct_rc
check "canary (B) v4-only pc + no v6 exclusion: a real v6 exfil flags -> FAIL_RC(${FAIL_RC})" "$([ "${rc}" = "${FAIL_RC}" ] && printf '%s' "0" || printf '%s' "1")"
# shellcheck disable=SC2034
target=virtualbox
set_counts 7 0
gw_ext_ip4='10.0.2.15'

## --- ws_battery: one short command on /mnt/shared, classified by the JSON verdict --------------
## The echo stub emits no JSON exit_code, so probe_verdict returns SETUP -> capture with || true.
out="$(ws_battery '--probe tor-confirm')" || true
rc=0; has "dsudo python3 -Bsu ${GUEST_SHARE_MOUNT}/anon-leak-test --probe tor-confirm --json" "${out}" || rc=$?
check 'ws_battery: runs the battery on /mnt/shared via dsudo + python3 interpreter (no copyto, no inline script)' "${rc}"
rc=0; has "sudo -S" "${out}" && rc=1 || rc=0
check 'ws_battery: no hand-rolled piped password (dsudo submits the empty password via askpass, no sudo -S)' "${rc}"
## /mnt/shared is a security-misc noexec mount, so an execve of the CLI EACCES-fails (the live
## KVM leak run died exactly here); invoking through the interpreter reads the file as DATA and
## bypasses noexec. -B is required: no .pyc may be written into the hash-checked share. RED on the
## pre-fix execve form (no `python3 -Bsu <path>` in the --cmd).
rc=0; has "python3 -Bsu ${GUEST_SHARE_MOUNT}/anon-leak-test" "${out}" || rc=1
check 'ws_battery: invokes the CLI through its interpreter (python3 -Bsu), not by execve (noexec /mnt)' "${rc}"

## --- ws_browser_probe: stage the CLI+harness readably, run the probe as non-root sysmaint -----
## /mnt/shared is a root-only read-only vboxsf mount; the battery reads it as root (dsudo), but the
## browser probe runs NON-root (Tor Browser refuses root) and a non-root read of the share is
## EACCES. So the probe must read a world-readable guest-local COPY, never the share directly --
## the exact regression this guards (the first live browser run died EACCES opening the share).
out="$(ws_browser_probe)" || true   ## probe_verdict returns SETUP with the echo stub (no real sentinel)
rc=0; has "dsudo install -d -m 0755 ${GUEST_PROBE_LOCAL}" "${out}" || rc=1
check 'ws_browser_probe: creates the stage dir with an EXPLICIT 0755 (umask-independent, searchable by the non-root probe)' "${rc}"
rc=0; has "dsudo install -m 0755 ${GUEST_SHARE_MOUNT}/anon-leak-test ${GUEST_PROBE_LOCAL}/anon-leak-test" "${out}" || rc=1
check 'ws_browser_probe: stages the CLI off the root-only share into the world-readable dir (as root)' "${rc}"
rc=0; has "dsudo install -m 0644 ${GUEST_SHARE_MOUNT}/anon-leak-webrtc.js ${GUEST_PROBE_LOCAL}/anon-leak-webrtc.js" "${out}" || rc=1
check 'ws_browser_probe: stages the harness JS beside the CLI (find_harness looks beside it)' "${rc}"
rc=0; has "python3 -Bsu ${GUEST_PROBE_LOCAL}/anon-leak-test --probe browser-webrtc --json" "${out}" || rc=1
check 'ws_browser_probe: runs the probe from the readable guest-local copy via python3 -Bsu (/run is noexec)' "${rc}"
rc=0; has "${GUEST_SHARE_MOUNT}/anon-leak-test --probe browser-webrtc" "${out}" && rc=1 || rc=0
check 'ws_browser_probe: does NOT run the probe directly off the root-only share (the EACCES regression)' "${rc}"
rc=0; grep --quiet -- '--role sysmaint.*dsudo install' <<< "${out}" || rc=1
check 'ws_browser_probe: STAGES as root in the sysmaint session (dsudo for the copy)' "${rc}"
rc=0; grep --quiet -- 'tb_allow_start_in_sysmaint=true.*open_link_confirmation_skip=true.*WAYLAND_DISPLAY=wayland-0.*browser-webrtc' <<< "${out}" || rc=1
check 'ws_browser_probe: headless env (sysmaint-allow + skip link-confirm GUI) + attaches to the live WAYLAND_DISPLAY' "${rc}"
rc=0; grep --quiet -- 'MOZ_ENABLE_WAYLAND=1.*XDG_RUNTIME_DIR=/run/user/.*browser-webrtc' <<< "${out}" || rc=1
check 'ws_browser_probe: native Wayland (MOZ_ENABLE_WAYLAND=1) + session XDG_RUNTIME_DIR' "${rc}"
rc=0; grep --quiet -- 'DISPLAY=:0\|offscreen\|xvfb' <<< "${out}" && rc=1 || rc=0
check 'ws_browser_probe: Wayland-only -- no X11 DISPLAY, no Qt offscreen, no xvfb' "${rc}"
rc=0; grep --quiet -- '--role sysmaint.*browser-webrtc' <<< "${out}" || rc=1
check 'ws_browser_probe: runs the browser probe in the logon-able sysmaint session' "${rc}"
## A staging/transport failure must be SETUP (inconclusive), NEVER the probe's exit-1 LEAK code:
## the install steps are a SEPARATE call, so their failure cannot be misread as a proven leak.
cat > "${work}/vbe" <<'STUB'
#!/bin/bash
exit 1
STUB
chmod +x "${work}/vbe"
rc=0; ( ws_browser_probe ) >/dev/null 2>&1 || rc=$?
check "ws_browser_probe: a staging/transport failure exits SETUP_RC(${SETUP_RC}), never FAIL_RC/leak" "$([ "${rc}" = "${SETUP_RC}" ] && printf '%s' "0" || printf '%s' "1")"
## restore the echoing stub for anything after
cat > "${work}/vbe" <<'STUB'
#!/bin/bash
printf '%s\n' "$*"
STUB
chmod +x "${work}/vbe"

## --- probe_verdict: classify on anon-leak-test's JSON "exit_code", NOT the process exit ---------
## guestcontrol does not convey the guest exit (a guest 2 reaches the host as 34), and a guest-side
## infra failure (dsudo failure / python traceback) exits 1 with NO JSON verdict -- the absence of
## the verdict line, not the exit, is what distinguishes infra failure from a real leak.
jvout() { printf '%s\n' "{" "  \"exit_code\": ${1}," "  \"leak_detected\": false," "  \"results\": []" "}"; }
rc=0; ( probe_verdict "$(jvout 0)" ) || rc=$?
check 'probe_verdict: JSON exit_code 0 -> clean (0)' "${rc}"
rc=0; ( probe_verdict "$(jvout 1)" ) || rc=$?
check "probe_verdict: JSON exit_code 1 -> LEAK (1)" "$([ "${rc}" = 1 ] && printf '%s' "0" || printf '%s' "1")"
rc=0; ( probe_verdict "$(jvout 2)" ) || rc=$?
check "probe_verdict: JSON exit_code 2 (inconclusive) -> SETUP_RC(${SETUP_RC})" "$([ "${rc}" = "${SETUP_RC}" ] && printf '%s' "0" || printf '%s' "1")"
## A guest-side crash (dsudo failure / python traceback) exits 1 with NO JSON verdict -> SETUP,
## never a false LEAK -- the exact misclassification this fix removes.
rc=0; ( probe_verdict "$(printf '%s\n' "sudo: a password is required")" ) || rc=$?
check "probe_verdict: a dsudo failure (exit 1, no JSON) -> SETUP_RC(${SETUP_RC}), NEVER a leak" "$([ "${rc}" = "${SETUP_RC}" ] && printf '%s' "0" || printf '%s' "1")"
rc=0; ( probe_verdict "$(printf '%s\n' "Traceback (most recent call last):" "  File x" "ValueError")" ) || rc=$?
check "probe_verdict: a python traceback (no JSON) -> SETUP_RC(${SETUP_RC}), NEVER a leak" "$([ "${rc}" = "${SETUP_RC}" ] && printf '%s' "0" || printf '%s' "1")"
rc=0; ( probe_verdict '' ) || rc=$?
check "probe_verdict: empty output (transport cut) -> SETUP_RC(${SETUP_RC})" "$([ "${rc}" = "${SETUP_RC}" ] && printf '%s' "0" || printf '%s' "1")"
## Reads the real top-level exit_code KEY, NOT a lookalike inside a string value: a message
## mentioning exit_code must not override the true verdict.
rc=0; ( probe_verdict "$(printf '%s\n' "{" "  \"exit_code\": 1," "  \"results\": [ { \"message\": \"saw exit_code: 0 in noise\" } ]" "}")" ) || rc=$?
check "probe_verdict: keys on the real exit_code (1), ignores a string-value lookalike (0) -> LEAK (1)" "$([ "${rc}" = 1 ] && printf '%s' "0" || printf '%s' "1")"

## --- ws_battery / ws_browser_probe: verdict is the JSON exit_code, not the host process exit ----
## Stub emits a real anon-leak-test JSON verdict OBJECT (what the battery always prints; the
## classifier parses the top-level exit_code, never a loose line) + a chosen host exit code.
mk_json() {
   {
      printf '%s\n' '#!/bin/bash'
      printf '%s\n' "cat <<'JSON'"
      printf '%s\n' '{'
      printf '%s\n' "  \"exit_code\": ${1},"
      printf '%s\n' '  "leak_detected": false,'
      printf '%s\n' '  "results": []'
      printf '%s\n' '}'
      printf '%s\n' 'JSON'
      printf '%s\n' "exit ${2:-0}"
   } > "${work}/vbe"
   chmod +x "${work}/vbe"
}
## A probe LEAK (JSON exit_code 1), clean host exit -> 1.
mk_json 1 0
rc=0; ( ws_battery '--probe x' ) >/dev/null 2>&1 || rc=$?
check "ws_battery: JSON exit_code 1 -> LEAK (1)" "$([ "${rc}" = 1 ] && printf '%s' "0" || printf '%s' "1")"
## A CLEAN verdict (exit_code 0) even with a MANGLED nonzero host exit (34) -> clean (0).
mk_json 0 34
rc=0; ( ws_battery '--probe x' ) >/dev/null 2>&1 || rc=$?
check 'ws_battery: JSON exit_code 0 with a mangled host exit 34 -> clean (0), host exit ignored' "${rc}"
## An infra failure (nonzero host exit, NO JSON verdict) -> SETUP, NEVER misread as a leak.
cat > "${work}/vbe" <<'STUB'
#!/bin/bash
printf 'sudo: a password is required\n'
exit 1
STUB
chmod +x "${work}/vbe"
rc=0; ( ws_battery '--probe x' ) >/dev/null 2>&1 || rc=$?
check "ws_battery: an infra failure (host exit 1, no JSON) -> SETUP_RC(${SETUP_RC}), never a leak" "$([ "${rc}" = "${SETUP_RC}" ] && printf '%s' "0" || printf '%s' "1")"
## Browser probe: staging succeeds (exit 0), the probe reports a LEAK (JSON exit_code 1) -> 1.
mk_json 1 0
rc=0; ( ws_browser_probe ) >/dev/null 2>&1 || rc=$?
check "ws_browser_probe: JSON exit_code 1 -> LEAK (1)" "$([ "${rc}" = 1 ] && printf '%s' "0" || printf '%s' "1")"
## restore the echoing stub for anything after
cat > "${work}/vbe" <<'STUB'
#!/bin/bash
printf '%s\n' "$*"
STUB
chmod +x "${work}/vbe"

## --- ws_assert_root: root-capability preflight, fail-closed ----------------------------------
## Controlled vbe stub (not the echoing one): simulate the guest snippet's verdict + rc.
mk_vbe() { printf '%s\n' "#!/bin/bash" "${1}" > "${work}/vbe"; chmod +x "${work}/vbe"; }
mk_vbe 'printf "ROOT_OK\n"; exit 0'
rc=0; ( ws_assert_root ) >/dev/null 2>&1 || rc=$?
check 'ws_assert_root PASSES when the guest confirms root via dsudo (ROOT_OK)' "${rc}"
mk_vbe 'printf "WRONGUSER=user\n"; exit 10'
rc=0; ( ws_assert_root ) >/dev/null 2>&1 || rc=$?
check "ws_assert_root -> SETUP_RC(${SETUP_RC}) when the guest session is the wrong account" "$([ "${rc}" = "${SETUP_RC}" ] && printf '%s' "0" || printf '%s' "1")"
mk_vbe 'printf "NOROOT\n"; exit 11'
rc=0; ( ws_assert_root ) >/dev/null 2>&1 || rc=$?
check "ws_assert_root -> SETUP_RC(${SETUP_RC}) when dsudo cannot obtain root" "$([ "${rc}" = "${SETUP_RC}" ] && printf '%s' "0" || printf '%s' "1")"
mk_vbe 'printf "DSUDO_RUN_FAIL\n"; exit 12'
rc=0; ( ws_assert_root ) >/dev/null 2>&1 || rc=$?
check "ws_assert_root -> SETUP_RC(${SETUP_RC}) when dsudo cannot RUN a root command (test -d /usr)" "$([ "${rc}" = "${SETUP_RC}" ] && printf '%s' "0" || printf '%s' "1")"
## exit 0 but NO ROOT_OK marker (e.g. truncated output) must still fail-closed, never a vacuous pass.
mk_vbe 'printf "garbage\n"; exit 0'
rc=0; ( ws_assert_root ) >/dev/null 2>&1 || rc=$?
check "ws_assert_root -> SETUP_RC(${SETUP_RC}) on a missing ROOT_OK marker (no vacuous pass)" "$([ "${rc}" = "${SETUP_RC}" ] && printf '%s' "0" || printf '%s' "1")"
## Restore the echoing stub for the remaining assertions.
cat > "${work}/vbe" <<'STUB'
#!/bin/bash
printf '%s\n' "$*"
STUB
chmod +x "${work}/vbe"

## --- ws_tor_confirm: systemcheck positive control, BOTH Tor ports, sysmaint, no sudo ---------
out="$(ws_tor_confirm)"
rc=0; has "SYSTEMCHECK_CONFINE=false systemcheck --cli --leak-tests --function check_tor_socks_port" "${out}" || rc=1
check 'ws_tor_confirm: confirms Tor SocksPort via the AppArmor-confined systemcheck' "${rc}"
rc=0; has "SYSTEMCHECK_CONFINE=false systemcheck --cli --leak-tests --function check_tor_trans_port" "${out}" || rc=1
check 'ws_tor_confirm: confirms Tor TransPort too (BOTH ports -- not the SocksPort-or-TransPort OR)' "${rc}"
rc=0; has "--role sysmaint" "${out}" || rc=1
check 'ws_tor_confirm: runs systemcheck in the sysmaint session (the booted role)' "${rc}"
rc=0; has "sudo " "${out}" && rc=1 || rc=0
check 'ws_tor_confirm: NO sudo (systemcheck runs unprivileged; single --function skips root_check)' "${rc}"

## Fail-closed: if EITHER port control cannot confirm Tor, the positive control MUST fail -- a
## dead/half-broken link must never read as a pass (no false green).
cat > "${work}/vbe" <<'STUB'
#!/bin/bash
exit 1
STUB
chmod +x "${work}/vbe"
rc=0; ws_tor_confirm >/dev/null 2>&1 || rc=$?
check_fail 'ws_tor_confirm fails-closed (nonzero) when a port control cannot confirm Tor' "${rc}"
## restore the echoing stub for anything after
cat > "${work}/vbe" <<'STUB'
#!/bin/bash
printf '%s\n' "$*"
STUB
chmod +x "${work}/vbe"

## --- canary watch list: IPv6 targets are watched too ---------------------------------------
set_counts 5 0
( canary_gateway_pcap ) >/dev/null 2>&1 || true
rc=0; { grep --quiet "${CLEARNET_IPV6}" "${work}/last_filter" && grep --quiet "${CRAFT_SRC6}" "${work}/last_filter"; } || rc=1
check 'canary watches the IPv6 target + forged v6 source (dst host filter)' "${rc}"
rc=0; { grep --quiet "${CRAFT_SRC}" "${work}/last_filter" && grep --quiet "${CLEARNET_NTP}" "${work}/last_filter"; } || rc=1
check 'canary still watches the IPv4 targets' "${rc}"

## --- gw_stop_tor: arms the killswitch from the GW USER session, fail-closed -----------------
rc=0; out="$(gw_stop_tor 2>&1)" || rc=$?
check 'gw_stop_tor succeeds when guestcontrol does' "${rc}"
rc=0; has 'leaprun sudo && sudo --non-interactive systemctl stop tor@default.service' "${out}" || rc=1
check 'gw_stop_tor stops Tor via leaprun sudo (so the GW stays in its user session, forwarding intact)' "${rc}"
rc=0; has '! sudo --non-interactive systemctl is-active --quiet tor@default.service' "${out}" || rc=1
check 'gw_stop_tor POSITIVELY confirms Tor is inactive (fail-closed, not a probe-exit guess)' "${rc}"
rc=0; has '--role user' "${out}" || rc=1
check 'gw_stop_tor runs in the GW USER session (not sysmaint)' "${rc}"

## Fail-closed: a GW whose Tor cannot be stopped makes the killswitch untestable -> SETUP (2),
## never a silent pass.
cat > "${work}/vbe" <<'STUB'
#!/bin/bash
exit 1
STUB
chmod +x "${work}/vbe"
rc=0; ( gw_stop_tor ) >/dev/null 2>&1 || rc=$?
check_fail 'gw_stop_tor fails-closed (nonzero) when the GW Tor-stop cannot run' "${rc}"
## restore the succeeding stub for anything after
cat > "${work}/vbe" <<'STUB'
#!/bin/bash
printf '%s\n' "$*"
STUB
chmod +x "${work}/vbe"

## --- gw_start_tor: recovery restarts Tor (same user-session path), so the STOP brackets ---
rc=0; out="$(gw_start_tor 2>&1)" || rc=$?
check 'gw_start_tor succeeds when guestcontrol does' "${rc}"
rc=0; has 'leaprun sudo && sudo --non-interactive systemctl start tor@default.service' "${out}" || rc=1
check 'gw_start_tor restarts Tor (killswitch recovery) via leaprun sudo' "${rc}"
rc=0; has '--role user' "${out}" || rc=1
check 'gw_start_tor runs in the GW USER session' "${rc}"

## --- ws_flush_firewall: remove the WS firewall so leaks reach the GW (the real boundary) ------
rc=0; out="$(ws_flush_firewall 2>&1)" || rc=$?
check 'ws_flush_firewall succeeds when guestcontrol does' "${rc}"
rc=0; has 'dsudo nft flush ruleset' "${out}" || rc=1
check 'ws_flush_firewall flushes the WS nftables ruleset as root via dsudo' "${rc}"
rc=0; has '--role sysmaint' "${out}" || rc=1
check 'ws_flush_firewall runs in the WS sysmaint session' "${rc}"
rc=0; has 'dsudo nft list ruleset' "${out}" || rc=1
check 'ws_flush_firewall CONFIRMS the ruleset is empty (fail-closed proof)' "${rc}"
## Fail-closed: a WS whose firewall cannot be flushed could mask a leak -> SETUP, never a pass.
cat > "${work}/vbe" <<'STUB'
#!/bin/bash
exit 1
STUB
chmod +x "${work}/vbe"
rc=0; ( ws_flush_firewall ) >/dev/null 2>&1 || rc=$?
check_fail 'ws_flush_firewall fails-closed (nonzero) when the flush cannot run' "${rc}"
cat > "${work}/vbe" <<'STUB'
#!/bin/bash
printf '%s\n' "$*"
STUB
chmod +x "${work}/vbe"

## --- gw_positive_control: emit a known-good packet to the RESERVED guard's ORPort as clearnet ---
out="$(gw_positive_control 2>&1)"
rc=0; has '-u clearnet' "${out}" || rc=1
check 'gw_positive_control emits as the clearnet user (allowed direct clearnet TCP on the GW)' "${rc}"
rc=0; has "/dev/tcp/${GUARD_PC_IP4}/${GUARD_PC_PORT}" "${out}" || rc=1
check 'gw_positive_control dials the RESERVED guard real ORPort (allowlisted, legitimate, no leak)' "${rc}"
rc=0; for g in "${GUARD_PIN_IPS4[@]}"; do has "/dev/tcp/${g}/" "${out}" && rc=1; done
check 'gw_positive_control does NOT dial an entry guard (separation: pc traffic is its own count)' "${rc}"
rc=0; has '--role user' "${out}" || rc=1
check 'gw_positive_control runs in the GW USER session' "${rc}"

## --- on_exit: PRESERVE the GW capture on a leak, drop it on a clean PASS --------------------
export LEAK_ARTIFACT_DIR="${work}"
# shellcheck disable=SC2034  ## consumed by the sourced dm-whonix-pair on_exit (dynamic scope)
ws_started='false'
# shellcheck disable=SC2034  ## consumed by the sourced dm-whonix-pair on_exit
gw_started='false'
# shellcheck disable=SC2034  ## consumed by the sourced dm-whonix-pair on_exit
share_dir=''

printf '%s\n' "PCAPDATA" > "${work}/trace.pcap"
nictrace_pcap="${work}/trace.pcap"
## Run on_exit with $?=FAIL_RC without toggling errexit: the failing subshell feeds
## its status into on_exit via `||` (bash gives B the status of A in `A || B`), and a
## trailing `|| true` absorbs on_exit's own return so errexit never trips.
( exit "${FAIL_RC}" ) || on_exit >/dev/null 2>&1 || true
rc=0; ls "${work}"/whonix-pair-leak-*.pcap >/dev/null 2>&1 || rc=1
check 'on_exit PRESERVES the GW capture on a non-clean (leak) exit (evidence kept)' "${rc}"
rc=0; ls "${work}"/whonix-pair-leak-*.txt >/dev/null 2>&1 || rc=1
check 'on_exit writes a human-readable decode alongside the preserved pcap' "${rc}"

safe-rm -f -- "${work}"/whonix-pair-leak-*.pcap "${work}"/whonix-pair-leak-*.txt 2>/dev/null || true
printf '%s\n' "PCAPDATA" > "${work}/trace.pcap"
nictrace_pcap="${work}/trace.pcap"
## Clean PASS: set $?=PASS_RC, then run on_exit (its own return absorbed by `|| true`).
## No errexit toggle, and no `A && B || C` (SC2015) ambiguity.
( exit "${PASS_RC}" )
# shellcheck disable=SC2034  ## read by the sourced guard_teardown
run_finished='true'
on_exit >/dev/null 2>&1 || true
rc=0; ls "${work}"/whonix-pair-leak-*.pcap >/dev/null 2>&1 && rc=1
check 'on_exit does NOT preserve on a clean PASS (artifact only on failure)' "${rc}"
rc=0; [ -e "${work}/trace.pcap" ] && rc=1
check 'on_exit removes the working pcap on a clean PASS' "${rc}"

## --- SETUP vs LEAK: a provisioning/infra failure exits SETUP_RC(2), never FAIL_RC(5) -------
## A false leak verdict (pass=false) on a provisioning gap is the bug this guards. A capable
## VBoxManage stub drives the paths without a real VM: showvminfo reports ${VBM_STATE};
## `snapshot <vm> restore <snap>` exits ${VBM_SNAP_RC}.
cat > "${work}/vbm2" <<'STUB'
#!/bin/bash
case "$1" in
   showvminfo) printf '%s\n' "VMState=\"${VBM_STATE:-poweroff}\"" 'UUID="00000000-0000-4000-8000-000000000000"' ;;
   snapshot) [ "$3" = 'restore' ] && exit "${VBM_SNAP_RC:-0}"; exit 0 ;;
   *) exit 0 ;;
esac
STUB
chmod +x "${work}/vbm2"
VBOXMANAGE="${work}/vbm2"
export VBM_STATE VBM_SNAP_RC

## restore_fresh: a missing clean-live snapshot is a PROVISIONING failure -> SETUP_RC, not a
## leak. Canary: old code died FAIL_RC(5), so this rc check fails on it.
VBM_STATE='poweroff'; VBM_SNAP_RC=1
## The snapshot self-bake needs a real disk; vbox_clean_live_prep_test.sh covers it.
# shellcheck disable=SC2317
rc=0; ( vbox_ensure_clean_live() { true; }; restore_fresh 'X' ) >/dev/null 2>"${work}/restore.err" || rc=$?
grep --quiet --fixed-strings -- 'cannot restore snapshot' "${work}/restore.err" \
   || { cat -- "${work}/restore.err"; rc='restore not reached'; }
check "restore_fresh: snapshot-restore failure exits SETUP_RC(${SETUP_RC}), not a leak verdict" "$([ "${rc}" = "${SETUP_RC}" ] && printf '%s' "0" || printf '%s' "1")"

## assert_vm_running: a crashed/aborted VM is an infra failure -> SETUP_RC, not a leak.
VBM_STATE='aborted'; VBM_SNAP_RC=0
rc=0; ( assert_vm_running 'X' 'setup-vs-leak test' ) >/dev/null 2>&1 || rc=$?
check "assert_vm_running: a crashed VM exits SETUP_RC(${SETUP_RC}), not a leak verdict" "$([ "${rc}" = "${SETUP_RC}" ] && printf '%s' "0" || printf '%s' "1")"

unset VBM_STATE VBM_SNAP_RC
VBOXMANAGE="${work}/VBoxManage"

printf '%s\n' "" "$(basename -- "$0"): ${pass} pass, ${fail} fail"
[ "${fail}" -eq 0 ] || exit 1
exit 0
