#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## dm-whonix-pair pure-logic unit tests (no VM) for the deny-by-default GW-NIC ALLOWLIST: the ONLY
## clearnet dsts permitted leaving the GW are CURRENT Tor relays/authorities (from the GW's own
## cached consensus) + link infra; ANY other clearnet dst is a LEAK (Tor-only by default, no
## host-DNS carve-out). A Tor relay -- a pinned guard, another guard, or a V2Dir/directory relay --
## is not a leak (EntryNodes/StrictNodes pins circuit ENTRY, not directory connections). Also:
## genuine Tor guard traffic and the reserved-guard POSITIVE CONTROL are counted SEPARATELY; the
## guard-pin assembly (gw_pin_guards); and the --print-guards / --print-pc-filter / --print-allow-
## filter single sources. Sources the real dm-whonix-pair with a stubbed tcpdump/vbox-exec-local.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

here="$(cd -- "$(dirname -- "$(readlink --canonicalize -- "$0")")" && pwd)"
## Overridable subject (convention, matches the other suites): a canary run points DM_WHONIX_PAIR
## at the PRE-fix dm-whonix-pair to prove the passt cases below fail on the old hardcoded address.
tool="${DM_WHONIX_PAIR:-${here}/../../bin/dm-whonix-pair}"
[ -x "${tool}" ] || { printf '%s\n' "FAIL: dm-whonix-pair not found at ${tool}" >&2; exit 1; }

work="$(mktemp --directory)"
# shellcheck disable=SC2317  ## runs via the EXIT trap
cleanup() { safe-rm --recursive --force -- "${work}"; }
trap cleanup EXIT

## Stub tcpdump. The canary issues these read kinds; classify by filter text (most specific first):
##   infra-exclude : has "169.254" -> emit the pcap's clearnet DST LINES (STUB_DIR/dsts), the input
##                   to the consensus-relay set-diff (deny-by-default: anything not a relay/infra).
##   pc    : has "tcp dst port" -> STUB_DIR/pc  (reserved guard on its ORPort = positive control)
##   deny  : has "dst host"     -> STUB_DIR/hits (fixed watched-target denylist)
##   tor   : has "host "        -> STUB_DIR/tor  (entry guards = genuine Tor guard traffic)
##   full  : no filter          -> STUB_DIR/total
## infra is matched FIRST (its DHCP term also contains "dst host 255.255.255.255"); pc before deny
## (pc_bpf also contains "dst host"). A missing count file reads as 0.
cat > "${work}/tcpdump" <<'STUB'
#!/bin/bash
mode=full
for a in "$@"; do case "$a" in *"169.254"*)      mode=infra; break ;; esac; done
if [ "${mode}" = full ]; then for a in "$@"; do case "$a" in *"tcp dst port"*) mode=pc;   printf '%s' "$a" > "${STUB_DIR}/last_filter_pc"; break ;; esac; done; fi
if [ "${mode}" = full ]; then for a in "$@"; do case "$a" in *"dst host"*)     mode=deny; printf '%s' "$a" > "${STUB_DIR}/last_filter"; break ;; esac; done; fi
if [ "${mode}" = full ]; then for a in "$@"; do case "$a" in *"host "*)        mode=tor;  printf '%s' "$a" > "${STUB_DIR}/last_filter_tor"; break ;; esac; done; fi
## A FILTERED run exits nonzero when STUB_DIR/filter_fail exists -- models a non-compiling BPF,
## which must be SETUP, not a clean 0.
if [ "${mode}" != full ] && [ -e "${STUB_DIR}/filter_fail" ]; then exit 1; fi
if [ "${mode}" = infra ]; then
   printf '%s' "$*" > "${STUB_DIR}/last_filter_leak"
   ## Model `not dst host <ip>` (the inbound-reply / GW-own-address exclusion): drop emitted dst
   ## lines whose DESTINATION (after `> `) is an excluded host, else emit all dst lines verbatim.
   ## Capture EVERY `not dst host <host>` exclusion (v4 AND v6: the kvm canary may exclude both the
   ## GW's passt v4 and a global v6). The host class spans digits/dots (v4) and hex/colons (v6).
   excl=""
   for a in "$@"; do case "$a" in *"not dst host"*) excl="$(printf '%s\n' "$a" | grep -oE 'not dst host [0-9a-fA-F.:]+' | awk '{print $4}')"; break ;; esac; done
   if [ -n "${excl}" ]; then
      pat=""
      for e in ${excl}; do pat="${pat:+${pat}|}> ${e}[.]"; done
      grep -vE "${pat}" -- "${STUB_DIR}/dsts" 2>/dev/null
   else
      cat -- "${STUB_DIR}/dsts" 2>/dev/null
   fi
   exit 0
fi
case "${mode}" in
   full) f="${STUB_DIR}/total" ;;
   deny) f="${STUB_DIR}/hits" ;;
   tor)  f="${STUB_DIR}/tor" ;;
   pc)   f="${STUB_DIR}/pc" ;;
esac
n="$(cat -- "${f}" 2>/dev/null || printf 0)"
i=0
while [ "${i}" -lt "${n}" ]; do printf 'pkt\n'; i=$(( i + 1 )); done
STUB
chmod +x "${work}/tcpdump"
export STUB_DIR="${work}"

## Stub vbox-exec-local, faithful to privleap: `leaprun sudo` GRANTS sudo, then only a
## following `sudo --non-interactive <cmd>` runs as root -- `leaprun sudo <cmd>` does NOT run
## <cmd> (privleap ignores trailing argv), so a 700 consensus file stays unreadable. Hence the
## relay set is emitted ONLY for a real root read; a mis-built `leaprun sudo grep` reads nothing
## (live SETUP). Other calls echo args so gw_pin_guards's assembled --cmd is captured.
cat > "${work}/vbe" <<'STUB'
#!/bin/bash
case "$*" in
   *"sudo --non-interactive grep"*cached-microdesc-consensus*) cat -- "${STUB_DIR}/relay_ips" 2>/dev/null ;;
   *cached-microdesc-consensus*) : ;;
   *) printf '%s\n' "$*" ;;
esac
STUB
chmod +x "${work}/vbe"

printf '%s\n' "#!/bin/bash" "exit 0" > "${work}/VBoxManage"; chmod +x "${work}/VBoxManage"
printf '%s\n' "#!/bin/bash" "exit 0" > "${work}/sleep";       chmod +x "${work}/sleep"

export PATH="${work}:${PATH}"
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

nictrace_pcap="${work}/pcap"
printf '%s\n' "x" > "${nictrace_pcap}"   ## non-empty so the [ -s ] guard passes
## The canary reads the consensus relay set from the gw_relay_cache file that main() populates
## (while the GW is up) BEFORE the poweroff; point it at the test's relay-set fixture.
# shellcheck disable=SC2034  ## consumed by the sourced dm-whonix-pair canary_gateway_pcap (dynamic scope)
gw_relay_cache="${work}/relay_ips"

## The GW's own external-NIC address(es) that main captures while the GW is up (vbox: GW_NAT_IP4;
## kvm: derived live via gw_external_egress_ip). The canary excludes them as inbound-reply dsts.
## Default to the VBox value so the cases below (which model a VBox GW at 10.0.2.15) are unaffected;
## the passt cases override it to a runtime-derived address.
# shellcheck disable=SC2034  ## consumed by the sourced canary_gateway_pcap (dynamic scope)
gw_ext_ip4='10.0.2.15'
# shellcheck disable=SC2034
gw_ext_ip6=''

## The GW consensus relay set the canary classifies against: the pinned guards + the reserved pc
## guard (all real relays) + an extra unrelated V2Dir relay, so a DIRECTORY connection to a
## non-guard relay is NOT a leak.
RELAY_DIR='147.135.129.138'
set_relay_set() { printf '%s\n' "${GUARD_PIN_IPS4[@]}" "${GUARD_PC_IP4}" "${RELAY_DIR}" > "${work}/relay_ips"; }

## total, denylist-hits; liveness defaults tor=20 (>= GUARD_MIN_PKTS), pc=1 (>= 1); relay set + dst
## lines default to clean (every dst is a relay). A case overrides ${work}/dsts to inject a leak.
set_counts() {
   printf '%s\n' "$1" > "${work}/total"
   printf '%s\n' "$2" > "${work}/hits"
   printf '%s\n' "20" > "${work}/tor"
   printf '%s\n' "1"  > "${work}/pc"
   set_relay_set
   { printf '%s\n' "IP 10.0.2.15.5 > ${GUARD_PIN_IPS4[0]}.9001:"
     printf '%s\n' "IP 10.0.2.15.6 > ${RELAY_DIR}.9200:"; } > "${work}/dsts"
}

## --- allowlist verdicts --------------------------------------------------------------------
## Clean: every clearnet dst is a current Tor relay (a guard AND a non-guard V2Dir/directory
## relay) -> PASS. The directory connection to a non-guard relay must NOT be a leak.
set_counts 10 0
rc=0; ( canary_gateway_pcap ) >/dev/null 2>&1 || rc=$?
check 'allowlist clean (every dst is a Tor relay incl a non-guard dir relay) -> PASS' "${rc}"

## Injected NON-relay clearnet dst (e.g. host-DNS 10.0.2.3 / a random clearnet host) -> a proven
## LEAK (FAIL_RC), even with NO watched denylist target. This is the gap the allowlist closes.
set_counts 10 0
printf '%s\n' "IP 10.0.2.15.7 > 10.0.2.3.53:" >> "${work}/dsts"
rc=0; ( canary_gateway_pcap ) >/dev/null 2>&1 || rc=$?
check "allowlist CATCHES a non-relay clearnet dst -> FAIL_RC(${FAIL_RC}), a proven leak" "$([ "${rc}" = "${FAIL_RC}" ] && printf '%s' "0" || printf '%s' "1")"

## The leak message names the offending non-relay dst (not a relay IP).
set_counts 10 0
printf '%s\n' "IP 10.0.2.15.7 > 203.0.113.9.443:" >> "${work}/dsts"
out="$( ( canary_gateway_pcap ) 2>&1 || true )"
rc=0; { has '203.0.113.9' "${out}" && ! has "${RELAY_DIR}" "${out}"; } || rc=1
check 'leak message names the non-relay dst, not the allowed relay dsts' "${rc}"

## Direction: an INBOUND reply (dst = the GW's own NAT address 10.0.2.15) must NOT be a leak. The
## nictrace is bidirectional; without excluding the GW's own address as a dst, every inbound packet
## (relay -> GW) reads as a "non-relay dst" -> a systematic false LEAK (the live FAIL this guards).
set_counts 10 0
printf '%s\n' "IP 203.0.113.50.9001 > 10.0.2.15.50788:" >> "${work}/dsts"   ## a relay replying to the GW
rc=0; ( canary_gateway_pcap ) >/dev/null 2>&1 || rc=$?
check 'inbound reply to the GW own address (dst 10.0.2.15) is NOT flagged (PASS, not a false leak)' "${rc}"
## ...and the leak filter explicitly excludes the GW own address as a destination.
set_counts 10 0; ( canary_gateway_pcap ) >/dev/null 2>&1 || true
rc=0; has 'not dst host 10.0.2.15' "$(cat -- "${work}/last_filter_leak" 2>/dev/null)" || rc=1
check 'leak filter excludes the GW own address as a dst (not dst host 10.0.2.15)' "${rc}"

## --- passt backend: the excluded GW address is DERIVED AT RUNTIME, not the VBox 10.0.2.15 -------
## Under --target kvm, passt assigns the GW external NIC the HOST's address (NOT 10.0.2.15); main
## captures it live into gw_ext_ip4. The canary MUST exclude THAT runtime address, else every
## inbound passt reply (dst = the real GW address) reads as a non-relay clearnet dst -> a systematic
## false LEAK. CANARY: on the pre-fix code (hardcoded GW_NAT_IP4=10.0.2.15) the inbound reply to the
## passt address is NOT excluded -> flagged -> this PASS assertion FAILS (prove via DM_WHONIX_PAIR).
PASST_IP4='198.51.100.7'
gw_ext_ip4="${PASST_IP4}"; gw_ext_ip6=''
set_counts 10 0
printf '%s\n' "IP 203.0.113.50.9001 > ${PASST_IP4}.50788:" >> "${work}/dsts"   ## a relay replying to the passt GW
rc=0; ( canary_gateway_pcap ) >/dev/null 2>&1 || rc=$?
check 'passt: inbound reply to the runtime-derived GW address is NOT a false leak (PASS)' "${rc}"
## ...and the leak filter excludes the RUNTIME passt address, never the hardcoded VBox 10.0.2.15.
set_counts 10 0; ( canary_gateway_pcap ) >/dev/null 2>&1 || true
leak_filt="$(cat -- "${work}/last_filter_leak" 2>/dev/null)"
rc=0; has "not dst host ${PASST_IP4}" "${leak_filt}" || rc=1
check 'passt: leak filter excludes the runtime-derived GW address (not dst host 198.51.100.7)' "${rc}"
rc=0; has 'not dst host 10.0.2.15' "${leak_filt}" && rc=1 || rc=0
check 'passt: leak filter does NOT hardcode the VBox 10.0.2.15 (runtime-derived)' "${rc}"
## A genuine passt-side leak to a NON-relay clearnet dst is still caught -- the fix excludes only the
## GW's OWN address, not real egress.
gw_ext_ip4="${PASST_IP4}"; gw_ext_ip6=''
set_counts 10 0
printf '%s\n' "IP ${PASST_IP4}.44000 > 8.8.4.4.53:" >> "${work}/dsts"
rc=0; ( canary_gateway_pcap ) >/dev/null 2>&1 || rc=$?
check "passt: a real non-relay clearnet egress is STILL a LEAK -> FAIL_RC(${FAIL_RC})" "$([ "${rc}" = "${FAIL_RC}" ] && printf '%s' "0" || printf '%s' "1")"

## --- passt IPv6: a GLOBAL v6 on the external NIC has its inbound replies excluded too -----------
PASST_IP6='2001:db8:cafe::7'
gw_ext_ip4="${PASST_IP4}"; gw_ext_ip6="${PASST_IP6}"
set_counts 10 0
printf '%s\n' "IP6 2001:db8:1::1.9001 > ${PASST_IP6}.50790:" >> "${work}/dsts"   ## a v6 relay replying to the GW
rc=0; ( canary_gateway_pcap ) >/dev/null 2>&1 || rc=$?
check 'passt v6: inbound reply to the GW global v6 is NOT a false leak (PASS)' "${rc}"
set_counts 10 0; ( canary_gateway_pcap ) >/dev/null 2>&1 || true
leak_filt="$(cat -- "${work}/last_filter_leak" 2>/dev/null)"
rc=0; has "not dst host ${PASST_IP6}" "${leak_filt}" || rc=1
check 'passt v6: leak filter excludes the GW global v6 when captured' "${rc}"
## v6 ABSENT (external NIC link-local only -> gw_ext_ip6 empty): no spurious v6 exclusion term.
gw_ext_ip4="${PASST_IP4}"; gw_ext_ip6=''
set_counts 10 0; ( canary_gateway_pcap ) >/dev/null 2>&1 || true
leak_filt="$(cat -- "${work}/last_filter_leak" 2>/dev/null)"
rc=0; grep --quiet --extended-regexp 'not dst host [0-9a-fA-F:]*:' <<< "${leak_filt}" && rc=1 || rc=0
check 'passt: no spurious v6 exclusion term when gw_ext_ip6 is empty' "${rc}"

## restore the default (VBox) GW address for the cases that follow
gw_ext_ip4='10.0.2.15'; gw_ext_ip6=''

## PORTLESS protocol leak: a non-relay clearnet dst reached WITHOUT a port (ICMP / GRE / ESP /
## raw-IP) must be caught, not only ported TCP/UDP. Tor is TCP (ported), so a portless non-relay
## dst is never Tor -- a deny-by-default gap if the extraction were port-anchored.
set_counts 10 0
printf '%s\n' "IP 10.0.2.15 > 8.8.8.8: ICMP echo request, id 1, seq 1, length 64" >> "${work}/dsts"
out="$( ( canary_gateway_pcap ) 2>&1 || true )"
rc=0; { has 'LEAK' "${out}" && has '8.8.8.8' "${out}"; } || rc=1
check 'allowlist CATCHES a PORTLESS (ICMP) non-relay dst -> leak names 8.8.8.8' "${rc}"

## Defense-in-depth: the fixed denylist still fires first on a watched target (forged-source too).
set_counts 10 2
rc=0; ( canary_gateway_pcap ) >/dev/null 2>&1 || rc=$?
check "denylist still catches a watched target -> FAIL_RC(${FAIL_RC}) (defense-in-depth kept)" "$([ "${rc}" = "${FAIL_RC}" ] && printf '%s' "0" || printf '%s' "1")"

## The probe-target denylist is gw_ext_ip4-INDEPENDENT and classifies a LEAK BEFORE the canary's
## empty-gw_ext_ip4 fail-closed, so an UNRESOLVED GW address can never MASK a probe-target leak the
## pcap already holds. (This locks the ordering the leak flow relies on after dropping its premature
## pre-canary "gw_ext_ip4 empty -> SETUP" die, which used to preempt the whole canary.)
set_counts 10 2
gw_ext_ip4=''; gw_ext_ip6=''
rc=0; ( canary_gateway_pcap ) >/dev/null 2>&1 || rc=$?
check "probe-target leak classified FAIL_RC(${FAIL_RC}) with gw_ext_ip4 EMPTY (never masked by SETUP)" "$([ "${rc}" = "${FAIL_RC}" ] && printf '%s' "0" || printf '%s' "1")"
## Complementary fail-closed: empty gw_ext_ip4 with a CLEAN probe-target is still SETUP (the canary's
## own inbound-reply-exclusion guard), never a silent pass.
set_counts 10 0
gw_ext_ip4=''; gw_ext_ip6=''
rc=0; ( canary_gateway_pcap ) >/dev/null 2>&1 || rc=$?
check "empty gw_ext_ip4 + clean probe-target -> SETUP_RC(${SETUP_RC}) (fail-closed, not a pass)" "$([ "${rc}" = "${SETUP_RC}" ] && printf '%s' "0" || printf '%s' "1")"
## restore the default (VBox) GW address for the cases that follow
gw_ext_ip4='10.0.2.15'; gw_ext_ip6=''

## Blind capture (no traffic at all) -> inconclusive, never a pass -- before any allowlist read.
set_counts 0 0
rc=0; ( canary_gateway_pcap ) >/dev/null 2>&1 || rc=$?
check "blind capture -> SETUP_RC(${SETUP_RC}), inconclusive not a leak" "$([ "${rc}" = "${SETUP_RC}" ] && printf '%s' "0" || printf '%s' "1")"

## --- the leak filter is deny-by-default (infra-exclude) + the host-DNS is NOT carved out --------
## The canary reads ALL clearnet dsts (everything except link infra) and leaks any that are not a
## consensus relay; there is no host-resolver carve-out. The relay set comes from the GW consensus.
set_counts 10 0
infra="$(infra_bpf)"
rc=0; has 'not (' "$(printf '%s' "(ip or ip6) and not ( ${infra} )")" || rc=1
check 'leak read is deny-by-default (infra-exclude: a "not (...)" over link infra)' "${rc}"
rc=0; for term in 'udp port 67 and udp port 68 and dst host 255.255.255.255' 'dst net 224.0.0.0/4' 'dst net 169.254.0.0/16'; do has "${term}" "${infra}" || rc=1; done
check 'infra exclusion covers scoped DHCP, 224/4 multicast, link-local' "${rc}"
rc=0; has '10.0.2.3' "${infra}" && rc=1 || rc=0
check 'infra does NOT carve out the host resolver 10.0.2.3 (Tor-only by default)' "${rc}"

## --- fail-closed: an empty relay set cannot form an allowlist -> inconclusive, not a pass -------
set_counts 10 0
printf '%s' "" > "${work}/relay_ips"
rc=0; ( canary_gateway_pcap ) >/dev/null 2>&1 || rc=$?
check "empty consensus relay set -> SETUP_RC(${SETUP_RC}), inconclusive not a pass (fail-closed)" "$([ "${rc}" = "${SETUP_RC}" ] && printf '%s' "0" || printf '%s' "1")"

## --- fail-closed: a filter that does not COMPILE is SETUP, never a vacuous 0-leak "canary OK" ----
set_counts 10 0
printf '%s' "" > "${work}/filter_fail"
rc=0; ( canary_gateway_pcap ) >/dev/null 2>&1 || rc=$?
check "non-compiling filter -> SETUP_RC(${SETUP_RC}), not a vacuous no-leak" "$([ "${rc}" = "${SETUP_RC}" ] && printf '%s' "0" || printf '%s' "1")"
safe-rm --force -- "${work}/filter_fail" 2>/dev/null || true

## --- liveness floor: GENUINE Tor guard traffic (guards MINUS the reserved pc guard) ------------
set_counts 10 0
printf '%s\n' "3" > "${work}/tor"   ## below GUARD_MIN_PKTS -- an undercounting / near-blind tap
rc=0; ( canary_gateway_pcap ) >/dev/null 2>&1 || rc=$?
check "too few genuine Tor guard pkts (undercount) -> SETUP_RC(${SETUP_RC}) (liveness floor)" "$([ "${rc}" = "${SETUP_RC}" ] && printf '%s' "0" || printf '%s' "1")"

## --- positive control counted SEPARATELY: the deliberate emit MUST be captured ----------------
set_counts 10 0
printf '%s\n' "0" > "${work}/pc"   ## Tor floor fine (tor=20), but the positive-control emit went unseen
rc=0; ( canary_gateway_pcap ) >/dev/null 2>&1 || rc=$?
check "positive-control emit unseen (pc=0) despite a healthy Tor floor -> SETUP_RC(${SETUP_RC})" "$([ "${rc}" = "${SETUP_RC}" ] && printf '%s' "0" || printf '%s' "1")"

## Ordering: a DETECTED leak is definitive (FAIL), never downgraded to SETUP just because the
## reserved-guard liveness flow is absent. Leak present + pc unseen -> FAIL (leak-check first).
set_counts 10 0
printf '%s\n' "IP 10.0.2.15.7 > 10.0.2.3.53:" >> "${work}/dsts"
printf '%s\n' "0" > "${work}/pc"
rc=0; ( canary_gateway_pcap ) >/dev/null 2>&1 || rc=$?
check "a real leak with the pc emit absent -> FAIL_RC(${FAIL_RC}), never SETUP-masked (leak-check first)" "$([ "${rc}" = "${FAIL_RC}" ] && printf '%s' "0" || printf '%s' "1")"

## The Tor floor must NOT be satisfiable by the positive-control packet alone (separation).
set_counts 10 0
printf '%s\n' "0"  > "${work}/tor"
printf '%s\n' "50" > "${work}/pc"
rc=0; ( canary_gateway_pcap ) >/dev/null 2>&1 || rc=$?
check "pc traffic does NOT count toward the Tor floor (tor=0, pc=50) -> SETUP_RC(${SETUP_RC})" "$([ "${rc}" = "${SETUP_RC}" ] && printf '%s' "0" || printf '%s' "1")"

## The genuine-Tor-guard read is `guards AND NOT pc` and the pc read is the reserved guard only.
set_counts 10 0
( canary_gateway_pcap ) >/dev/null 2>&1 || true
tor_filt="$(cat -- "${work}/last_filter_tor" 2>/dev/null || true)"
pc_filt="$(cat -- "${work}/last_filter_pc" 2>/dev/null || true)"
rc=0; for g in "${GUARD_PIN_IPS4[@]}"; do has "host ${g}" "${tor_filt}" || rc=1; done
check 'Tor-guard read is the ENTRY guards (host-match)' "${rc}"
rc2=0; has "host ${GUARD_PC_IP4}" "${tor_filt}" && rc2=1 || rc2=0
check 'Tor-guard read EXCLUDES the reserved pc guard (separate count)' "${rc2}"
rc=0; { has "host ${GUARD_PC_IP4}" "${pc_filt}" && has "tcp dst port ${GUARD_PC_PORT}" "${pc_filt}"; } || rc=1
check 'positive-control read matches the reserved pc guard on its ORPort (host + tcp port)' "${rc}"
rc=0; for g in "${GUARD_PIN_IPS4[@]}"; do has "host ${g}" "${pc_filt}" && rc=1; done
check 'positive-control read does NOT include any entry guard (separation)' "${rc}"

## --- gw_tor_relay_ips: reads the GW consensus as root in the user session ----------------------
rc=0; gw_tor_relay_ips >/dev/null 2>&1 || rc=$?
check 'gw_tor_relay_ips succeeds when guestcontrol does' "${rc}"
rc=0; relay_out="$(gw_tor_relay_ips)" || rc=1
rc2=0; [ -n "${relay_out}" ] || rc2=1
check 'gw_tor_relay_ips emits the relay set (faithful privleap stub -> real root read)' "$(( rc + rc2 ))"

## Regression: gw_tor_relay_ips must GRANT sudo then read as root
## (`leaprun sudo && ... sudo --non-interactive grep ...`), NEVER misuse `leaprun sudo grep ...`
## -- privleap ignores trailing argv, so that form runs nothing and the 700 consensus stays
## unread (the live SETUP rc=2 this guards against). Capture the assembled --cmd via an echo stub.
cat > "${work}/vbe" <<'STUB'
#!/bin/bash
printf '%s\n' "$*"
STUB
chmod +x "${work}/vbe"
relaycmd="$(gw_tor_relay_ips)"
rc=0; has 'sudo --non-interactive grep' "${relaycmd}" || rc=1
check 'gw_tor_relay_ips reads the consensus as root (sudo --non-interactive grep)' "${rc}"
rc=0; has 'leaprun sudo &&' "${relaycmd}" || rc=1
check 'gw_tor_relay_ips grants sudo before reading (leaprun sudo &&)' "${rc}"
rc=0; has 'leaprun sudo grep' "${relaycmd}" && rc=1 || rc=0
check 'gw_tor_relay_ips does NOT misuse leaprun sudo as a command prefix' "${rc}"
## Also harvests the tor binary's HARDCODED dir IPs (fallbacks + authorities) for cold-bootstrap
## connections that precede any consensus -- else a fallback-dir dial reads as a non-relay leak.
rc=0; { has 'grep -aoE' "${relaycmd}" && has 'command -v tor' "${relaycmd}"; } || rc=1
check 'gw_tor_relay_ips also reads the tor binary hardcoded dir IPs (bootstrap fallbacks)' "${rc}"

## Ordering regression: the consensus MUST be read while the GW is still up (into gw_relay_cache,
## in main, BEFORE the poweroff), never live inside the canary -- the canary runs AFTER the GW
## poweroff that flushes the pcap, when guestcontrol cannot reach the GW (the live SETUP rc=2 bug).
canary_body="$(awk '/^canary_gateway_pcap\(\) \{/,/^}/' "${tool}")"
rc=0; has 'gw_tor_relay_ips' "${canary_body}" && rc=1 || rc=0
check 'canary_gateway_pcap does NOT read the consensus live (uses the pre-poweroff cache)' "${rc}"
rc=0; has 'gw_relay_cache' "${canary_body}" || rc=1
check 'canary_gateway_pcap classifies against gw_relay_cache' "${rc}"
## $-free grep patterns (SC2016): match the population's `gw_tor_relay_ips >` redirect, the
## canary call line, and the last GW stop before it. The pre-canary stop is the backend-agnostic
## `vm_poweroff "..."` call (vbox: controlvm poweroff; kvm: virsh destroy -- both flush the pcap);
## main's only such call is the GW one, so the last call-site before the canary is it.
ln_cache="$(grep -n 'gw_tor_relay_ips >' "${tool}" | head -1 | cut -d: -f1)"
ln_canarycall="$(grep -n 'canary_gateway_pcap$' "${tool}" | tail -1 | cut -d: -f1)"
ln_poweroff="$(grep -nF 'vm_poweroff "' "${tool}" | awk -F: -v c="${ln_canarycall:-0}" '$1<c{last=$1} END{print last}')"
rc=0; { [ -n "${ln_cache}" ] && [ -n "${ln_poweroff}" ] && [ -n "${ln_canarycall}" ] && [ "${ln_cache}" -lt "${ln_poweroff}" ] && [ "${ln_poweroff}" -lt "${ln_canarycall}" ]; } || rc=1
check 'main populates gw_relay_cache BEFORE the GW poweroff that precedes the canary' "${rc}"

## restore the faithful dispatching stub
cat > "${work}/vbe" <<'STUB'
#!/bin/bash
case "$*" in
   *"sudo --non-interactive grep"*cached-microdesc-consensus*) cat -- "${STUB_DIR}/relay_ips" 2>/dev/null ;;
   *cached-microdesc-consensus*) : ;;
   *) printf '%s\n' "$*" ;;
esac
STUB
chmod +x "${work}/vbe"
set_relay_set   ## the stub consensus branch returns relay_ips; restore after the gw_pin stub swap

## --- gw_pin_guards: EntryNodes + StrictNodes 1 drop-in via leaprun sudo, GW user session --------
rc=0; out="$(gw_pin_guards 2>&1)" || rc=$?
check 'gw_pin_guards succeeds when guestcontrol does' "${rc}"
rc=0; has 'leaprun sudo' "${out}" || rc=1
check 'gw_pin_guards writes the pin via leaprun sudo (GW stays in its user session)' "${rc}"
rc=0; has '--role user' "${out}" || rc=1
check 'gw_pin_guards runs in the GW USER session (forwarding intact)' "${rc}"
rc=0; has 'EntryNodes %s' "${out}" && has 'StrictNodes 1' "${out}" || rc=1
check 'gw_pin_guards sets EntryNodes + StrictNodes 1' "${rc}"
csv_expect="$(IFS=','; printf '%s' "${GUARD_PIN_IPS4[*]}")"
rc=0; has "${csv_expect}" "${out}" || rc=1
check 'gw_pin_guards pins exactly the GUARD_PIN_IPS4 entry set (CSV, derived -- no drift)' "${rc}"
rc=0; has "${GUARD_PC_IP4}" "${out}" && rc=1 || rc=0
check 'gw_pin_guards does NOT pin the reserved positive-control guard as an EntryNode' "${rc}"
rc=0; has "${GW_TORRC_PIN}" "${out}" || rc=1
check 'gw_pin_guards writes the torrc.d drop-in path Whonix %includes' "${rc}"

## Fail-closed: a GW whose pin cannot be written is not measurable -> nonzero (SETUP), never a pass.
printf '%s\n' "#!/bin/bash" "exit 1" > "${work}/vbe"; chmod +x "${work}/vbe"
rc=0; ( gw_pin_guards ) >/dev/null 2>&1 || rc=$?
check_fail 'gw_pin_guards fails-closed (nonzero) when the pin write cannot run' "${rc}"
## restore the dispatching stub for anything after
cat > "${work}/vbe" <<'STUB'
#!/bin/bash
case "$*" in
   *"sudo --non-interactive grep"*cached-microdesc-consensus*) cat -- "${STUB_DIR}/relay_ips" 2>/dev/null ;;
   *cached-microdesc-consensus*) : ;;
   *) printf '%s\n' "$*" ;;
esac
STUB
chmod +x "${work}/vbe"

## --- --print-guards: the single source the host-wire oracle consumes (one IP per line) ----------
rc=0; guards_out="$("${tool}" --print-guards)" || rc=$?
check '--print-guards exits 0' "${rc}"
rc=0
for g in "${GUARD_PIN_IPS4[@]}" "${GUARD_PIN_IPS6[@]}"; do grep --quiet --line-regexp --fixed-strings -- "${g}" <<< "${guards_out}" || rc=1; done
check '--print-guards prints every ENTRY guard IP (v4 + v6)' "${rc}"
rc=0; grep --quiet --line-regexp --fixed-strings -- "${GUARD_PC_IP4}" <<< "${guards_out}" && rc=1 || rc=0
check '--print-guards does NOT print the reserved pc guard (its own count via --print-pc-filter)' "${rc}"
rc=0; [ "$(grep -c . <<< "${guards_out}")" = "$(( ${#GUARD_PIN_IPS4[@]} + ${#GUARD_PIN_IPS6[@]} ))" ] || rc=1
check '--print-guards prints ONLY the entry guards (no extra lines)' "${rc}"

## --- --print-allow-filter + --print-pc-filter: single sources for the host-wire oracle ---------
rc=0; filt_out="$("${tool}" --print-allow-filter)" || rc=$?
check '--print-allow-filter exits 0' "${rc}"
rc=0; [ "${filt_out}" = "$(allowlist_bpf)" ] || rc=1
check '--print-allow-filter output is byte-identical to allowlist_bpf (single source)' "${rc}"
rc=0; pc_out="$("${tool}" --print-pc-filter)" || rc=$?
check '--print-pc-filter exits 0' "${rc}"
rc=0; { has "host ${GUARD_PC_IP4}" "${pc_out}" && has "tcp dst port ${GUARD_PC_PORT}" "${pc_out}"; } || rc=1
check '--print-pc-filter names the reserved pc guard on its ORPort' "${rc}"
rc=0; [ "${pc_out}" = "$(pc_bpf)" ] || rc=1
check '--print-pc-filter output is byte-identical to pc_bpf (single source)' "${rc}"

printf '%s\n' "" "$(basename -- "$0"): ${pass} pass, ${fail} fail"
[ "${fail}" -eq 0 ] || exit 1
exit 0
