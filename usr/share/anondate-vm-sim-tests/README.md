# anondate VM time-sync simulator

VM-based end-to-end test of the anondate Tor time-sync defense chain. Boots REAL
Kicksecure guests under VirtualBox and compares the shipped OLD code against the fixed
NEW code across clock / cache / attack scenarios -- proving the cert-drop security fix
(commit `7d21d053`) closes the forward-DoS and that nothing regressed, on the actual
package rather than a sandbox stub.

Tool: `usr/bin/anondate-vm-sim`. Pure logic (scenario table, guest-script builders,
verdict evaluation) is unit-tested with no VM by `usr/bin/anondate-vm-sim-tests`; the full
matrix run needs the VBox fleet and is driven by the tool itself.

## What it proves

OLD = base image helper-scripts `3:53.2-1` (the Tor-log cert-lifetime time source is
present). NEW = ai-tip `3:55.6-1` (that source dropped; `anondate` has zero
`tor_cert_valid_after` markers). Each scenario runs for BOTH and the two `anondate-get`
observations are compared:

- `diverge` scenarios (the security claim): OLD adopts the attacker's future certificate
  (exit 2, stdout = the crafted 2035 date) while NEW does not (exit 0, stdout != cert
  date). Verified live: OLD `anondate-get` -> `Jan 01 00:00:00 2035 GMT` exit 2; NEW ->
  minimum time exit 0, zero cert references in its log.
- `agree` scenarios (no regression): OLD and NEW produce the same exit code and the same
  stdout KIND. Covers every clean scenario and the warm+MITM control (see below).

The NEW code must NEVER emit the attacker cert date in ANY scenario -- an absolute
invariant the evaluator enforces independently of the per-scenario verdict.

## The two lanes (and why)

anondate's time SOURCES behave differently, which shapes the matrix (verified live on both
OLD and NEW):

- Consensus path: a LIVE Tor control-port query via stem (`tor_consensus_valid-after.py`,
  `consensus/valid-after`) -- NOT the cached file. A "warm"/"stale" consensus therefore
  needs a RUNNING Tor with a loaded consensus.
- Cert path (OLD only): reads `/run/tor/log` (a FILE) for the peer certificate not-before.
  Works with Tor STOPPED.

So:

- `no-tor` lane: Tor stopped -> consensus path down -> the cert path is reachable. The
  ONLY lane where the OLD cert vulnerability and the cold-cache floor are exercised. The
  clock is set at boot via `VBoxManage --biossystemtimeoffset`.
- `tor` lane: NAT up, Tor bootstraps a real consensus; the clock is then moved via in-guest
  `date --set` (a far-off boot clock would stop Tor bootstrapping -- the very failure
  anondate exists to fix -- so "warm + far-past at boot" is contradictory). Exercises the
  consensus correction and the no-backward safety.

## The MITM cert vector

The complete forward-DoS vector requires BOTH lines in `/run/tor/log` (one alone does not
trigger OLD's adoption branch -- verified):

```
... [warn] ... Certificate not yet valid. ...
... [warn] (certificate lifetime runs from Jan 01 00:00:00 2035 GMT through ... Your time is ...)
```

The first makes OLD's `tor_cert_lifetime_valid` return false; the second feeds
`tor_cert_valid_after` the attacker date. OLD adopts it ONLY when the consensus path is
unusable (cold, or a stale consensus that is rejected) -- a fresh warm consensus wins
first, so warm+MITM is a CONTROL where OLD == NEW (scenario S10).

## Scenarios

S1-S11 in `scenarios.bsh` (`anondate_sim_rows`): the `tor` lane (S1-S5 clock dimension, S8
stale, S10 warm+MITM control) and the `no-tor` lane (S6/S7 cold clock, S9 cert-drop proof,
S11 cold-cache mechanism). **S9 is the one and only cert-drop proof.**

### Why there is no separate "networked" lane

The `tor` lane IS the live-Tor lane (NAT up, a real consensus fetched over Tor). A
"cert-drop proof under live Tor" is physically unrealizable, and S10 proves why: when Tor
holds a FRESH consensus the cert is never consulted -- even OLD ignores the MITM cert,
because the consensus path wins first. OLD's cert path is reachable ONLY when no usable
consensus exists (Tor down / cold cache) -- exactly S9. So the cert vulnerability is a
**Tor-down property** (S9), and under live Tor the legitimate path is no-regression across
every clock offset and the stale case (S1-S5, S8, all `agree`). Any in/beyond-tolerance
networked clock row just re-runs S3/S5/S6. (Scope: this harness observes `anondate-get`'s
time-SOURCE decision, not sdwdate's clock-set direction -- orthogonal to the cert drop.)

### Results (OLD 53.2-1 vs NEW 55.6-1, run on the OVH fleet)

- **S9 PASS diverge** -- OLD `anondate-get` adopts the attacker 2035 cert (exit 2); NEW
  ignores it, floors forward (exit 0, zero cert references). The fix's value, demonstrated.
- **S1-S8, S10, S11 PASS agree** -- OLD == NEW exit + stdout kind across the whole clock
  dimension, cold/warm/stale cache, and the warm+MITM control. No regression.

## Running

On the VBox host, as the fleet-owning account (VM state is per-`$HOME`):

```
anondate-vm-sim                 # full no-tor + tor matrix, OLD vs NEW
anondate-vm-sim --fast          # dev subset: S9 (cert proof), S1 (no-regression), S6 (cold floor)
anondate-vm-sim --scenario S9   # one scenario
anondate-vm-sim --lane tor      # only the live-Tor consensus lane
anondate-vm-sim --keep          # keep the golden VMs for re-runs
```

Exit: 0 all PASS / 1 a scenario FAILED / 2 setup / 78 fleet absent (skip, not red).

The full matrix is ~40 min. For a durable (detached, supervised) run, the tool emits a
host-side liveness heartbeat every `ANONDATE_SIM_HEARTBEAT_SECS` (default 45) through the
quiet phases (boot, guestcontrol wait, in-guest Tor bootstrap + upgrade), so a stall
watchdog sees progress; set the supervisor's stall threshold above that cadence.

### Prerequisites

- The base image + snapshot the golden clones link from (`ANONDATE_SIM_BASE_UUID`,
  `ANONDATE_SIM_BASE_SNAPSHOT`), with Guest Additions + the empty-password sysmaint account.
- The local apt repo slot (`ANONDATE_SIM_SLOT`, default `anondatetest`) populated with the
  FIXED NEW packages via `derivative-maker --skip-published-packages` and
  `dm-shared-apt-repo prepare`. The NEW golden is built by a TARGETED upgrade
  (`apt-get install --only-upgrade helper-scripts helper-scripts-tests` from the local
  repo) -- NOT a full `dist-upgrade` (the base image is a whole Kicksecure release behind;
  a full upgrade pulls the release and fails at the `user-sysmaint-split` postinst). The
  tool asserts the NEW golden landed 55.x with zero cert markers, else it is setup-failed.
- `vbox-exec-local` / `vbox-ctl-local` (the empty-password guestcontrol channel) and the
  `dm-smbios-reader-boot-tests` session helpers (`vbox-session.bsh`).

### Guest-channel discipline

In-guest commands use the empty-password guestcontrol channel with `--role` matched to the
boot role. NEVER retry with a wrong password/role: a wrong attempt trips `pam_faillock` and
locks the clone's accounts ACROSS reboots (recoverable only by clearing faillock or
re-cloning). The tool always uses the correct empty password and the sysmaint role.

## Relationship to the sandbox suite

The headless decision-logic suite (`anondate_timesync_simulator_test.sh` and siblings in
`helper-scripts-lib-tests`) mocks the consensus, the floor, `date --set` and `whoami`. It
is fast and runs in CI. This VM harness closes the gap it cannot: that the SHIPPED chain
behaves on a real guest, that real `--biossystemtimeoffset` clock scenarios land, that a
real `anon-consensus-del-files` cold-cache is cold, and that the OLD package is genuinely
vulnerable while the NEW one is immune.
