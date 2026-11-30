#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Invoke canary_gateway_pcap EXACTLY as main does (dm-whonix-pair ~line 2724): a BARE, DIRECT call
## with errexit ACTIVE -- never a `( canary_gateway_pcap ) || rc` subshell-LHS, which disarms errexit
## (inherit_errexit does not reach a `( )` group on the LHS of ||) and so would HIDE an internal
## pipeline's errexit abort (the leak-dst per-family v4/v6 greps). The canary test drives this as a
## separate PROCESS: a die's exit is then captured as the process rc, not an abort of the parent.
## Fixture + stubs arrive via the exported env the parent set up; the canary-local shell vars arrive
## as CANARY_* env.
set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

## CANARY_* arrive as EXPORTED env from the parent test (never a false default -- nounset fails
## closed if one is unset); shellcheck cannot see the cross-process assignment (SC2154/SC2153).
# shellcheck source=../../bin/dm-whonix-pair disable=SC2153,SC2154
source "${CANARY_TOOL}"

# shellcheck disable=SC2034,SC2154  ## LHS consumed by the sourced canary (dynamic scope); RHS is parent env
target="${CANARY_TARGET}"
# shellcheck disable=SC2034,SC2154
gw_ext_ip4="${CANARY_GW_EXT_IP4}"
# shellcheck disable=SC2034,SC2154
nictrace_pcap="${CANARY_NICTRACE}"
# shellcheck disable=SC2034,SC2154
gw_relay_cache="${CANARY_WORK}/relay_ips"

canary_gateway_pcap
