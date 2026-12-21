#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003  -- 3-space indent to match the sibling registry tests.

## dist-ai-tests-all's heartbeat_interval() floors DIST_AI_HEARTBEAT to a positive
## integer for the suite heartbeat's `read -t`. A zero value (0, 00, 000, ...) would make
## read -t return immediately and DISABLE the heartbeat (no progress -> a durable-run
## stall false-alarm); a non-numeric / non-integer value would error read -t. Both must
## fall back to the 60s default. Extracts the REAL function from the shipped orchestrator
## and drives it -- the integrated heartbeat test cannot tell a floored-to-60 value from a
## disabled one by heartbeat count, so this guards the floor directly.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

test_dir="$(cd -- "$(dirname -- "$(readlink --canonicalize -- "$0")")" && pwd)"
orch="${test_dir}/../../bin/dist-ai-tests-all"
if [ ! -r "${orch}" ]; then
   orch='/usr/bin/dist-ai-tests-all'
fi
if [ ! -r "${orch}" ]; then
   printf '%s\n' 'FATAL: heartbeat_interval_test: dist-ai-tests-all not found' >&2
   exit 1
fi

## Extract the real heartbeat_interval() -- from its header to the first column-0 '}'.
src="$(awk '
   /^heartbeat_interval\(\) \{/ { f = 1 }
   f { print }
   f && /^\}$/ { exit }
' "${orch}")"
if [ -z "${src}" ]; then
   printf '%s\n' 'FATAL: could not extract heartbeat_interval() from dist-ai-tests-all' >&2
   exit 1
fi
eval "${src}"

pass=0
fail=0
check() {
   local label got want
   label="$1"
   got="$2"
   want="$3"
   if [ "${got}" = "${want}" ]; then
      printf '%s\n' "PASS: ${label}"
      pass=$((pass + 1))
   else
      printf '%s\n' "FAIL: ${label} (got '${got}', want '${want}')"
      fail=$((fail + 1))
   fi
}

## An empty value (DIST_AI_HEARTBEAT unset) takes the 60s default.
check "unset -> 60 default"               "$(heartbeat_interval '')" '60'
## A zero value disables read -t; every spelling must be floored to the default.
check "0 -> floored to 60"                "$(heartbeat_interval 0)" '60'
check "00 -> floored to 60"               "$(heartbeat_interval 00)" '60'
check "000 -> floored to 60"              "$(heartbeat_interval 000)" '60'
## A positive integer is kept (normalized to base-10).
check "1 is kept"                         "$(heartbeat_interval 1)" '1'
check "30 is kept"                        "$(heartbeat_interval 30)" '30'
check "60 is kept"                        "$(heartbeat_interval 60)" '60'
check "030 is normalized to 30"           "$(heartbeat_interval 030)" '30'
check "2400 is kept"                      "$(heartbeat_interval 2400)" '2400'
## A non-integer / non-numeric / option-like value would error read -t -> default.
check "non-numeric abc -> 60"             "$(heartbeat_interval abc)" '60'
check "non-integer 0.5 -> 60"             "$(heartbeat_interval 0.5)" '60'
check "unit-suffixed 30s -> 60"           "$(heartbeat_interval 30s)" '60'
check "option-like --version -> 60"       "$(heartbeat_interval '--version')" '60'
check "inf -> 60"                         "$(heartbeat_interval inf)" '60'
## A value that overflows signed 64-bit (2^63) wraps negative in bash arithmetic and is
## floored, rather than reaching read -t as an invalid-timeout string.
check "2^63 overflow -> 60"               "$(heartbeat_interval 9223372036854775808)" '60'

printf '%s\n' "" "${pass} pass, ${fail} fail, 0 skip"
if [ "${fail}" -ne 0 ]; then
   printf '%s\n' "FAILED"
   exit 1
fi
printf '%s\n' "OK"
