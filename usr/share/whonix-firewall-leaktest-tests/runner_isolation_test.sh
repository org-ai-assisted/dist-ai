#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## The runner must start each case with no foreign netns and no foreign link: the
## topology uses fixed names, so anything visible from outside can collide with it.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

namespaces="$(ip netns list)"
## Tunnel modules add their fallback devices (sit0@NONE, ...) to every new network namespace.
links="$(ip -oneline link show)"
links="$(grep --invert-match --extended-regexp '^[0-9]+: (lo:|[^ ]+@NONE:)' <<< "${links}" || true)"

if [ -n "${namespaces}" ] || [ -n "${links}" ]; then
  printf '%s\n' "FAIL: case sees outside state: netns='${namespaces}' links='${links}'" >&2
  exit 1
fi
printf '%s\n' "PASS: case starts with no foreign netns or link"
