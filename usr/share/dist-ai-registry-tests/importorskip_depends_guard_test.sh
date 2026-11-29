#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Root guard: a test must never skip on a module a Depends already guarantees.
## 'pytest.importorskip("X")' (or a 'find_spec("X")' gating a module-level
## 'pytest.skip') where X is provided by a debian/control Depends is a FALSE PASS
## -- the dep is install-guaranteed, so the skip only fires in a broken env, and a
## skip reads as a pass. The checker scans every 'usr/share/*-tests*' module (AST)
## and self-tests its own rules first; see importorskip_depends_guard_check.py.
##
## Source-tree test: set DIST_AI_REPO or run from a checkout; exits 1 (FATAL) when
## the SUBJECT (the dist-ai tree) is absent -- a required subject absent is an
## environment bug (R-220). Required tooling (grep-dctrl) assumed present: an
## absent one FAILS, never skips.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

[ -v DIST_AI_REPO ] || DIST_AI_REPO=""

script_dir="$(dirname -- "$(readlink --canonicalize -- "$0")")"

repo="${DIST_AI_REPO}"
if [ -z "${repo}" ]; then
  candidate="${script_dir}/../../.."
  if [ -f "${candidate}/usr/bin/dist-ai-tests-all" ] && [ -d "${candidate}/debian" ]; then
    repo="$(cd -- "${candidate}" && pwd)"
  fi
fi

if [ -z "${repo}" ] || [ ! -f "${repo}/debian/control" ]; then
  printf '%s\n' 'FATAL: importorskip-depends-guard: no dist-ai source tree (set DIST_AI_REPO).' >&2
  exit 1
fi

## grep-dctrl (dctrl-tools, a declared Depends) parses the live Depends set. An
## absent one is a broken test environment -> FAIL, not a 77 skip.
if ! type -P grep-dctrl >/dev/null; then
  printf '%s\n' 'FAIL: importorskip-depends-guard: grep-dctrl (dctrl-tools, a declared Depends) not on PATH; the gate cannot run' >&2
  exit 1
fi

checker="${script_dir}/importorskip_depends_guard_check.py"
if [ ! -f "${checker}" ]; then
  printf '%s\n' "FATAL: importorskip-depends-guard: missing assertion checker '${checker}'." >&2
  exit 1
fi

## dist_ai.dm_tree (symlink/FIFO-safe walk) lives in the checkout's dist-packages.
export PYTHONPATH="${repo}/usr/lib/python3/dist-packages${PYTHONPATH:+:${PYTHONPATH}}"

"${checker}" "${repo}"
