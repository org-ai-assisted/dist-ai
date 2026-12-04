#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003  ## 3-space indent, matching the dist-ai-tests-common siblings

## dm-helper-source.bash: resolve the dm-packaging-helper-script CHECKOUT subject,
## probe its source-time dependencies, then source it. One root for the "resolve
## the checkout, then source it" block the source-based developer-meta-files tests
## share, so they cannot drift into different candidate lists or probes.
##
## dm-packaging-helper-script is source-able (its body is behind a was_executed
## guard) and sources its helper-scripts + genmkfile SIBLING packages at top level,
## OUTSIDE the guard. Those deps resolve via the same overridable bases the script
## itself honors: HELPER_SCRIPTS_PATH / GENMKFILE_PATH when set (the standalone
## consumer-CI layout, where the siblings are separate checkouts), else the
## derivative-maker superproject layout (production, byte-identical). This probe
## MIRRORS that resolution and turns an absent dep into a clear FATAL (dist-ai rule:
## a required dep absent is a loud FATAL, never a skip) instead of git's terse "No
## such file" when the top-level source aborts under the consuming test's errexit.
##
## Contract (caller MAY set BEFORE sourcing; all optional):
##   dm_helper_allow_installed  'true' also accepts the installed /usr copy as a
##                              last-resort subject candidate. Default: unset
##                              (checkout-only -- the installed copy would silently
##                              test the wrong tree once a change ships).
## Honored from the environment: DERIVATIVE_MAKER_DIR, DEVELOPER_META_FILES_DIR,
## DM_PACKAGING_HELPER_SCRIPT, HELPER_SCRIPTS_PATH, GENMKFILE_PATH.
## After sourcing: ${subject} holds the resolved path and the subject's functions +
## globals are defined in the caller (source is transitive). The caller does its
## own per-subject "predates" checks afterward.
##
## NOT a function: the final 'source "${subject}"' must run at the caller's top
## level so the subject's GLOBALS (not just its functions) land in the caller's
## scope. Pure sourced-only fragment: no strict-mode preamble and no was_executed
## guard -- the consuming test owns strict-mode and the EXIT trap.
## style-ok: no-strict -- sourced-only fragment

if [ -n "${DERIVATIVE_MAKER_DIR:-}" ]; then
   dm_checkout="${DERIVATIVE_MAKER_DIR}"
else
   dm_checkout="${HOME}/derivative-maker"
fi

dm_helper_rel='usr/bin/dm-packaging-helper-script'
dm_helper_candidates=()
[ -z "${DM_PACKAGING_HELPER_SCRIPT:-}" ] || dm_helper_candidates+=( "${DM_PACKAGING_HELPER_SCRIPT}" )
[ -z "${DEVELOPER_META_FILES_DIR:-}" ] || dm_helper_candidates+=( "${DEVELOPER_META_FILES_DIR}/${dm_helper_rel}" )
dm_helper_candidates+=( "${dm_checkout}/packages/kicksecure/developer-meta-files/${dm_helper_rel}" )
[ "${dm_helper_allow_installed:-}" = 'true' ] && dm_helper_candidates+=( "/${dm_helper_rel}" )

subject=""
for dm_helper_candidate in "${dm_helper_candidates[@]}"; do
   if [ -r "${dm_helper_candidate}" ]; then
      subject="${dm_helper_candidate}"
      break
   fi
done
if [ -z "${subject}" ]; then
   printf '%s\n' "FATAL: dm-packaging-helper-script CHECKOUT not found -- set DEVELOPER_META_FILES_DIR (or DM_PACKAGING_HELPER_SCRIPT) to a developer-meta-files checkout. The installed /usr copy is used only when the test opts in." >&2
   exit 1
fi

## Scrub inherited git location vars BEFORE sourcing: run from a git hook, an
## inherited GIT_DIR makes every 'git -C "${repo}"' operate on the hook's repo.
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_OBJECT_DIRECTORY \
   GIT_ALTERNATE_OBJECT_DIRECTORIES GIT_COMMON_DIR GIT_NAMESPACE

## Mirror the subject's own dep resolution: HELPER_SCRIPTS_PATH / GENMKFILE_PATH
## when set, else the superproject layout (${HOME}/derivative-maker when the subject
## is the installed /usr/bin copy, else five levels up from its own usr/bin).
dm_helper_subject_dir="$(cd -- "$(dirname -- "${subject}")" && pwd)"
if [ "${dm_helper_subject_dir}" = '/usr/bin' ]; then
   dm_helper_src_dir="${HOME}/derivative-maker"
else
   dm_helper_src_dir="$(cd -- "${dm_helper_subject_dir}/../../../../.." 2>/dev/null && pwd)" || dm_helper_src_dir=''
fi
dm_helper_hs_probe="${HELPER_SCRIPTS_PATH:-${dm_helper_src_dir}/packages/kicksecure/helper-scripts}/usr/libexec/helper-scripts/has.bsh"
dm_helper_gm_probe="${GENMKFILE_PATH:-${dm_helper_src_dir}/packages/kicksecure/genmkfile}/usr/share/genmkfile/make-helper-one.bsh"
if [ ! -r "${dm_helper_hs_probe}" ]; then
   printf '%s\n' "FATAL: cannot source '${subject}': its helper-scripts dependency ('${dm_helper_hs_probe}') is absent. Set HELPER_SCRIPTS_PATH to a helper-scripts checkout, or point DEVELOPER_META_FILES_DIR at a developer-meta-files checkout inside a full derivative-maker tree." >&2
   exit 1
fi
if [ ! -r "${dm_helper_gm_probe}" ]; then
   printf '%s\n' "FATAL: cannot source '${subject}': its genmkfile dependency ('${dm_helper_gm_probe}') is absent. Set GENMKFILE_PATH to a genmkfile checkout, or point DEVELOPER_META_FILES_DIR at a developer-meta-files checkout inside a full derivative-maker tree." >&2
   exit 1
fi

## Source the real script. The was_executed guard means sourcing defines its
## functions + globals without running main(); top-level strict mode is armed only
## on the executed path, so the consuming test's own options are unaffected.
# shellcheck disable=SC1090  # subject path resolved at runtime
source "${subject}"
