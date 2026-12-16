#!/bin/bash
## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Read a section of .github/dm-consumer.yml in the calling
## consumer repo and emit key=value lines to $GITHUB_OUTPUT for
## the reusable workflow to consume in subsequent steps.
##
## Usage:
##   dm-consumer-load.sh <section> <required-csv> <optional-csv>
##
## Required keys hard-fail on missing section, missing key,
## or empty value. Optional keys treat missing as empty (which
## downstream `if:` conditions interpret as "use the reusable's
## built-in default behavior"). Both reject embedded
## newlines / carriage returns ($GITHUB_OUTPUT format-injection
## mitigation).
##
## Hyphenated yml keys ('apt-packages') become underscored
## $GITHUB_OUTPUT names ('apt_packages'). GitHub Actions
## expression syntax parses `outputs.foo-bar` as subtraction;
## underscored names let downstream `if:` clauses use plain dot
## syntax (`steps.cfg.outputs.foo_bar`).
##
## Soft-skip when there are zero required keys AND the file or
## section is absent. This is the "universal-with-optional-
## overrides" case (e.g. consumer-codeql-python.yml where
## `codeql-python.prepare-command` is optional and most
## consumers omit it).
##
## Assumes yq is on PATH. The kislyuk python-yq syntax is used
## (`-r` for raw output, `// ""` for default). The reusable's
## prior step is expected to have apt-installed yq.

set -o errexit
set -o errtrace
set -o nounset
set -o pipefail
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

if [ "$#" -ne 3 ]; then
   printf '%s\n' \
      "usage: dm-consumer-load.sh <section> <required-csv> <optional-csv>" >&2
   exit 64
fi

section="$1"
required_csv="$2"
optional_csv="$3"

cfg_file=".github/dm-consumer.yml"

## Resolve a yq that evaluates the kislyuk/jq filter syntax used below
## ('.[env.X]'). On a GitHub bare ubuntu-24.04 runner the Go mikefarah yq at
## /usr/local/bin SHADOWS the apt-installed kislyuk yq on PATH and does NOT grok
## that filter -- it would silently emit nothing and drop every consumer apt dep.
## POSITIVELY probe each yq on PATH (type -aP, all matches) plus an explicit
## /usr/bin/yq by running the real filter shape against trivial input; the first
## that returns the expected value is compatible (regex-immune to version-string
## games, and validates jq/env support rather than merely not-mikefarah). Fail
## loud if none is. In the debian:trixie-slim container lane bare 'yq' is already
## the kislyuk one, so the first candidate wins.
resolve_yq() {
   local -a cands=()
   local cand probe
   while IFS= read -r cand; do
      [ -n "${cand}" ] && cands+=( "${cand}" )
   done < <(type -aP yq 2>/dev/null)
   cands+=( /usr/bin/yq )
   for cand in "${cands[@]}"; do
      [ -x "${cand}" ] || continue
      ## '.[env.DM_YQ_PROBE]' indexes the input by the env var's value; kislyuk/jq
      ## returns "hit", the Go mikefarah yq errors on env.X (-> skipped).
      probe="$(printf '%s\n' 'probe-key: hit' \
         | DM_YQ_PROBE=probe-key "${cand}" -r '.[env.DM_YQ_PROBE] // "miss"' 2>/dev/null)" || continue
      if [ "${probe}" = 'hit' ]; then
         printf '%s' "${cand}"
         return 0
      fi
   done
   printf '%s\n' "error: kislyuk python-yq required: no yq on PATH evaluates the jq/env filter (the mikefarah Go yq does not). apt-install yq." >&2
   return 1
}

emit_empty_for() {
   local keys_csv="$1"
   local key out_name
   local -a keys
   if [ -z "${keys_csv}" ]; then
      return 0
   fi
   IFS=',' read -ra keys <<< "${keys_csv}"
   for key in "${keys[@]}"; do
      out_name="${key//-/_}"
      # shellcheck disable=SC2154  # GITHUB_OUTPUT: set by GitHub Actions
      printf '%s\n' "${out_name}=" >> "${GITHUB_OUTPUT}"
   done
}

read_key() {
   local key="$1" mode="$2"
   local value out_name
   ## Bind section/key as ENV vars referenced via jq's env(...) rather than
   ## interpolating them into the filter: a crafted section/key would otherwise
   ## inject jq (e.g. `x" | env.SOME_SECRET #`) and exfiltrate a secret from the
   ## environment into $GITHUB_OUTPUT. Every arg is data, never query text.
   value="$(DM_SECTION="${section}" DM_KEY="${key}" \
      "${yq_bin}" -r '.[env.DM_SECTION][env.DM_KEY] // ""' "${cfg_file}")"
   if [ "${value}" = 'null' ]; then
      value=''
   fi
   if [ "${mode}" = 'required' ] && [ -z "${value}" ]; then
      printf '%s\n' "error: ${cfg_file} missing ${section}.${key}" >&2
      exit 1
   fi
   case "${value}" in
      *$'\n'*|*$'\r'*)
         printf '%s\n' "error: ${section}.${key} contains newline; not allowed" >&2
         exit 1
         ;;
   esac
   out_name="${key//-/_}"
   printf '%s\n' "${out_name}=${value}" >> "${GITHUB_OUTPUT}"
}

## Soft-skip if file or section absent AND no required keys.
if [ ! -f "${cfg_file}" ]; then
   if [ -n "${required_csv}" ]; then
      printf '%s\n' \
         "error: ${cfg_file} not found; section '${section}' requires: ${required_csv}" >&2
      exit 1
   fi
   emit_empty_for "${optional_csv}"
   exit 0
fi

## Resolve yq only now that there is a config to parse: the no-config soft-skip
## above needs no yq, so resolving at top level would wrongly hard-fail a bare
## runner (only the Go yq present) that legitimately has no dm-consumer.yml.
yq_bin="$(resolve_yq)"

section_value="$(DM_SECTION="${section}" "${yq_bin}" -r '.[env.DM_SECTION] // ""' "${cfg_file}")"
if [ -z "${section_value}" ] || [ "${section_value}" = 'null' ]; then
   if [ -n "${required_csv}" ]; then
      printf '%s\n' \
         "error: ${cfg_file} missing section '${section}' (required: ${required_csv})" >&2
      exit 1
   fi
   emit_empty_for "${optional_csv}"
   exit 0
fi

if [ -n "${required_csv}" ]; then
   declare -a required_keys
   IFS=',' read -ra required_keys <<< "${required_csv}"
   for k in "${required_keys[@]}"; do
      read_key "${k}" 'required'
   done
fi

if [ -n "${optional_csv}" ]; then
   declare -a optional_keys
   IFS=',' read -ra optional_keys <<< "${optional_csv}"
   for k in "${optional_keys[@]}"; do
      read_key "${k}" 'optional'
   done
fi
