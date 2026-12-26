#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Regression: usability-misc's /etc/zsh/zshrc_prompt must render a git branch
## name and dist_prompt literally. Text substituted into PS1 is prompt-expanded
## by PS1, so any earlier expansion undoes the '%' escaping and a crafted branch
## name injects colors or the current path into the prompt.
## https://github.com/Kicksecure/usability-misc/issues/26
##
## SUBJECT: the real zshrc_prompt, sourced by a real zsh inside a real git
## repository; the assertions are on the fully expanded PS1.
##
## The truncation cases also reject escaping twice ('%%%%') as a fix: truncation
## can then cut an escaped pair in half and leave a live '%.'.
##
## Exit: 0 pass | 1 fail. A missing subject is FATAL, never a skip.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

test_dir="$(dirname -- "$(readlink --canonicalize -- "${BASH_SOURCE[0]}")")"
# shellcheck source=../dist-ai-tests-common/harness.bash
source "${test_dir}/../dist-ai-tests-common/harness.bash"

repo="${USABILITY_MISC_REPO:-}"
if [ -z "${repo}" ]; then
  repo="${HOME}/derivative-maker/packages/kicksecure/usability-misc"
fi
subject="$(readlink --canonicalize-missing -- "${repo}/etc/zsh/zshrc_prompt")"
if [ ! -r "${subject}" ]; then
  printf '%s\n' "FATAL: not readable: '${subject}'" >&2
  printf '%s\n' "set USABILITY_MISC_REPO to a usability-misc checkout." >&2
  exit 1
fi

## An inherited GIT_DIR (as set by a git hook) overrides 'git -C' and would
## redirect the HEAD rewrites below to the caller's repository.
git_env_names="$(git rev-parse --local-env-vars)"
readarray -t git_env_vars <<< "${git_env_names}"
unset -v "${git_env_vars[@]}"

## Absolute, since zsh runs from another directory.
work="$(mktemp --directory)"
work="$(readlink --canonicalize -- "${work}")"
# shellcheck disable=SC2317  # reached only via the EXIT trap
cleanup() {
  safe-rm --recursive --force -- "${work}"
}
trap cleanup EXIT

## The 'dev' marker selects the developer prompt, the one showing the branch.
mkdir -- "${work}/zsh" "${work}/repo"
touch -- "${work}/zsh/dev"
git init --quiet -- "${work}/repo"

## Print the expanded PS1 for branch $1 and dist_prompt $2.
render_prompt() {
  git -C "${work}/repo" symbolic-ref HEAD "refs/heads/${1}"
  # shellcheck disable=SC2016  # expanded by zsh, not by bash
  env --chdir="${work}/repo" TERM=xterm-256color zsh -f -c '
    setopt promptsubst
    zsh_custom_dir="$1"
    dist_prompt="$2"
    source "$3"
    print -rn -- "${(%%)PS1}"
  ' zsh "${work}/zsh" "${2}" "${subject}"
}

## check_contains DESCRIPTION EXPECTED RENDERED
check_contains() {
  if [[ "${3}" == *"${2}"* ]]; then
    pass "${1}"
    return 0
  fi
  fail "${1}"
  printf '%s\n' "      expected: ${2@Q}" "      rendered: ${3@Q}" >&2
}

## check_text DESCRIPTION TEXT EXPECTED -- as branch name and as dist_prompt.
check_text() {
  local rendered
  rendered="$(render_prompt "${2}" "")"
  check_contains "branch: ${1}" "("$'\e[38;5;31m'"${3}"$'\e[00m'")" "${rendered}"
  rendered="$(render_prompt "main" "${2}")"
  check_contains "dist_prompt: ${1}" $'\e[00;35m'"${3}"$'\e[00m'" " "${rendered}"
}

check_text "plain name" "feature/x" "feature/x"
check_text "long name truncated to 20 columns" \
  "abcdefghijklmnopqrstuvwxyz" "abcdefghijklmnopq..."
check_text "color and path escapes stay literal" "x%F{red}%d" "x%F{red}%d"
# shellcheck disable=SC2016  # the literal text is the test input
check_text "command substitution stays literal" 'x$(id)' 'x$(id)'
check_text "run of percent signs keeps its length" "%%%%%%%%%%%%" "%%%%%%%%%%%%"
check_text "percent sign directly before the truncation mark" \
  "aaaaaaaaaaaaaaaa%dbbbbbbbbbbb" "aaaaaaaaaaaaaaaa%..."
check_text "truncated run of percent signs" \
  "%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%" "%%%%%%%%%%%%%%%%%..."

harness_summary
exit "$(harness_rc)"
