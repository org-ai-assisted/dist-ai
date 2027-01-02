#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Functional test for the language list (dist_ai/language_files.py) as R-001
## applies it: a listed file may contain the letters of its language, and nothing
## else gets through, there or anywhere else.
##
## No root, no network: the remote URLs are only read from the git config.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

[ -n "${TMP:-}" ] || TMP=/tmp

## The fixtures must reach neither the caller's repo nor its git settings.
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_COMMON_DIR GIT_CONFIG_COUNT GIT_CONFIG_PARAMETERS
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null

## The gate of the same tree as this test file (usr/share/<suite>/ -> usr/bin/),
## in a checkout and when installed.
gate_test_dir="$(cd -- "$(dirname -- "$(readlink --canonicalize -- "$0")")" && pwd)"
GATE="${gate_test_dir}/../../bin/dist-ai-style"
if [ ! -x "${GATE}" ]; then
  printf '%s\n' "FATAL: no dist-ai-style to test" >&2
  exit 1
fi

test_dir="$(mktemp --directory -- "${TMP}/language-files.XXXXXX")"
test_cleanup_handler() {
  safe-rm --recursive --force -- "${test_dir}"
}
trap test_cleanup_handler EXIT

pass_count=0
fail_count=0

listed_url='git@github.com:org-ai-assisted/video-and-podcasts-scripts.git'
listed_path='episode/script.de.md'

## a, o, u umlaut in both cases, and sharp s, as UTF-8 bytes.
german=$'\303\244\303\266\303\274\303\204\303\226\303\234\303\237'

## expect WANT DESCRIPTION REMOTE_URL PATH CONTENT
## WANT is 'allowed' or 'refused'. REMOTE_URL may be empty: a repo with no remote.
## A refusal counts only when R-001 names PATH.
expect() {
  local want description url path content repo rc out got
  want="$1"
  description="$2"
  url="$3"
  path="$4"
  content="$5"
  repo="$(mktemp --directory -- "${test_dir}/repo.XXXXXX")"
  git -C "${repo}" init --quiet
  if [ -n "${url}" ]; then
    git -C "${repo}" remote add org-ai-assisted "${url}"
  fi
  mkdir --parents -- "$(dirname -- "${repo}/${path}")"
  printf '%s\n' 'Plain first line.' "${content}" > "${repo}/${path}"
  git -C "${repo}" add -- "${path}"
  rc=0
  out="$(cd -- "${repo}" && "${GATE}" --check --staged 2>&1)" || rc="$?"
  got='unexpected'
  if [ "${rc}" -eq 0 ]; then
    got='allowed'
  elif [ "${rc}" -eq 1 ] \
    && grep --quiet --fixed-strings "R-001 non-ASCII character(s): '${path}:2'" <<< "${out}"; then
    got='refused'
  fi
  if [ "${got}" = "${want}" ]; then
    pass_count=$(( pass_count + 1 ))
    printf '%s\n' "PASS: ${description}"
  else
    fail_count=$(( fail_count + 1 ))
    printf '%s\n' "FAIL: ${description} -- want ${want}, got ${got} (rc=${rc})" "${out}"
  fi
}

expect allowed 'German letters in a listed file' \
  "${listed_url}" "${listed_path}" "${german}"
expect allowed 'another German file, in a folder with a space' \
  "${listed_url}" 'episode 1/post.de.md' "${german}"
expect allowed 'an https remote URL' \
  'https://github.com/org-ai-assisted/video-and-podcasts-scripts' "${listed_path}" "${german}"
expect allowed 'an ssh:// remote URL' \
  'ssh://git@github.com/org-ai-assisted/video-and-podcasts-scripts.git' "${listed_path}" "${german}"

expect refused 'bidi control U+202E in a listed file' \
  "${listed_url}" "${listed_path}" "${german}"$'\342\200\256'
expect refused 'zero-width space U+200B in a listed file' \
  "${listed_url}" "${listed_path}" "${german}"$'\342\200\213'
expect refused 'no-break space U+00A0 in a listed file' \
  "${listed_url}" "${listed_path}" "${german}"$'\302\240'
expect refused 'German low quote U+201E in a listed file' \
  "${listed_url}" "${listed_path}" "${german}"$'\342\200\236'
expect refused 'en dash U+2013 in a listed file' \
  "${listed_url}" "${listed_path}" "${german}"$'\342\200\223'
expect refused 'Cyrillic look-alike U+0430 in a listed file' \
  "${listed_url}" "${listed_path}" "${german}"$'\320\260'
expect refused 'accented letter U+00E9 of another language in a listed file' \
  "${listed_url}" "${listed_path}" "${german}"$'\303\251'
expect refused 'umlaut as letter plus combining mark U+0308 in a listed file' \
  "${listed_url}" "${listed_path}" "${german}"$'a\314\210'
expect refused 'a stray Latin-1 byte in a listed file' \
  "${listed_url}" "${listed_path}" "${german}"$'\344'

expect refused 'another file of the listed repo' \
  "${listed_url}" 'episode/script.en.md' "${german}"
expect refused 'the listed file name at the top of the repo' \
  "${listed_url}" 'script.de.md' "${german}"
expect refused 'the listed file name two directories deep' \
  "${listed_url}" 'episode/draft/script.de.md' "${german}"
expect refused 'another repo of the same owner' \
  'git@github.com:org-ai-assisted/dist-ai.git' "${listed_path}" "${german}"
expect refused 'the same repo name of another owner' \
  'git@github.com:example/video-and-podcasts-scripts.git' "${listed_path}" "${german}"
expect refused 'the same repo path on another host' \
  'git@example.com:org-ai-assisted/video-and-podcasts-scripts.git' "${listed_path}" "${german}"
expect refused 'a repo with no remote' \
  '' "${listed_path}" "${german}"

printf '%s\n' "" "language files: ${pass_count} pass, ${fail_count} fail, 0 skip"
[ "${fail_count}" -eq 0 ]
