#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## git-ssh-signing.bash: isolate git from the caller's config and give it a
## throwaway ssh signing key, so a test can create commits and tags that
## 'git verify-commit' / 'git verify-tag' really accept, without OpenPGP.
##
## Sourced-only fragment: no strict-mode preamble, no was_executed guard.
## style-ok: no-strict -- sourced-only fragment

## Args: <existing directory for key and config>
git_ssh_signing_setup() {
  local dir="$1"

  ssh-keygen -q -t ed25519 -N '' -C 'test@example.com' -f "${dir}/signing_key"
  printf '%s\n' "test@example.com $(cat -- "${dir}/signing_key.pub")" > "${dir}/allowed_signers"

  unset GIT_CONFIG GIT_CONFIG_PARAMETERS GIT_CONFIG_COUNT GIT_NO_REPLACE_OBJECTS
  export GIT_CONFIG_GLOBAL="${dir}/gitconfig" GIT_CONFIG_SYSTEM=/dev/null
  export GIT_AUTHOR_NAME='Test' GIT_AUTHOR_EMAIL='test@example.com'
  export GIT_COMMITTER_NAME='Test' GIT_COMMITTER_EMAIL='test@example.com'
  git config --global gpg.format ssh
  git config --global gpg.ssh.allowedSignersFile "${dir}/allowed_signers"
  git config --global user.signingKey "${dir}/signing_key"
}
