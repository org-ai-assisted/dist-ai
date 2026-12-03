#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Shared by the libvirt-dist suites whose qemu:///session lanes re-exec as a
## throwaway unprivileged user: that user must READ the scripts + XML the test
## points at via *_REPO. A dev/CI checkout usually sits under a hardened-umask
## home (dirs 0770, no other-access), so the throwaway user cannot traverse into
## it by default -- the exact failure a bare runuser hits. Grant the user explicit
## rX on the repo subtree plus traverse (x) on each ancestor up to '/', via ACL --
## NOT chmod or a copy: the REAL scripts still run in place, and the grants are
## removed after the run. A no-op when the repo path is empty (the installed-package
## path resolves to a world-readable /usr). setfacl is assumed present (the acl
## package is base on Debian/Kicksecure); it fails loud if absent.
## style-ok: no-strict -- sourced-only fragment

acl_grant_repo_access() {
  local user="$1" repo="$2" p
  [ -n "${repo}" ] || return 0
  repo="$(readlink --canonicalize -- "${repo}")"
  ## Never ACL the whole filesystem: a misconfigured repo canonicalizing to / would
  ## recursively setfacl all of /. Absurd input, catastrophic blast radius, one-line guard.
  [ "${repo}" = / ] && return 0
  setfacl --recursive --modify "u:${user}:rX" -- "${repo}"
  p="${repo}"
  while [ "${p}" != '/' ]; do
    p="$(dirname -- "${p}")"
    setfacl --modify "u:${user}:x" -- "${p}"
  done
}

acl_revoke_repo_access() {
  local user="$1" repo="$2" p
  [ -n "${repo}" ] || return 0
  repo="$(readlink --canonicalize -- "${repo}")"
  [ "${repo}" = / ] && return 0
  setfacl --recursive --remove "u:${user}" -- "${repo}" 2>/dev/null || true
  p="${repo}"
  while [ "${p}" != '/' ]; do
    p="$(dirname -- "${p}")"
    setfacl --remove "u:${user}" -- "${p}" 2>/dev/null || true
  done
}
