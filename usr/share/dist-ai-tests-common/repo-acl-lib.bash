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
## removed after the run. GRANT is a no-op when the repo path is empty (the installed-package
## path resolves to a world-readable /usr) OR does not exist (a stale *_REPO override:
## source-resolution falls back to the installed files, nothing to grant; and the readlink
## must not abort the caller under errexit). REVOKE must NOT no-op on a removed checkout:
## grant placed traverse ACLs on the ANCESTORS (/tmp, ...), so revoke canonicalizes with
## readlink --canonicalize-missing (resolves regardless of how much of the subtree was removed;
## plain -f FAILS on a missing non-leaf component) and removes u:user from every SURVIVING
## ancestor -- else those ACLs leak (residual access for a recycled uid). setfacl is assumed
## present (acl is base on Debian/Kicksecure);
## it fails loud if absent.
##
## ACL MODEL (why the simple add/remove is exact here): the user is a FRESH throwaway (no
## pre-existing ACL entry to preserve) and the ancestors are plain mode-bit dirs (no named
## group ACLs, hence no mask), so grant-adds-then-revoke-removes restores the prior state
## exactly. Do NOT reuse this on paths that may ALREADY carry named ACLs: `setfacl --modify`
## recalculates the mask, which can RAISE a restrictive mask and activate other group-class
## entries -- left raised after revoke (residual access). That case needs a getfacl /
## `setfacl --restore` snapshot, NOT this. `-n` (--no-mask) is NOT the fix: on a plain path
## it leaves the granted entry masked to ineffective (verified), breaking the grant itself.
## style-ok: no-strict -- sourced-only fragment

acl_grant_repo_access() {
  local user="$1" repo="$2" p
  [ -n "${repo}" ] || return 0
  [ -e "${repo}" ] || return 0   ## nonexistent (stale *_REPO): nothing to ACL; do not let readlink abort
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
  ## Do NOT bail when the checkout is gone: grant placed traverse ACLs on the ancestors,
  ## which must still be removed. --canonicalize-missing resolves REGARDLESS of how much of
  ## the subtree was removed (readlink -f FAILS when a non-leaf component is gone -> would
  ## leave ACLs on surviving higher ancestors). The loop below then removes u:user from every
  ## surviving ancestor; a --remove on an already-gone one is a harmless swallowed no-op.
  repo="$(readlink --canonicalize-missing -- "${repo}")" || return 0
  ## '/' guard = a genuine repo=/ misconfig. A repo LEAF swapped to a symlink -> / between
  ## grant and revoke ALSO resolves here and bails, stranding grant-time ancestor ACLs on
  ## /tmp/... (grok, verified). OUT of scope: not adversary-reachable -- the throwaway user
  ## holds rX on the subtree + traverse (x, never w) on ancestors, so it cannot replace the
  ## dev-owned leaf nor write its parent; the harness only REMOVES the workdir (the handled
  ## case), never swaps it for a symlink. Recovering the original ancestors after such a swap
  ## would need grant to persist the canonical path -- unwarranted for an input no test produces.
  [ "${repo}" = / ] && return 0
  setfacl --recursive --remove "u:${user}" -- "${repo}" 2>/dev/null || true
  p="${repo}"
  while [ "${p}" != '/' ]; do
    p="$(dirname -- "${p}")"
    setfacl --remove "u:${user}" -- "${p}" 2>/dev/null || true
  done
}
