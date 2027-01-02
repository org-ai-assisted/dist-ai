## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""The hardcoded list of files that may contain the letters of a language other
than English. Default deny: every other file stays ASCII-only.

SINGLE source for every local non-ASCII gate:
  R-001 (dist_ai.rules.text)
  the global pre-commit Unicode gate (private-ai-config claude/git-hooks/pre-commit)

A listed file may contain the letters of its language and nothing else. Invisible
and bidi characters, typographic quotes and dashes, and letters of other scripts
stay refused there. File names and commit messages are never covered.

check-ref-commits-for-unicode does not read this list."""

import fnmatch
import os
import re
import subprocess

from dist_ai import gitdiff

## Precomposed letters only: a base letter plus a combining mark stays refused.
LETTERS = {
    "German": "\u00e4\u00f6\u00fc\u00c4\u00d6\u00dc\u00df",
}

## (repo as host/owner/name, path pattern, language). '*' matches within one path
## component, so '*/x' is exactly one directory deep.
LANGUAGE_FILES = (
    ("github.com/org-ai-assisted/video-and-podcasts-scripts",
     "*/*.de.md", "German"),
)

## Any ASCII letter would do: the masked text is only scanned, never written.
PLACEHOLDER = "x"

## host, owner/name out of 'https://host/owner/name.git', 'ssh://git@host/...' and
## 'git@host:owner/name.git'.
REMOTE_URL_RE = re.compile(
    r"^(?:[a-z][a-z0-9+.-]*://)?(?:[^/@]*@)?([^/:@]+)(?::[0-9]+)?[:/]"
    r"([^/:]+/[^/:]+?)(?:\.git)?/?$", re.IGNORECASE)


def _remote_repos(top):
    """Lower-cased {'host/owner/name'} of the remotes of the work tree TOP. The URL
    identifies a repo; its directory and the remote's name are local choices."""
    ## Git exports these to hooks, and they would override '-C'.
    env = {key: value for key, value in os.environ.items()
           if key not in ("GIT_DIR", "GIT_WORK_TREE")}
    out = subprocess.run(
        ["git", "-C", top, "remote", "--verbose"],
        capture_output=True, env=env)
    if out.returncode != 0:
        return set()
    repos = set()
    for line in os.fsdecode(out.stdout).splitlines():
        fields = line.split()
        match = REMOTE_URL_RE.match(fields[1]) if len(fields) > 1 else None
        if match:
            repos.add("/".join(match.groups()).lower())
    return repos


def _path_matches(relpath, pattern):
    path_parts = relpath.split("/")
    pattern_parts = pattern.split("/")
    return (len(path_parts) == len(pattern_parts)
            and all(map(fnmatch.fnmatchcase, path_parts, pattern_parts)))


def mask(text, abspath):
    """TEXT with the letters that the list allows in the file ABSPATH replaced by an
    ASCII placeholder, so a caller scans the result with its normal check. Text of
    an unlisted file comes back unchanged. Characters map one to one: line numbers
    stay valid.

    The path and the remotes are read from the work tree, also for staged content. A
    work tree swapped for a symlink after staging, or a contrived remote URL, is out
    of scope (threat-model skill, Layer 1): the list guards against accidents, and it
    can only ever let the letters above through."""
    directory = os.path.realpath(os.path.dirname(abspath))
    top = gitdiff.repo_toplevel(directory)
    if top is None:
        return text
    relpath = os.path.relpath(
        os.path.join(directory, os.path.basename(abspath)),
        os.path.realpath(top))
    entries = [(repo, language) for repo, pattern, language in LANGUAGE_FILES
               if _path_matches(relpath, pattern)]
    if not entries:
        return text
    repos = _remote_repos(top)
    for repo, language in entries:
        if repo in repos:
            text = text.translate(
                {ord(letter): PLACEHOLDER for letter in LETTERS[language]})
    return text
