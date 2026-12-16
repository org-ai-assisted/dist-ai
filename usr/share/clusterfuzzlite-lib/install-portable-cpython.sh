#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Shared ClusterFuzzLite portable-CPython installer. RUN this from a package's
## .clusterfuzzlite/Dockerfile AFTER it clones org-ai-assisted/dist-ai to
## $SRC/dist-ai:
##   RUN bash "$SRC/dist-ai/usr/share/clusterfuzzlite-lib/install-portable-cpython.sh"
##
## WHY one shared installer: the OSS-Fuzz base-builder-python base ships Python
## 3.11, which cannot PARSE PEP 701 nested-quote f-strings (3.12+) -- its import
## analysis silently drops such modules and every harness fails at startup. It is
## also older than Debian Trixie's 3.13.5 that users actually run. Dropping in a
## pinned portable CPython 3.13.5 fixes both. This logic was per-package and
## copy-pasteable (version, sha, toolchain pins); a single PULLED source makes it
## impossible to drift and gives one place to bump.
##
## Installs to a VERSION-AGNOSTIC /opt/python so a future interpreter bump never
## touches any build.sh (they only ever prepend /opt/python/bin to PATH).

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

## The shared pins live beside this script; resolve the dir from our own path so
## the Dockerfile can invoke us by absolute path without passing anything.
script_dir="$(dirname -- "$(readlink -f -- "${BASH_SOURCE[0]}")")"
# shellcheck source=./portable-cpython.env
source "${script_dir}/portable-cpython.env"

tarball="$(mktemp)"
curl -fsSL -o "${tarball}" \
  "https://github.com/astral-sh/python-build-standalone/releases/download/${CFLITE_PY_RELEASE}/${CFLITE_PY_TARBALL}"
printf '%s\n' "${CFLITE_PY_SHA256}  ${tarball}" | sha256sum -c -
mkdir -p /opt/python
tar -xzf "${tarball}" --directory=/opt/python --strip-components=1
## style-ok: no-safe-rm -- runs in the OSS-Fuzz base-builder container, which has no safe-rm shadow (same context as smoke-run.bash)
rm -- "${tarball}"
## style-ok: allow-python-interpreter -- sanity-check that the freshly installed interpreter runs and is the expected version
/opt/python/bin/python3 --version

## Install the universal build toolchain INTO the portable interpreter so
## pyinstaller + its import analysis both run under 3.13.5 and the onefile bundles
## a 3.13.5 interpreter. (pip itself is the installer, not a bundled subject, so
## it is upgraded unpinned; the fuzzers never ship pip.)
/opt/python/bin/python3 -m pip install --quiet --upgrade pip
/opt/python/bin/python3 -m pip install --quiet \
  "pyinstaller==${CFLITE_PYINSTALLER}" \
  "atheris==${CFLITE_ATHERIS}" \
  "coverage==${CFLITE_COVERAGE}"
