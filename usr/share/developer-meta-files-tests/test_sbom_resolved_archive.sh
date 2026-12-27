#!/bin/bash

## SPDX-FileCopyrightText: ENCRYPTED SUPPORT LLC <adrelanos@kicksecure.com>
## SPDX-License-Identifier: AGPL-3.0-or-later

## AI-Assisted

## Behavioural test for developer-meta-files' dm-sbom-archive (the resolved per-.deb
## CycloneDX SBOM archive, tier B of the two-tier SBOM). Sources the real library and
## drives the real functions against a HERMETIC fixture reprepro index -- a hand-written
## dists/<cn>/<comp>/binary-<arch>/Packages with one package stanza (name, version, arch,
## content hashes, Filename, Size) plus a minimal Release. No build, no real repo, no net.
##
## Each assertion guards a contract of sbom_archive_one / sbom_archive_commit:
##   - RESOLVED: the binary component carries the index's content hashes (the whole point;
##     an unresolved, hash-less SBOM must FAIL loud, not archive silently).
##   - REPRODUCIBLE: two runs are byte-identical (deterministic serial + timestamp).
##   - serial = UUID5 of the package identity (not debsbom's random default).
##   - timestamp = the SOURCE_DATE_EPOCH passed in (not wall-clock).
##   - the binary->source edge is present (source component emitted, no closure expansion).
##   - the resolution GUARD rejects a name/version mismatch (returns non-zero).
##   - sbom_archive_commit makes a local commit and is a no-op on an unchanged archive.
##
## debsbom + jq + uuidgen + git are REAL requirements; a missing one is an ENVIRONMENT bug
## (FATAL exit 1), never a skip. Exit: 0 pass | 1 fail.
## style-ok: no-has

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

## GIT_DIR and friends override 'git -C'; a caller with them set (a hook, submodule
## foreach) would make the library's git ops touch the CALLER's repo. Scrub them.
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE

## Isolate git config so the fixture commit cannot pick up the operator's global
## core.hooksPath (the style gate) -- the test exercises the library, not the host hooks.
## /dev/null, not a mktemp file: nothing writes the global config here (sbom_archive_commit
## sets identity with 'git -c user.name/email'), so there is no temp file to leak if the
## script exits before the cleanup trap is armed.
export GIT_CONFIG_GLOBAL=/dev/null
export GIT_CONFIG_SYSTEM=/dev/null

if [ -n "${DERIVATIVE_MAKER_DIR:-}" ]; then
   dm_checkout="${DERIVATIVE_MAKER_DIR}"
else
   dm_checkout="${HOME}/derivative-maker"
fi

test_dir="$(dirname -- "$(readlink --canonicalize -- "${BASH_SOURCE[0]}")")"

rel='usr/bin/dm-sbom-archive'
candidates=()
[ -z "${SBOM_ARCHIVE_BSH:-}" ] || candidates+=( "${SBOM_ARCHIVE_BSH}" )
[ -z "${DEVELOPER_META_FILES_DIR:-}" ] || candidates+=( "${DEVELOPER_META_FILES_DIR}/${rel}" )
candidates+=( "${dm_checkout}/packages/kicksecure/developer-meta-files/${rel}" )
candidates+=( "/${rel}" )
subject=""
for candidate in "${candidates[@]}"; do
   if [ -r "${candidate}" ]; then
      subject="${candidate}"
      break
   fi
done
if [ -z "${subject}" ]; then
   printf '%s\n' "FATAL: dm-sbom-archive not found (set SBOM_ARCHIVE_BSH)." >&2
   exit 1
fi
## Absolute path: the standalone-exec assertions invoke it from inside a cd'd subshell, where
## a relative SBOM_ARCHIVE_BSH would resolve against the wrong directory.
subject="$(readlink --canonicalize -- "${subject}")"
for tool in debsbom jq uuidgen git safe-rm dpkg; do
   if ! command -v "${tool}" >/dev/null; then
      printf '%s\n' "FATAL: '${tool}' missing; a hard requirement of the test." >&2
      exit 1
   fi
done

# shellcheck disable=SC1090 # path resolved at runtime
source "${subject}"

workdir="$(mktemp --directory)"
cleanup() {
   safe-rm --recursive --force -- "${workdir}"
}
trap cleanup EXIT

## --- hermetic fixture reprepro index -----------------------------------------------
codename='local'
component='main'
arch='amd64'
pkg='sbomfixture'
version='2.0-1'
## A fixed PAST epoch: a wall-clock timestamp would miss it by years.
source_date_epoch='1700000000'

repo="${workdir}/repo"
binary_dir="${repo}/dists/${codename}/${component}/binary-${arch}"
mkdir --parents -- "${binary_dir}"

## Two stanzas: an arch-specific package and an 'Architecture: all' package WITH an epoch
## (the common shape for our packages), so the test also covers the all-arch resolution
## path and the epoch-stripped-filename convention.
allpkg='sbomfixture-all'
allversion='3:1.5-2'
allsha256='4444444444444444444444444444444444444444444444444444444444444444'
cat > "${binary_dir}/Packages" <<EOF
Package: ${pkg}
Version: ${version}
Architecture: ${arch}
Maintainer: Test <test@example.com>
Installed-Size: 10
Filename: pool/${component}/s/${pkg}/${pkg}_${version}_${arch}.deb
Size: 1234
SHA256: 1111111111111111111111111111111111111111111111111111111111111111
SHA1: 2222222222222222222222222222222222222222
MD5sum: 33333333333333333333333333333333
Description: hermetic SBOM fixture
 One package stanza for the resolved-SBOM test.

Package: ${allpkg}
Version: ${allversion}
Architecture: all
Maintainer: Test <test@example.com>
Installed-Size: 10
Filename: pool/${component}/s/${allpkg}/${allpkg}_1.5-2_all.deb
Size: 4321
SHA256: ${allsha256}
SHA1: 5555555555555555555555555555555555555555
MD5sum: 66666666666666666666666666666666
Description: hermetic SBOM fixture (arch all, epoch)
 Arch-all package with an epoch, for the all-arch + epoch-filename path.
EOF

## A third source 'runpkg' producing TWO binaries at ONE shared version (runbin amd64 +
## rundata all), each carrying a Source: field (name != source) -- the shape sbom_archive_run
## iterates from a single debian/control + changelog. Exercises the multi-binary orchestration
## and the explicit-Source edge (the stanzas above omit Source, so source == name there).
cat >> "${binary_dir}/Packages" <<EOF

Package: runbin
Source: runpkg
Version: 1.0-1
Architecture: ${arch}
Maintainer: Test <test@example.com>
Installed-Size: 10
Filename: pool/${component}/r/runpkg/runbin_1.0-1_${arch}.deb
Size: 2000
SHA256: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
SHA1: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
MD5sum: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
Description: run-test arch-dependent binary
 Body.

Package: rundata
Source: runpkg
Version: 1.0-1
Architecture: all
Maintainer: Test <test@example.com>
Installed-Size: 10
Filename: pool/${component}/r/runpkg/rundata_1.0-1_all.deb
Size: 2001
SHA256: dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd
SHA1: dddddddddddddddddddddddddddddddddddddddd
MD5sum: dddddddddddddddddddddddddddddddd
Description: run-test arch-all binary
 Body.
EOF

cat > "${repo}/dists/${codename}/Release" <<EOF
Origin: test
Label: test
Codename: ${codename}
Components: ${component}
Architectures: ${arch}
Description: hermetic fixture repository
EOF

## Source package tree sbom_archive_run reads: control (two binaries) + a changelog whose
## date is exactly source_date_epoch (1700000000 = Tue, 14 Nov 2023 22:13:20 +0000).
pkgdir="${workdir}/runpkg"
mkdir --parents -- "${pkgdir}/debian"
cat > "${pkgdir}/debian/control" <<EOF
Source: runpkg
Section: misc
Priority: optional
Maintainer: Test <test@example.com>
Standards-Version: 4.7.2

Package: runbin
Architecture: any
Description: run-test arch-dependent binary
 Body.

Package: rundata
Architecture: all
Description: run-test arch-all binary
 Body.
EOF
cat > "${pkgdir}/debian/changelog" <<EOF
runpkg (1.0-1) unstable; urgency=medium

  * Test.

 -- Test <test@example.com>  Tue, 14 Nov 2023 22:13:20 +0000
EOF

## --- drive the real library --------------------------------------------------------
archive_dir="${workdir}/archive"

out="$(sbom_archive_one \
   "${repo}" "${codename}" "${pkg}" "${version}" "${arch}" "${arch}" \
   "${source_date_epoch}" "${archive_dir}")"

cp -- "${out}" "${workdir}/run1.json"

## Second run must be byte-identical.
sbom_archive_one \
   "${repo}" "${codename}" "${pkg}" "${version}" "${arch}" "${arch}" \
   "${source_date_epoch}" "${archive_dir}" >/dev/null
cp -- "${out}" "${workdir}/run2.json"

## Expected serial is a LITERAL (UUID5 of 'deb/sbomfixture/2.0-1/amd64'), computed
## independently of the function under test so the identity check is not circular; the
## function itself is checked against the same literal below. expected_sha256 is the
## fixture stanza's SHA256, so the resolution check proves the RIGHT hash was read.
expected_serial='dd221d17-777f-573c-8d0a-ec5533a18f48'
expected_sha256='1111111111111111111111111111111111111111111111111111111111111111'

## All JSON-semantic assertions live in the standalone helper (no inline 'python3 -c'),
## run directly via its shebang. Not exec'd: the EXIT trap must still fire.
"${test_dir}/sbom_resolved_archive_assert.py" \
   "${workdir}/run1.json" "${workdir}/run2.json" \
   "${expected_serial}" "${source_date_epoch}" "${pkg}" "${version}" "${arch}" \
   "${expected_sha256}"

pass_count=0
fail_count=0
pass() {
   pass_count=$(( pass_count + 1 ))
   printf '%s\n' "PASS: $*"
}
fail() {
   fail_count=$(( fail_count + 1 ))
   printf '%s\n' "FAIL: $*" >&2
}

## sbom_archive_serial is tested against the SAME literal expected_serial the assertions
## above used, so neither side depends on the other (no circularity).
if [ "$(sbom_archive_serial "${pkg}" "${version}" "${arch}")" = "${expected_serial}" ]; then
   pass "sbom_archive_serial produces the expected deterministic UUID5"
else
   fail "sbom_archive_serial did not produce the expected UUID5 ${expected_serial}"
fi

## Resolution GUARD: a version that is not in the index must FAIL loud (non-zero) AND must
## leave NO file behind (else a later 'git add --all' would commit it). A SEPARATE empty
## archive dir, so 'nothing was created' is checked as an EMPTY dir -- not just the absence
## of one known filename, which would miss any stray file under a different name.
guard_dir="${workdir}/guard"
if sbom_archive_one \
      "${repo}" "${codename}" "${pkg}" "9.9-9" "${arch}" "${arch}" \
      "${source_date_epoch}" "${guard_dir}" >/dev/null 2>&1; then
   fail "guard: an unresolved package (wrong version) was archived instead of failing"
else
   pass "guard rejects an unresolved package (no hashes -> non-zero)"
fi
if [ -n "$(ls -A -- "${guard_dir}" 2>/dev/null)" ]; then
   fail "guard left a file behind (would be committed later)"
else
   pass "guard discarded the unresolved SBOM (archive dir empty)"
fi

## Commit: a local commit is made and the SBOM is in the HEAD tree (committed, not merely
## staged -- 'cat-file -e HEAD:<path>' reads the commit, whereas 'ls-files' reads the index).
DEBFULLNAME='Test' DEBEMAIL='test@example.com' \
   sbom_archive_commit "${archive_dir}" "sbom: fixture ${version}"
if git -C "${archive_dir}" cat-file -e "HEAD:$(basename -- "${out}")" 2>/dev/null; then
   pass "sbom_archive_commit created a local commit tracking the SBOM"
else
   fail "sbom_archive_commit did not commit the SBOM"
fi

## No-op on an unchanged archive (idempotent).
commit_before="$(git -C "${archive_dir}" rev-parse HEAD)"
DEBFULLNAME='Test' DEBEMAIL='test@example.com' \
   sbom_archive_commit "${archive_dir}" "sbom: fixture ${version} again"
commit_after="$(git -C "${archive_dir}" rev-parse HEAD)"
if [ "${commit_before}" = "${commit_after}" ]; then
   pass "sbom_archive_commit is a no-op when nothing changed"
else
   fail "sbom_archive_commit made an empty commit"
fi

## Arch-all + epoch: resolves (hashes), and the filename strips the epoch (.deb convention)
## while the component keeps the full epoched version.
all_out="$(sbom_archive_one \
   "${repo}" "${codename}" "${allpkg}" "${allversion}" all "${arch}" \
   "${source_date_epoch}" "${archive_dir}")"
if [ "$(basename -- "${all_out}")" = "${allpkg}_1.5-2_all.cdx.json" ]; then
   pass "arch-all SBOM filename strips the epoch (.deb convention)"
else
   fail "arch-all filename not epoch-stripped: $(basename -- "${all_out}")"
fi
if jq --exit-status \
      --arg n "${allpkg}" --arg v "${allversion}" --arg h "${allsha256}" \
      '[.components[]?
        | select(.name == $n and .version == $v
                 and ((.purl // "") | test("[?&]arch=all(&|$)"))
                 and ((.hashes // []) | any(.alg == "SHA-256" and .content == $h)))] | length > 0' \
      "${all_out}" >/dev/null; then
   pass "arch-all package resolved with the index SHA-256 (name, arch=all, epoched version)"
else
   fail "arch-all package did not resolve with the fixture SHA-256"
fi

## Codename detection: the single codename under dists/ (no literal '*' glob leak).
if [ "$(sbom_archive_codename "${repo}")" = "${codename}" ]; then
   pass "sbom_archive_codename returns the single repo codename"
else
   fail "sbom_archive_codename did not return '${codename}'"
fi

## Presence check (arch-aware): a built package is present for its own arch; an unbuilt one
## (wrong version, OR right name/version but an arch not built) is absent, so the wrapper can
## skip it instead of failing the whole packaging batch.
if sbom_archive_present "${repo}" "${codename}" "${pkg}" "${version}" "${arch}"; then
   pass "sbom_archive_present finds a package that is in the index"
else
   fail "sbom_archive_present missed a package that is in the index"
fi
if sbom_archive_present "${repo}" "${codename}" "${pkg}" "9.9-9" "${arch}"; then
   fail "sbom_archive_present reported an absent version as present"
else
   pass "sbom_archive_present reports an absent version as absent"
fi
if sbom_archive_present "${repo}" "${codename}" "${pkg}" "${version}" arm64; then
   fail "sbom_archive_present matched an arch the package was not built for"
else
   pass "sbom_archive_present rejects a wrong arch (same name+version)"
fi

## if_present: archive when the arch is in the index, INFO-skip (no file, rc 0) when not.
present_dir="${workdir}/ifpresent"
sbom_archive_if_present \
   "${repo}" "${codename}" "${pkg}" "${version}" "${arch}" "${arch}" \
   "${source_date_epoch}" "${present_dir}"
if [ -f "${present_dir}/${pkg}_${version}_${arch}.cdx.json" ]; then
   pass "sbom_archive_if_present archives a package present for its arch"
else
   fail "sbom_archive_if_present did not archive a present package"
fi
## Absent-arch negative case in a SEPARATE empty dir, so 'no SBOM created' is an empty dir,
## not just the absence of one known filename.
absent_dir="${workdir}/ifpresent-absent"
if sbom_archive_if_present \
      "${repo}" "${codename}" "${pkg}" "${version}" arm64 arm64 \
      "${source_date_epoch}" "${absent_dir}" \
      && [ -z "$(ls -A -- "${absent_dir}" 2>/dev/null)" ]; then
   pass "sbom_archive_if_present skips (rc 0, no file) an arch not in the index"
else
   fail "sbom_archive_if_present did not cleanly skip an absent arch"
fi

## sbom_archive_run: the whole orchestration from a source tree. Two binaries at one version
## -- runbin (any -> built arch) + rundata (all) -- both archived and committed in one pass.
run_archive_dir="${workdir}/run-archive"
(
   cd -- "${pkgdir}"
   make_cross_build_platform_list="${arch}" DEBFULLNAME='Test' DEBEMAIL='test@example.com' \
      sbom_archive_run "${repo}" "${run_archive_dir}"
)
if [ -f "${run_archive_dir}/runbin_1.0-1_${arch}.cdx.json" ] \
      && [ -f "${run_archive_dir}/rundata_1.0-1_all.cdx.json" ]; then
   pass "sbom_archive_run archives every declared binary (arch-dep + all)"
else
   fail "sbom_archive_run did not archive both binaries"
fi
## Explicit-Source edge: the binary's source component is 'runpkg' (Source: field, not its
## own name) AND a dependency edge runs from the binary's bom-ref to the source's bom-ref.
if jq --exit-status '
      (first(.components[] | select(.name == "runbin") | .["bom-ref"])) as $bin
      | (first(.components[] | select((.purl // "") | test("[?&]arch=source(&|$)")))) as $src
      | ($src.name == "runpkg")
        and ([.dependencies[]?
              | select(.ref == $bin and ((.dependsOn // []) | index($src["bom-ref"])))]
             | length == 1)
   ' "${run_archive_dir}/runbin_1.0-1_${arch}.cdx.json" >/dev/null; then
   pass "sbom_archive_run links the binary to its 'runpkg' source (edge present)"
else
   fail "sbom_archive_run did not emit the binary->runpkg source edge"
fi
## Committed (HEAD tree), not merely staged: cat-file -e reads the commit.
if git -C "${run_archive_dir}" cat-file -e "HEAD:runbin_1.0-1_${arch}.cdx.json" 2>/dev/null \
      && git -C "${run_archive_dir}" cat-file -e "HEAD:rundata_1.0-1_all.cdx.json" 2>/dev/null; then
   pass "sbom_archive_run commits every binary's SBOM"
else
   fail "sbom_archive_run did not commit both SBOMs"
fi
## Honors make_cross_build_platform_list: a list of ONLY an unbuilt arch archives no
## arch-dependent binary -- it must NOT fall back to the native arch, which IS in the index.
## The 'all' package still archives (arch-independent), proving the run itself ran.
run_skip_dir="${workdir}/run-skip"
(
   cd -- "${pkgdir}"
   make_cross_build_platform_list='ppc64el' DEBFULLNAME='Test' DEBEMAIL='test@example.com' \
      sbom_archive_run "${repo}" "${run_skip_dir}"
)
if [ ! -e "${run_skip_dir}/runbin_1.0-1_ppc64el.cdx.json" ] \
      && [ ! -e "${run_skip_dir}/runbin_1.0-1_${arch}.cdx.json" ] \
      && [ -f "${run_skip_dir}/rundata_1.0-1_all.cdx.json" ]; then
   pass "sbom_archive_run honors the build list (unbuilt arch -> no native fallback)"
else
   fail "sbom_archive_run did not honor the build list"
fi

## A repair run on a checkout that moved on finds nothing at its version. Reporting success
## would leave the published version without SBOMs.
moved_dir="${workdir}/moved-on"
cp --archive -- "${pkgdir}" "${moved_dir}"
sed --in-place -- '1s/(1\.0-1)/(1.1-1)/' "${moved_dir}/debian/changelog"
moved_rc=0
(
   cd -- "${moved_dir}"
   make_cross_build_platform_list="${arch}" DEBFULLNAME='Test' DEBEMAIL='test@example.com' \
      sbom_archive_run "${repo}" "${workdir}/moved-archive"
) 2>"${workdir}/moved.err" || moved_rc=$?
if [ "${moved_rc}" -ne 0 ] \
      && grep --quiet --fixed-strings 'no binary package of version 1.1-1' "${workdir}/moved.err"; then
   pass "sbom_archive_run fails when the repo has no binary of this version"
else
   fail "sbom_archive_run reported success without archiving any binary (rc ${moved_rc})"
fi

## One failing package must not lose the others: the remaining packages are still archived,
## everything written (the source-level SBOM of 'genmkfile sbom' included) is committed under
## THIS package's message, and the failure is reported. runbin comes first in debian/control,
## so aborting on it would drop rundata.
partial_bin="${workdir}/partial-bin"
mkdir --parents -- "${partial_bin}"
cat > "${partial_bin}/debsbom" <<'STUB'
#!/bin/bash
pkglist="$(cat)"
case "${pkglist}" in
   runbin*)
      exit 1
      ;;
esac
exec "${PARTIAL_REAL_DEBSBOM}" "$@" <<< "${pkglist}"
STUB
chmod +x -- "${partial_bin}/debsbom"
partial_dir="${workdir}/partial-archive"
mkdir --parents -- "${partial_dir}"
printf '%s' '{"source":true}' > "${partial_dir}/runbin_1.0-1_source.cdx.json"
partial_real_debsbom="$(command -v debsbom)"
partial_rc=0
(
   cd -- "${pkgdir}"
   # shellcheck disable=SC2030,SC2031  # PATH scoped to this subshell on purpose
   export PATH="${partial_bin}:${PATH}"
   PARTIAL_REAL_DEBSBOM="${partial_real_debsbom}" make_cross_build_platform_list="${arch}" \
      DEBFULLNAME='Test' DEBEMAIL='test@example.com' \
      "${subject}" packages "${repo}" "${partial_dir}" >/dev/null 2>&1
) || partial_rc=$?
partial_head="$(git -C "${partial_dir}" ls-tree -r --name-only HEAD 2>/dev/null || true)"
if [ "${partial_rc}" -ne 0 ]; then
   pass "a failing package makes dm-sbom-archive exit non-zero"
else
   fail "a failing package was not reported (exit 0)"
fi
if grep --quiet --line-regexp --fixed-strings 'rundata_1.0-1_all.cdx.json' <<< "${partial_head}" \
      && grep --quiet --line-regexp --fixed-strings 'runbin_1.0-1_source.cdx.json' <<< "${partial_head}" \
      && ! grep --quiet --line-regexp --fixed-strings "runbin_1.0-1_${arch}.cdx.json" <<< "${partial_head}"; then
   pass "the remaining package and the source-level SBOM are committed despite the failure"
else
   fail "SBOMs written before/after a failing package were not committed: ${partial_head}"
fi

## No reprepro repo: reported, and the source-level SBOM is still committed.
norepo_dir="${workdir}/norepo-archive"
mkdir --parents -- "${norepo_dir}"
printf '%s' '{"source":true}' > "${norepo_dir}/runbin_1.0-1_source.cdx.json"
norepo_rc=0
(
   cd -- "${pkgdir}"
   DEBFULLNAME='Test' DEBEMAIL='test@example.com' \
      "${subject}" packages "${workdir}/no-such-repo" "${norepo_dir}" >/dev/null 2>&1
) || norepo_rc=$?
if [ "${norepo_rc}" -ne 0 ] \
      && git -C "${norepo_dir}" cat-file -e 'HEAD:runbin_1.0-1_source.cdx.json' 2>/dev/null; then
   pass "a missing repo is reported and the source-level SBOM is still committed"
else
   fail "missing repo: rc ${norepo_rc}, or the source-level SBOM was not committed"
fi

## Standalone EXECUTABLE: run the script itself (main + was_executed), not sourced; both
## binaries must end up committed in the HEAD tree.
exec_archive_dir="${workdir}/exec-archive"
(
   cd -- "${pkgdir}"
   make_cross_build_platform_list="${arch}" DEBFULLNAME='Test' DEBEMAIL='test@example.com' \
      "${subject}" packages "${repo}" "${exec_archive_dir}"
)
if git -C "${exec_archive_dir}" cat-file -e "HEAD:runbin_1.0-1_${arch}.cdx.json" 2>/dev/null \
      && git -C "${exec_archive_dir}" cat-file -e "HEAD:rundata_1.0-1_all.cdx.json" 2>/dev/null; then
   pass "executed as a script (main/was_executed) commits every binary"
else
   fail "standalone execution did not commit both SBOMs"
fi
## Wrong argument count fails loud via the main() usage guard -- assert the Usage: message,
## not merely a nonzero exit (a non-exec file also exits nonzero). The interface takes exactly
## two args after 'packages' (repo_dir, archive_dir; the source name is read from debian/changelog), so a third
## arg is the wrong-count case.
usage_rc=0
usage_err="$("${subject}" packages "${repo}" "${exec_archive_dir}" extra-arg 2>&1 1>/dev/null)" || usage_rc=$?
if [ "${usage_rc}" -ne 0 ] && grep --quiet 'Usage:' <<< "${usage_err}"; then
   pass "main rejects a wrong argument count with a usage message"
else
   fail "main did not emit the usage guard on a wrong argument count"
fi

## A failed commit is reported even to a caller for which errexit is off.
mkdir --parents -- "${workdir}/commit-fail/tree/debian"
printf '%s\n' 'Source: demo' > "${workdir}/commit-fail/tree/debian/control"
printf '%s\n' 'demo (1.0-1) unstable; urgency=medium' '' '  * Test.' '' \
   ' -- Test <test@example.com>  Thu, 01 Jan 2026 00:00:00 +0000' \
   > "${workdir}/commit-fail/tree/debian/changelog"
if (
   cd -- "${workdir}/commit-fail/tree"
   # shellcheck disable=SC2317  ## called by sbom_archive_run
   sbom_archive_binaries() { true; }
   # shellcheck disable=SC2317  ## called by sbom_archive_run
   sbom_archive_commit() { return 1; }
   sbom_archive_run "${repo}" "${workdir}/commit-fail/archive"
); then
   fail "sbom_archive_run hid a failed commit"
else
   pass "sbom_archive_run reports a failed commit"
fi

## The real commit function: a failing 'git add' is not mistaken for "nothing to
## commit", although errexit is off in it.
locked_dir="${workdir}/commit-fail/locked"
mkdir --parents -- "${locked_dir}"
git -C "${locked_dir}" init --quiet
printf '%s' '{}' > "${locked_dir}/demo_1.0-1_source.cdx.json"
touch -- "${locked_dir}/.git/index.lock"
if sbom_archive_commit "${locked_dir}" 'sbom: demo 1.0-1' >/dev/null 2>&1; then
   fail "sbom_archive_commit hid a failed git add"
else
   pass "sbom_archive_commit reports a failed git add"
fi

## images mode: every given SBOM is committed in one commit, under its own name.
images_src="${workdir}/images-src"
images_dir="${workdir}/images-archive"
mkdir --parents -- "${images_src}"
printf '%s' '{"vm":"workstation"}' > "${images_src}/demo.ova.cdx.json"
printf '%s' '{"vm":"gateway"}' > "${images_src}/demo.ova.gateway.cdx.json"
DEBFULLNAME='Test' DEBEMAIL='test@example.com' "${subject}" images "${images_dir}" \
   'sbom: demo 1.0' "${images_src}/demo.ova.cdx.json" "${images_src}/demo.ova.gateway.cdx.json"
images_head="$(git -C "${images_dir}" ls-tree -r --name-only HEAD)"
if [ "${images_head}" = "$(printf '%s\n' .gitignore demo.ova.cdx.json demo.ova.gateway.cdx.json)" ] \
      && [ "$(git -C "${images_dir}" log --format=%s)" = 'sbom: demo 1.0' ] \
      && [ "$(git -C "${images_dir}" show HEAD:demo.ova.cdx.json)" = '{"vm":"workstation"}' ] \
      && [ "$(git -C "${images_dir}" show HEAD:demo.ova.gateway.cdx.json)" = '{"vm":"gateway"}' ]; then
   pass "images mode commits every given SBOM in one commit"
else
   fail "images mode: unexpected archive content: ${images_head}"
fi
images_rc=0
"${subject}" images "${images_dir}" 'sbom: demo 2.0' "${images_src}/absent.cdx.json" \
   >/dev/null 2>&1 || images_rc=$?
if [ "${images_rc}" -ne 0 ]; then
   pass "images mode fails on a missing SBOM"
else
   fail "images mode accepted a missing SBOM"
fi

## No debian/control -> clean no-op (rc 0), BEFORE any repo check: a non-package dir has
## nothing to archive, so a bad/unset repo path is irrelevant and must not abort. (The hook's
## pkg_sbom_archive guards control likewise, so an unset derivative_repository_name under
## nounset cannot abort the packaging shell.)
nocontrol_dir="${workdir}/nocontrol"
mkdir --parents -- "${nocontrol_dir}"
nocontrol_rc=0
(
   cd -- "${nocontrol_dir}"
   sbom_archive_run '/no/such/repo' "${workdir}/nocontrol-archive"
) || nocontrol_rc=$?
if [ "${nocontrol_rc}" -eq 0 ] && [ ! -e "${workdir}/nocontrol-archive" ]; then
   pass "sbom_archive_run is a clean no-op when debian/control is absent"
else
   fail "sbom_archive_run did not no-op on a missing debian/control (rc ${nocontrol_rc})"
fi

## FINDING UjIC: a debsbom crash must leave NO partial SBOM in the archive dir (a later
## run's 'git add --all' would commit it). Inject a debsbom that writes a partial file
## then exits non-zero, run one archive under production-like errexit, and confirm the
## archive dir holds no residue (output is staged outside, moved in only after the hash
## check passes).
crash_bin="${workdir}/crash-bin"
mkdir --parents -- "${crash_bin}"
cat > "${crash_bin}/debsbom" <<'STUB'
#!/bin/bash
out=""
while [ "$#" -gt 0 ]; do
   case "$1" in
      --out) out="$2"; shift 2 ;;
      *) shift ;;
   esac
done
printf '%s' '{"components":[ PARTIAL' > "${out}.cdx.json"
exit 1
STUB
chmod +x -- "${crash_bin}/debsbom"
crash_archive="${workdir}/crash-archive"
## The production callers invoke sbom_archive_one with errexit ACTIVE, so the debsbom
## pipe failure aborts the function before the jq guard. A same-shell subshell on the
## LHS of '||' would run with errexit disabled (masking the abort), so drive the REAL
## function in a SEPARATE 'bash' process (its own errexit) via a runner that SOURCES
## the real subject -- no copy, no errexit toggle (R-011). An external process's
## '|| rc=$?' capture does not touch the child's errexit.
## QUOTED heredoc: the runner is fixed shell, and every fixture path is passed in as a
## positional PARAMETER, never interpolated into the source. A path containing shell
## metacharacters (e.g. '$(...)') is then data, not code -- so it cannot make the child
## exit before sbom_archive_one and masquerade as the "crash" the assertion checks for.
crash_runner="${workdir}/crash-runner.bash"
cat > "${crash_runner}" <<'RUNNER'
set -o errexit
set -o pipefail
shopt -s inherit_errexit
source "$1"
sbom_archive_one "$2" "$3" "$4" "$5" "$6" "$6" "$7" "$8"
RUNNER
## FINDING F4 (tmp leak): under errexit the failing debsbom pipe must leak NO temp tree.
## Point TMPDIR at a fresh empty dir for the crashing run: new code stages UNDER the archive
## (TMPDIR untouched) and cleans the stage on the failure path, so TMPDIR stays empty; old
## code staged in TMPDIR with mktemp and aborted before cleanup, leaking both the apt-root
## and the staging tree there. Repeated failures would then exhaust the filesystem.
crash_tmpdir="${workdir}/crash-tmpdir"
mkdir --parents -- "${crash_tmpdir}"
crash_rc=0
# shellcheck disable=SC2031  # reads the outer PATH; an earlier subshell's scoped override is irrelevant here
PATH="${crash_bin}:${PATH}" TMPDIR="${crash_tmpdir}" bash "${crash_runner}" \
   "${subject}" "${repo}" "${codename}" "${pkg}" "${version}" "${arch}" "${source_date_epoch}" "${crash_archive}" \
   >/dev/null 2>&1 || crash_rc=$?
crash_residue=0
## -mindepth 1 (not -type f): the apt-root is only directories + symlinks, so a leaked
## staging tree carries zero regular files -- counting files alone would miss it.
[ -d "${crash_archive}" ] && crash_residue="$(find "${crash_archive}" -mindepth 1 | wc -l)"
crash_tmp_leak="$(find "${crash_tmpdir}" -mindepth 1 | wc -l)"
if [ "${crash_rc}" -ne 0 ] && [ "${crash_residue}" -eq 0 ] && [ "${crash_tmp_leak}" -eq 0 ]; then
   pass "a debsbom crash leaves no partial SBOM in the archive and leaks no temp tree"
else
   fail "a debsbom crash left ${crash_residue} archive file(s), ${crash_tmp_leak} temp entr(ies) (rc ${crash_rc})"
fi

## FINDING F2 (type-safe publish): a non-regular file already at the target path must make
## the publish FAIL, not become a destination DIRECTORY the SBOM is moved INTO (which escapes
## the archive tree while the function still reports the ${out} path where nothing exists).
## Pre-create the target as a directory and confirm the archive refuses it and writes nothing
## inside it. Old 'mv --' moved the SBOM to <target>/sbom.cdx.json and returned 0. Drive the
## REAL function through the same separate-process runner the crash test uses, so it runs
## under production errexit (a same-shell '|| f2_rc=$?' would suppress errexit inside the
## function and mis-test an implementation that relies on it; R-011). The assertion requires
## the target to STILL be an empty, real directory (not deleted, not replaced by a symlink),
## so a buggy path that destroyed it cannot read as a clean refusal.
f2_archive="${workdir}/f2-archive"
mkdir --parents -- "${f2_archive}"
f2_target="${f2_archive}/${pkg}_${version}_${arch}.cdx.json"
mkdir --parents -- "${f2_target}"
f2_rc=0
bash "${crash_runner}" \
   "${subject}" "${repo}" "${codename}" "${pkg}" "${version}" "${arch}" "${source_date_epoch}" "${f2_archive}" \
   >/dev/null 2>&1 || f2_rc=$?
if [ "${f2_rc}" -ne 0 ] && [ -d "${f2_target}" ] && [ ! -L "${f2_target}" ] \
      && [ -z "$(ls -A -- "${f2_target}")" ]; then
   pass "publish refuses a non-regular-file target (no escape into a directory)"
else
   fail "publish did not refuse a directory target (rc ${f2_rc}); SBOM may have escaped into it"
fi

## FINDING F3 (data integrity): the resolved SBOM must be STAGED on the same filesystem as
## the archive -- realized as a staging dir UNDER archive_dir -- so the final publish is an
## atomic same-fs rename, never a cross-fs copy an interrupt could truncate (destroying an
## existing valid SBOM). A debsbom recorder writes a minimal hashed SBOM to its --out AND
## records that --out's REAL directory; the assertion is that debsbom staged INSIDE the
## archive subtree. Old code staged with 'mktemp' in TMPDIR -> a different tree -> fails.
## The recorder DELEGATES to the real debsbom (exec) after noting the --out directory, so
## the staged SBOM is genuinely valid -- the resolution guard passes no matter how strict it
## becomes, with no schema-fragile fake. The record + real-debsbom paths cross via exported
## env (F3_RECORD, F3_REAL_DEBSBOM), so the QUOTED stub (fixed shell) interpolates no fixture
## data. The match requires a STRICT subdirectory ('?*', at least one char after the slash):
## a bare-archive-root parent -- an in-place writer that never staged -- must NOT pass.
f3_bin="${workdir}/f3-bin"
mkdir --parents -- "${f3_bin}"
f3_record="${workdir}/f3-stage-parent"
f3_real_debsbom="$(command -v debsbom)"
cat > "${f3_bin}/debsbom" <<'STUB'
#!/bin/bash
args=( "$@" )
out=""
while [ "$#" -gt 0 ]; do
   case "$1" in
      --out)
         if [ "$#" -ge 2 ]; then
            out="$2"
            shift 2
         else
            shift
         fi
         ;;
      --out=*)
         out="${1#--out=}"
         shift
         ;;
      *)
         shift
         ;;
   esac
done
printf '%s\n' "$(cd -- "$(dirname -- "${out}")" && pwd -P)" > "${F3_RECORD}"
exec "${F3_REAL_DEBSBOM}" "${args[@]}"
STUB
chmod +x -- "${f3_bin}/debsbom"
f3_archive="${workdir}/f3-archive"
(
   # shellcheck disable=SC2030,SC2031  # PATH/env scoped to this subshell on purpose
   export PATH="${f3_bin}:${PATH}"
   export F3_RECORD="${f3_record}"
   export F3_REAL_DEBSBOM="${f3_real_debsbom}"
   sbom_archive_one "${repo}" "${codename}" "${pkg}" "${version}" "${arch}" "${arch}" \
      "${source_date_epoch}" "${f3_archive}" >/dev/null
)
f3_stage_parent="$(cat -- "${f3_record}")"
f3_archive_real="$(cd -- "${f3_archive}" && pwd -P)"
case "${f3_stage_parent}/" in
   "${f3_archive_real}/"?*)
      pass "resolved SBOM is staged under the archive (same-fs atomic publish)"
      ;;
   *)
      fail "SBOM staged outside the archive (${f3_stage_parent}); publish is a cross-fs move"
      ;;
esac

## Staging-residue exclusion: sbom_archive_commit must NOT commit a '.dm-sbom-stage.*' tree a
## hard-killed run left inside the archive -- including a dangling symlink -- while committing
## the real SBOMs. It IGNORES the residue via a committed .gitignore rather than deleting it
## (a destructive sweep in the shared archive could race a concurrent run's live stage), so the
## residue may remain ON DISK; the contract is only that it never reaches a commit. Old
## 'git add --all' committed it (partial file AND the dangling symlink as mode 120000).
sweep_archive="${workdir}/sweep-archive"
mkdir --parents -- "${sweep_archive}/.dm-sbom-stage.FAKE/aptroot"
printf '%s' '{"partial":true}' > "${sweep_archive}/.dm-sbom-stage.FAKE/sbom.cdx.json"
## Point at a path we never create, so the symlink is reliably dangling regardless of what
## the host '/' holds (a real '/nonexistent-target' would let a '[ -e ]'-style sweep delete it).
ln -s "${workdir}/surely-absent-residue-target" "${sweep_archive}/.dm-sbom-stage.DEAD"
printf '%s' '{"real":true}' > "${sweep_archive}/real_1.0_all.cdx.json"
DEBFULLNAME='Test' DEBEMAIL='test@example.com' \
   sbom_archive_commit "${sweep_archive}" "sbom: residue test"
## Inspect the COMMIT (HEAD tree), never the index: a commit-then-unstage would false-pass an
## index check. Capture OUTSIDE the 'if' so a non-zero git exit trips errexit instead of
## reading as an empty (false-pass) result, and list the whole tree with NO '.dm-sbom-stage.*'
## pathspec (GIT_GLOB/NOGLOB/LITERAL_PATHSPECS would distort a wildcard pathspec).
sweep_head_files="$(git -C "${sweep_archive}" ls-tree -r --name-only HEAD)"
if grep --quiet --line-regexp --fixed-strings 'real_1.0_all.cdx.json' <<< "${sweep_head_files}" \
      && ! grep --quiet --fixed-strings '.dm-sbom-stage.' <<< "${sweep_head_files}"; then
   pass "sbom_archive_commit excludes staging residue from the commit, keeps real SBOMs"
else
   fail "sbom_archive_commit committed staging residue (or dropped the real SBOM)"
fi

## Foreign-file exclusion: sbom_archive_commit stages and commits ONLY its own artifacts (the
## flat SBOMs plus the .gitignore), never an unrelated file that happens to sit in the archive
## -- whether merely present (untracked) or ALREADY STAGED in the index (e.g. left by an aborted
## prior run). This is NOT the staging-residue case above: 'notes.txt'/'staged.txt' are not
## matched by the '.dm-sbom-stage.*' ignore rule, so only the path-scoped add+commit keeps them
## out. Old 'git add --all' + unscoped commit swept both into the SBOM commit.
foreign_archive="${workdir}/foreign-archive"
mkdir --parents -- "${foreign_archive}"
printf '%s' '{"real":true}' > "${foreign_archive}/real_3.0_all.cdx.json"
printf '%s' 'operator note' > "${foreign_archive}/notes.txt"
git -C "${foreign_archive}" init --quiet
printf '%s' 'staged junk' > "${foreign_archive}/staged.txt"
git -C "${foreign_archive}" add -- staged.txt
DEBFULLNAME='Test' DEBEMAIL='test@example.com' \
   sbom_archive_commit "${foreign_archive}" "sbom: foreign-file test"
## Inspect the COMMIT (HEAD tree); capture outside the 'if' so a non-zero git exit trips errexit.
foreign_head="$(git -C "${foreign_archive}" ls-tree -r --name-only HEAD)"
if grep --quiet --line-regexp --fixed-strings 'real_3.0_all.cdx.json' <<< "${foreign_head}" \
      && ! grep --quiet --line-regexp --fixed-strings 'notes.txt' <<< "${foreign_head}" \
      && ! grep --quiet --line-regexp --fixed-strings 'staged.txt' <<< "${foreign_head}"; then
   pass "sbom_archive_commit commits only its own SBOMs, excluding foreign untracked/staged files"
else
   fail "sbom_archive_commit committed an unrelated file (notes.txt or staged.txt)"
fi

## Empty archive_dir must be REJECTED, not silently rewritten to "${PWD}/" and published into
## the cwd. Run in a throwaway cwd so a regression pollutes only the scratch dir, not $PWD.
empty_cwd="${workdir}/empty-archive-cwd"
mkdir --parents -- "${empty_cwd}"
empty_rc=0
( cd -- "${empty_cwd}" \
   && sbom_archive_one "${repo}" "${codename}" "${pkg}" "${version}" "${arch}" "${arch}" \
      1700000000 "" >/dev/null 2>&1 ) || empty_rc=$?
if [ "${empty_rc}" -ne 0 ] && [ -z "$(find "${empty_cwd}" -mindepth 1 -name '*.cdx.json')" ]; then
   pass "empty archive_dir is rejected (no SBOM written into the cwd)"
else
   fail "empty archive_dir not rejected (rc ${empty_rc}); may have written into the cwd"
fi

## A bad repo_dir must fail loudly as "apt-root build failed", not be masked into a downstream
## "did not resolve" misdiagnosis. Exercises sbom_archive_apt_root's explicit failure return and
## its placement inside the error ladder (caught regardless of the caller's errexit state).
aptfail_archive="${workdir}/aptfail-archive"
aptfail_rc=0
aptfail_err="$(sbom_archive_one "${workdir}/no-such-repo" "${codename}" "${pkg}" \
   "${version}" "${arch}" "${arch}" 1700000000 "${aptfail_archive}" 2>&1 1>/dev/null)" \
   || aptfail_rc=$?
if [ "${aptfail_rc}" -ne 0 ] \
      && grep --quiet --fixed-strings 'apt-root build failed' <<< "${aptfail_err}"; then
   pass "a bad repo_dir fails as 'apt-root build failed' (not masked as 'did not resolve')"
else
   fail "a bad repo_dir was misdiagnosed (rc ${aptfail_rc}): ${aptfail_err}"
fi

## A symlinked .gitignore must be REFUSED, not followed: git ignores a symlinked ignore file,
## and the append would write THROUGH the link, outside the archive. Old code followed it.
symgi_archive="${workdir}/symgi-archive"
mkdir --parents -- "${symgi_archive}"
ln -s "${workdir}/surely-absent-gitignore-target" "${symgi_archive}/.gitignore"
symgi_rc=0
DEBFULLNAME='Test' DEBEMAIL='test@example.com' \
   sbom_archive_commit "${symgi_archive}" "sbom: symlink gitignore test" >/dev/null 2>&1 \
   || symgi_rc=$?
if [ "${symgi_rc}" -ne 0 ] && [ ! -e "${workdir}/surely-absent-gitignore-target" ]; then
   pass "sbom_archive_commit refuses a symlinked .gitignore (no write through the link)"
else
   fail "sbom_archive_commit followed a symlinked .gitignore (rc ${symgi_rc})"
fi

printf '%s\n' "RESULT: ${pass_count} pass, ${fail_count} fail, 0 skip"
[ "${fail_count}" -eq 0 ]
