#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## helper-scripts 'derivative-sbom': the shared SBOM generator called by both the
## image build (via the 76_sbom chroot hook) and by a user to regenerate an
## up-to-date SBOM after upgrades.
##
## It is source-able (was_executed guard, strict-mode confined to main()), so this
## test sources it and calls the pure functions directly:
##   - derivative_sbom_identity   derivative name + version from the in-image
##                                marker files (Whonix wins over Kicksecure;
##                                non-derivative falls back to os-release), via
##                                the SBOM_ETC_DIR fixture seam.
##   - derivative_sbom_serial     deterministic (uuidgen --sha1) serial.
##   - derivative_sbom_generate   assembles the debsbom invocation (debsbom is
##                                stubbed to record argv -- never a real scan).
##
## A missing subject or check_runtime.bsh is a HARD FAIL (exit 1). No root, no net.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

[ -v HELPER_SCRIPTS_REPO ] || HELPER_SCRIPTS_REPO=""
if [ -n "${HELPER_SCRIPTS_REPO}" ]; then
   subject="${HELPER_SCRIPTS_REPO}/usr/bin/derivative-sbom"
   libdir="${HELPER_SCRIPTS_REPO}/usr/libexec/helper-scripts"
else
   subject='/usr/bin/derivative-sbom'
   libdir='/usr/libexec/helper-scripts'
fi

if [ ! -r "${subject}" ]; then
   printf '%s\n' "FATAL: subject not readable at '${subject}'" >&2
   printf '%s\n' "set HELPER_SCRIPTS_REPO to a helper-scripts checkout, or install helper-scripts" >&2
   exit 1
fi
if [ ! -r "${libdir}/check_runtime.bsh" ]; then
   printf '%s\n' "FATAL: check_runtime.bsh not readable under '${libdir}'" >&2
   exit 1
fi

test_dir="$(mktemp --directory)"
cleanup_handler() {
   ## Best-effort: a cleanup failure must not fire errexit in the trap and flip a
   ## passing case to a non-zero exit (the suite runner keys on the exit code).
   safe-rm --recursive --force -- "${test_dir}" || true
}
## safe-rm is a required dep (dist-ai CI installs it); the cleanup trap's
## 'safe-rm ... || true' tolerates a runtime rm failure but would also MASK
## safe-rm being absent -- assert it up front so a missing dep fails loud.
if ! type -P safe-rm >/dev/null 2>&1; then
   printf '%s\n' "FATAL: safe-rm not on PATH" >&2
   exit 1
fi

trap cleanup_handler EXIT

pass=0
fail=0
check() {
   local label got want
   label="$1"; got="$2"; want="$3"
   if [ "${got}" = "${want}" ]; then
      printf '%s\n' "PASS: ${label}"; pass=$((pass + 1))
   else
      printf '%s\n' "FAIL: ${label} (got '${got}', want '${want}')" >&2; fail=$((fail + 1))
   fi
}

## The subject resolves check_runtime.bsh (was_executed) via HELPER_SCRIPTS_PATH.
export HELPER_SCRIPTS_PATH="${HELPER_SCRIPTS_REPO}"

## Source the real subject. The was_executed guard keeps main from running on
## source; were it to run, debsbom (absent from PATH here) would abort it under
## errexit and fail this source. So a clean source with the functions defined is
## the source-ability proof; the style gate separately verifies the guard shape.
# shellcheck disable=SC1090
src_out="$(source "${subject}" 2>&1)" \
   || { printf '%s\n' "FATAL: sourcing '${subject}' failed: ${src_out}" >&2; exit 1; }
check "sourcing does not auto-run (no output)" "${src_out}" ""
# shellcheck disable=SC1090
source "${subject}"
check "main is defined"                   "$(type -t main)"                   "function"
check "derivative_sbom_identity defined"  "$(type -t derivative_sbom_identity)" "function"
check "derivative_sbom_serial defined"    "$(type -t derivative_sbom_serial)"   "function"
check "derivative_sbom_generate defined"  "$(type -t derivative_sbom_generate)" "function"

## uuidgen (uuid-runtime) is a HARD dependency of derivative_sbom_serial by the
## subject's design -- its absence is an environment bug, not a skip (dist-ai
## convention; uuid-runtime is in the helper-scripts consumer apt set). Require
## it UP FRONT, before any derivative_sbom_serial call: under errexit a later
## serial call aborts the test first, so a guard placed after one never runs.
## 'has' comes from the sourced subject (it sources has.bsh).
if ! has uuidgen; then
   printf '%s\n' "FATAL: uuidgen (uuid-runtime) not on PATH -- a required dependency of derivative-sbom" >&2
   exit 1
fi

## ===== missing debsbom binary =====
## debsbom is assumed always present (an enabled Debian Backports repo is a
## mandatory part of a Kicksecure system; dist-general-cli depends on it), so
## derivative-sbom carries NO graceful missing-debsbom path -- 'has debsbom' is
## generate's first external check and, absent debsbom, generate just fails
## nonzero. Assert ONLY that, but ISOLATE the cause: a PATH holding every other
## tool generate uses (cat/date/dpkg/uuidgen) yet NOT debsbom, so a non-zero
## exit means debsbom's absence, not an unrelated empty-PATH failure.
dbtestbin="${test_dir}/debsbom-absent-bin"
mkdir --parents -- "${dbtestbin}"
for _tool in cat date dpkg uuidgen; do
   ln --symbolic -- "$(type -P "${_tool}")" "${dbtestbin}/${_tool}"
done
## Capture the rc with errexit ACTUALLY governing generate (it relies on errexit
## to abort at 'has debsbom'). A '|| rc=$?' or an 'if (...)' condition runs the
## body with errexit OFF -- even an explicit 'set -o errexit' inside is suppressed
## in a condition context (verified) -- which would mask the abort. So toggle the
## outer errexit off around a STANDALONE subshell that re-enables it internally.
## style-ok: R-011 -- deliberate, scoped errexit toggle to capture the rc.
nodebsbom_rc=0
set +o errexit
( set -o errexit; PATH="${dbtestbin}" derivative_sbom_generate /dev/null "" ) >/dev/null 2>&1
nodebsbom_rc=$?
set -o errexit
check "missing debsbom (only debsbom absent): generate fails nonzero" \
   "$(if [ "${nodebsbom_rc}" -ne 0 ]; then printf '%s' nonzero; else printf '%s' zero; fi)" "nonzero"

## ===== derivative_sbom_identity: the marker discriminator =====
etc="${test_dir}/etc"
mkdir --parents -- "${etc}"
printf '%s\n' 'ID=debian' 'VERSION_ID=13' > "${etc}/os-release"

## Kicksecure marker -> named Kicksecure, NOT the os-release 'debian'.
printf '%s\n' '18' > "${etc}/kicksecure_version"
distro_id=""; distro_version=""
SBOM_ETC_DIR="${etc}" derivative_sbom_identity
check "identity: Kicksecure name from marker" "${distro_id}" "Kicksecure"
check "identity: version from kicksecure_version" "${distro_version}" "18"

## Whonix marker present too -> Whonix wins (Whonix is built on Kicksecure).
printf '%s\n' '17' > "${etc}/whonix_version"
distro_id=""; distro_version=""
SBOM_ETC_DIR="${etc}" derivative_sbom_identity
check "identity: Whonix wins over Kicksecure" "${distro_id}" "Whonix"
check "identity: version from whonix_version" "${distro_version}" "17"

## No derivative marker -> fall back to os-release ID/VERSION_ID.
safe-rm --force -- "${etc}/whonix_version" "${etc}/kicksecure_version"
distro_id=""; distro_version=""
SBOM_ETC_DIR="${etc}" derivative_sbom_identity
check "identity: fallback name from os-release ID" "${distro_id}" "debian"
check "identity: fallback version from os-release VERSION_ID" "${distro_version}" "13"

## A field os-release does NOT set (e.g. VERSION_ID on Debian sid) must read as
## empty, NEVER inherited from the ambient environment.
printf '%s\n' 'ID=debian' > "${etc}/os-release"
distro_id=""; distro_version=""
VERSION_ID="ambient-must-not-leak" SBOM_ETC_DIR="${etc}" derivative_sbom_identity
check "identity: unset VERSION_ID does not inherit ambient env" "${distro_version}" ""
printf '%s\n' 'ID=debian' 'VERSION_ID=13' > "${etc}/os-release"

## ===== derivative_sbom_serial: deterministic, identity- AND timestamp-dependent =====
ts1="2024-01-01T00:00:00+00:00"
ts2="2025-06-15T12:00:00+00:00"
s1="$(derivative_sbom_serial Kicksecure 18 amd64 "${ts1}")"
s2="$(derivative_sbom_serial Kicksecure 18 amd64 "${ts1}")"
s3="$(derivative_sbom_serial Whonix 17 amd64 "${ts1}")"
s4="$(derivative_sbom_serial Kicksecure 18 amd64 "${ts2}")"
check "serial: deterministic for same identity+timestamp" "${s1}" "${s2}"
check "serial: differs for a different identity" "$(if [ "${s1}" != "${s3}" ]; then printf '%s' diff; else printf '%s' same; fi)" "diff"
## A later regeneration (different timestamp, possibly different package set) must
## get a DISTINCT serial so two differing documents are not conflated under one id.
check "serial: differs for a different timestamp" "$(if [ "${s1}" != "${s4}" ]; then printf '%s' diff; else printf '%s' same; fi)" "diff"
check "serial: UUID shape" "$(printf '%s' "${s1}" | grep -cE '^[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[0-9a-f]{4}-[0-9a-f]{12}$')" "1"

## Known-value check against the REAL uuidgen (required up front): the pin equals
## 'uuidgen --sha1 --namespace @url --name "sbom:..."' output for these inputs.
serial_known="$(derivative_sbom_serial Kicksecure 18 amd64 "2024-04-05T19:34:38+00:00")"
check "serial: matches uuidgen --sha1 for the pinned inputs" \
   "${serial_known}" "17db1f7c-c9f0-5969-b4cf-6f1b45e3b909"

## ===== derivative_sbom_generate: the debsbom invocation (debsbom stubbed) =====
## debsbom's own --out appends '.cdx.json', so the wrapper always calls it with
## '--out -' and redirects stdout to the exact target. The stub emits a marker on
## stdout so the test can assert the wrapper placed it at EXACTLY ${out}.
rec="${test_dir}/debsbom.argv"
mockbin="${test_dir}/bin"
mkdir --parents -- "${mockbin}"
cat > "${mockbin}/debsbom" <<EOF
#!/bin/bash
printf '%q ' "\$@" >> "${rec}"
printf '\n' >> "${rec}"
printf '%s\n' 'STUB-SBOM-ON-STDOUT'
exit 0
EOF
chmod +x -- "${mockbin}/debsbom"

printf '%s\n' '18' > "${etc}/kicksecure_version"
want_arch="$(dpkg --print-architecture)"
want_ts="2024-04-05T19:34:38+00:00"
want_serial="$(derivative_sbom_serial Kicksecure 18 "${want_arch}" "${want_ts}")"
gen_out="${test_dir}/gen-out.cdx.json"
## Pin SBOM_FRAGMENTS_DIR at an empty dir: the debsbom stub emits a NON-JSON
## marker, so the default /usr/share/sbom/fragments.d (which on an installed
## host already holds the Tor Browser fragment) would drive the merge path and
## abort. The merge path is exercised separately below with a JSON stub.
nofrag="${test_dir}/no-fragments.d"
mkdir --parents -- "${nofrag}"
PATH="${mockbin}:${PATH}" SBOM_ETC_DIR="${etc}" SBOM_FRAGMENTS_DIR="${nofrag}" \
   derivative_sbom_generate "${gen_out}" "${want_ts}"
dbg() {
   [ -f "${rec}" ] && grep --quiet --fixed-strings -- "$(printf '%q ' "$@")" "${rec}"
}
yn() { if "$@"; then printf '%s' yes; else printf '%s' no; fi; }
check "generate: CycloneDX only"          "$(yn dbg --sbom-type cdx)"                 "yes"
check "generate: schema 1.6"              "$(yn dbg --cdx-schema-version 1.6)"         "yes"
check "generate: serial = identity+timestamp" "$(yn dbg --cdx-serialnumber "${want_serial}")" "yes"
check "generate: timestamp passed through" "$(yn dbg --timestamp "${want_ts}")"       "yes"
check "generate: root named Kicksecure"   "$(yn dbg --distro-name Kicksecure)"        "yes"
check "generate: debsbom emits to stdout (--out -)" "$(yn dbg --out -)"               "yes"
check "generate: wrapper wrote EXACTLY --out (no .cdx.json suffix)" "$(yn test -f "${gen_out}")" "yes"
check "generate: no suffixed stray file" "$(yn test -e "${gen_out}.cdx.json")"        "no"
check "generate: output is the SBOM, redirected" "$(cat -- "${gen_out}" 2>/dev/null)" "STUB-SBOM-ON-STDOUT"

## ===== fragment merge: non-dpkg components spliced into components[] =====
## Exercises the REAL sbom-fragment-merge from the checkout (derivative-sbom
## invokes it via HELPER_SCRIPTS_PATH). jq (a dist-ai suite dependency) proves
## a component is in the top-level components[] array, not merely somewhere in
## the document (e.g. the metadata root component).
merge_tool="${HELPER_SCRIPTS_REPO:-}/usr/libexec/helper-scripts/sbom-fragment-merge"
[ -n "${HELPER_SCRIPTS_REPO}" ] || merge_tool="/usr/libexec/helper-scripts/sbom-fragment-merge"
if [ ! -x "${merge_tool}" ]; then
   printf '%s\n' "FATAL: sbom-fragment-merge not executable at '${merge_tool}'" >&2
   exit 1
fi
if ! type -P jq >/dev/null; then
   printf '%s\n' "FATAL: jq (required dependency) not found" >&2
   exit 1
fi

jsonbin="${test_dir}/jsonbin"
mkdir --parents -- "${jsonbin}"
cat > "${jsonbin}/debsbom" <<'EOF'
#!/bin/bash
printf '%s\n' '{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","name":"bash","purl":"pkg:deb/debian/bash@5.2"}]}'
exit 0
EOF
chmod +x -- "${jsonbin}/debsbom"

merge_base='{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","name":"bash","purl":"pkg:deb/debian/bash@5.2"}]}'

## Count top-level components whose purl equals $2, in file $1. Captures jq's
## output only on success, so an invalid merged document (jq parse error) reads
## as JQERR -- never a count that could coincidentally match. 'components' MUST
## be an array: an object (schema-invalid) reads as NOT-ARRAY. Both make the
## enclosing check FAIL rather than pass.
purl_count() {
   local out
   if out="$(jq --arg p "$2" \
      '.components | if type=="array" then [.[]|select(.purl==$p)]|length else "NOT-ARRAY" end' \
      "$1" 2>/dev/null)"; then
      printf '%s' "${out}"
   else
      printf '%s' 'JQERR'
   fi
}
## Exit code of a merge of base JSON $1 over fragments dir $2 (errexit-safe).
merge_rc() {
   local rc=0
   printf '%s' "$1" | "${merge_tool}" "$2" >/dev/null 2>&1 || rc=$?
   printf '%s' "${rc}"
}

frag_dir="${test_dir}/fragments.d"
mkdir --parents -- "${frag_dir}"
cat > "${frag_dir}/tor-browser.cdx.json" <<'EOF'
{
  "type": "application",
  "bom-ref": "tor-browser@14.5.3",
  "name": "Tor Browser",
  "version": "14.5.3",
  "purl": "pkg:generic/tor-browser@14.5.3?arch=linux-x86_64"
}
EOF

merged_out="${test_dir}/merged.cdx.json"
PATH="${jsonbin}:${PATH}" SBOM_ETC_DIR="${etc}" SBOM_FRAGMENTS_DIR="${frag_dir}" \
   derivative_sbom_generate "${merged_out}" "${want_ts}"
vcheck_frag="${test_dir}/vcheck.d"
mkdir --parents -- "${vcheck_frag}"
vrc=0
"${merge_tool}" "${vcheck_frag}" < "${merged_out}" >/dev/null 2>&1 || vrc=$?
check "merge: valid JSON out" "${vrc}" "0"
check "merge: base dpkg component in components[]" \
   "$(purl_count "${merged_out}" 'pkg:deb/debian/bash@5.2')" "1"
check "merge: TB fragment in components[] (not metadata)" \
   "$(purl_count "${merged_out}" 'pkg:generic/tor-browser@14.5.3?arch=linux-x86_64')" "1"

## Idempotency via dedup was deliberately removed in the helper-scripts rework:
## a duplicate bom-ref/purl is an ERROR (the NOTE in sbom-fragment-merge: a dedup
## could mask a component nested under a different one). Re-merging an output that
## already holds a fragment's component must be REJECTED, not silently deduped.
check "merge: re-merge of an already-present component is rejected" \
   "$(merge_rc "$(cat -- "${merged_out}")" "${frag_dir}")" "1"

## A fragment whose purl duplicates a base component is rejected the same way.
dup_dir="${test_dir}/dup-fragments.d"
mkdir --parents -- "${dup_dir}"
cat > "${dup_dir}/dup.cdx.json" <<'EOF'
{"type":"library","name":"bash","purl":"pkg:deb/debian/bash@5.2"}
EOF
check "merge: fragment duplicating a base purl is rejected" \
   "$(merge_rc "$(cat -- "${merged_out}")" "${dup_dir}")" "1"

## A rejected fragment must not destroy the SBOM that is already there.
keep_out="${test_dir}/keep.cdx.json"
printf '%s\n' 'OLD SBOM' > "${keep_out}"
keep_rc=0
PATH="${jsonbin}:${PATH}" SBOM_ETC_DIR="${etc}" SBOM_FRAGMENTS_DIR="${dup_dir}" \
   derivative_sbom_generate "${keep_out}" "${want_ts}" 2>/dev/null || keep_rc=$?
check "generate: rejected fragment fails" "$(if [ "${keep_rc}" -ne 0 ]; then printf '%s' nonzero; else printf '%s' zero; fi)" "nonzero"
check "generate: rejected fragment keeps the old SBOM" "$(cat -- "${keep_out}")" "OLD SBOM"

## A device is written to, never replaced by a regular file.
dev_out="${test_dir}/pipe"
mkfifo -- "${dev_out}"
timeout --kill-after=20 20 cat -- "${dev_out}" > "${test_dir}/pipe-content" &
PATH="${jsonbin}:${PATH}" SBOM_ETC_DIR="${etc}" SBOM_FRAGMENTS_DIR="${nofrag}" \
   derivative_sbom_generate "${dev_out}" "${want_ts}"
wait
check "generate: a pipe stays a pipe" "$(yn test -p "${dev_out}")" "yes"
check "generate: a pipe receives the SBOM" "$(yn test -s "${test_dir}/pipe-content")" "yes"

## A symlink, such as /dev/stdout, is written through and keeps the target's mode.
link_target="${test_dir}/link-target.cdx.json"
printf '%s\n' 'OLD SBOM' > "${link_target}"
chmod 0600 -- "${link_target}"
ln --symbolic -- "${link_target}" "${test_dir}/link.cdx.json"
PATH="${jsonbin}:${PATH}" SBOM_ETC_DIR="${etc}" SBOM_FRAGMENTS_DIR="${nofrag}" \
   derivative_sbom_generate "${test_dir}/link.cdx.json" "${want_ts}"
check "generate: a symlink stays a symlink" "$(yn test -L "${test_dir}/link.cdx.json")" "yes"
check "generate: the symlink target is updated" "$(yn grep --quiet CycloneDX "${link_target}")" "yes"
check "generate: the file mode is kept" "$(stat --format=%a -- "${link_target}")" "600"

## No fragments -> output is EXACTLY debsbom's own (byte-identical passthrough,
## so a plain image's SBOM is unaffected).
empty_frag="${test_dir}/empty-fragments.d"
mkdir --parents -- "${empty_frag}"
plain_out="${test_dir}/plain.cdx.json"
PATH="${jsonbin}:${PATH}" SBOM_ETC_DIR="${etc}" SBOM_FRAGMENTS_DIR="${empty_frag}" \
   derivative_sbom_generate "${plain_out}" "${want_ts}"
"${jsonbin}/debsbom" > "${test_dir}/debsbom-raw.json"
check "merge: no-fragments output is byte-identical to debsbom" \
   "$(if cmp --silent -- "${plain_out}" "${test_dir}/debsbom-raw.json"; then printf '%s' same; else printf '%s' diff; fi)" "same"

## ===== sbom-fragment-merge: shape handling + fail-closed (invoked directly) =====
## A whole CycloneDX document fragment: its components[] are merged AND the base
## components survive.
whole_frag="${test_dir}/whole-fragments.d"
mkdir --parents -- "${whole_frag}"
cat > "${whole_frag}/doc.cdx.json" <<'EOF'
{"bomFormat":"CycloneDX","components":[{"type":"application","name":"X","purl":"pkg:generic/x@1"}]}
EOF
whole_out="${test_dir}/whole.cdx.json"
printf '%s' "${merge_base}" | "${merge_tool}" "${whole_frag}" > "${whole_out}"
check "merge-tool: whole-doc fragment component merged" \
   "$(purl_count "${whole_out}" 'pkg:generic/x@1')" "1"
check "merge-tool: base component survives whole-doc merge" \
   "$(purl_count "${whole_out}" 'pkg:deb/debian/bash@5.2')" "1"

## A valid CycloneDX document with zero top-level components (metadata only) is
## "nothing to add", NOT malformed -- it must not abort the merge/build.
metaonly_frag="${test_dir}/metaonly-fragments.d"
mkdir --parents -- "${metaonly_frag}"
cat > "${metaonly_frag}/m.cdx.json" <<'EOF'
{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"type":"operating-system","name":"Kicksecure"}}}
EOF
metaonly_out="${test_dir}/metaonly.cdx.json"
metaonly_rc=0
printf '%s' "${merge_base}" | "${merge_tool}" "${metaonly_frag}" > "${metaonly_out}" 2>/dev/null || metaonly_rc=$?
check "merge-tool: metadata-only doc is a no-op (exit 0)" "${metaonly_rc}" "0"
check "merge-tool: metadata-only doc leaves base intact" \
   "$(purl_count "${metaonly_out}" 'pkg:deb/debian/bash@5.2')" "1"

## A bare component that itself carries nested sub-'components' must be kept as
## the parent, NOT mistaken for a document (which would drop the parent).
nested_frag="${test_dir}/nested-fragments.d"
mkdir --parents -- "${nested_frag}"
cat > "${nested_frag}/n.cdx.json" <<'EOF'
{"type":"application","name":"Parent","purl":"pkg:generic/parent@1","components":[{"type":"library","name":"sub","purl":"pkg:generic/sub@1"}]}
EOF
nested_out="${test_dir}/nested.cdx.json"
printf '%s' "${merge_base}" | "${merge_tool}" "${nested_frag}" > "${nested_out}"
check "merge-tool: nested-component fragment kept as parent" \
   "$(purl_count "${nested_out}" 'pkg:generic/parent@1')" "1"
check "merge-tool: nested sub-component not hoisted to top level" \
   "$(purl_count "${nested_out}" 'pkg:generic/sub@1')" "0"

## A dotfile fragment is ignored (matches the bash '*.cdx.json' gate).
dot_frag="${test_dir}/dot-fragments.d"
mkdir --parents -- "${dot_frag}"
cat > "${dot_frag}/.hidden.cdx.json" <<'EOF'
{"type":"application","name":"Hidden","purl":"pkg:generic/hidden@1"}
EOF
dot_out="${test_dir}/dot.cdx.json"
printf '%s' "${merge_base}" | "${merge_tool}" "${dot_frag}" > "${dot_out}"
check "merge-tool: dotfile fragment ignored" \
   "$(purl_count "${dot_out}" 'pkg:generic/hidden@1')" "0"

## bom-ref collision with a DIFFERENT component must fail closed, never emit two
## objects sharing a bom-ref nor silently drop one.
col_frag="${test_dir}/collide-fragments.d"
mkdir --parents -- "${col_frag}"
cat > "${col_frag}/c.cdx.json" <<'EOF'
{"type":"application","name":"Other","bom-ref":"shared-ref"}
EOF
col_base='{"bomFormat":"CycloneDX","components":[{"type":"library","name":"base","purl":"pkg:deb/debian/base@1","bom-ref":"shared-ref"}]}'
check "merge-tool: bom-ref collision (base) fails closed" \
   "$(merge_rc "${col_base}" "${col_frag}")" "1"

## Collision against the metadata root component's bom-ref is detected too.
meta_base='{"bomFormat":"CycloneDX","metadata":{"component":{"type":"operating-system","name":"Kicksecure","bom-ref":"root-ref"}},"components":[]}'
cat > "${col_frag}/c.cdx.json" <<'EOF'
{"type":"application","name":"Other","bom-ref":"root-ref"}
EOF
check "merge-tool: bom-ref collision (metadata root) fails closed" \
   "$(merge_rc "${meta_base}" "${col_frag}")" "1"
safe-rm --recursive --force -- "${col_frag}"

## The base SBOM is validated on the same footing as fragments: an internally
## inconsistent base (two components sharing a purl) is by definition not
## mergeable and fails closed, even with zero fragments. Guards the removal of
## the validation-skipping base-seed optimization (a silent pass before).
dupbase_frag="${test_dir}/dupbase-fragments.d"
mkdir --parents -- "${dupbase_frag}"
dupbase_purl='{"bomFormat":"CycloneDX","components":[{"type":"library","name":"bash","purl":"pkg:deb/debian/bash@5.2"},{"type":"library","name":"bash-rebuild","purl":"pkg:deb/debian/bash@5.2"}]}'
check "merge-tool: internally-duplicate base purl fails closed" \
   "$(merge_rc "${dupbase_purl}" "${dupbase_frag}")" "1"
## Same for a base component whose bom-ref duplicates the metadata root's.
dupbase_ref='{"bomFormat":"CycloneDX","metadata":{"component":{"type":"operating-system","name":"Kicksecure","bom-ref":"root-ref"}},"components":[{"type":"library","name":"x","bom-ref":"root-ref"}]}'
check "merge-tool: base component reusing the root bom-ref fails closed" \
   "$(merge_rc "${dupbase_ref}" "${dupbase_frag}")" "1"

## root_bom_ref / wire_root_dependencies: a fragment component carrying a bom-ref
## is wired into the metadata root component's dependency graph (dependsOn), so it
## is reachable rather than orphaned in components[].
wire_base='{"bomFormat":"CycloneDX","metadata":{"component":{"type":"operating-system","name":"Kicksecure","bom-ref":"root-ref"}},"components":[]}'
wire_frag="${test_dir}/wire-fragments.d"
mkdir --parents -- "${wire_frag}"
cat > "${wire_frag}/w.cdx.json" <<'EOF'
{"type":"application","name":"TB","bom-ref":"tb@1","purl":"pkg:generic/tb@1"}
EOF
wire_out="${test_dir}/wire.cdx.json"
printf '%s' "${wire_base}" | "${merge_tool}" "${wire_frag}" > "${wire_out}"
check "merge-tool: fragment ref wired into root dependsOn" \
   "$(jq -r 'any(.dependencies[]?; .ref=="root-ref" and ((.dependsOn // [])|index("tb@1") != null))' "${wire_out}")" "true"

## A fragment component WITHOUT a bom-ref cannot be referenced in a CycloneDX
## dependency graph: it is merged into components[] but left OUT of the root
## dependsOn (dependencies[] may be partial), never given a fabricated ref.
nobref_frag="${test_dir}/nobref-fragments.d"
mkdir --parents -- "${nobref_frag}"
cat > "${nobref_frag}/x.cdx.json" <<'EOF'
{"type":"library","name":"libfoo","purl":"pkg:generic/libfoo@1"}
EOF
nobref_out="${test_dir}/nobref.cdx.json"
printf '%s' "${wire_base}" | "${merge_tool}" "${nobref_frag}" > "${nobref_out}"
check "merge-tool: bom-ref-less fragment stays in components[]" \
   "$(purl_count "${nobref_out}" 'pkg:generic/libfoo@1')" "1"
check "merge-tool: bom-ref-less fragment not wired into root dependsOn" \
   "$(jq -r '[(.dependencies // [])[]|select(.ref=="root-ref")|(.dependsOn // [])[]]|length' "${nobref_out}")" "0"

## A scope=excluded fragment component (a build-time-only dependency) carries a
## bom-ref but MUST NOT enter the root runtime dependsOn -- a scanner must not read a
## build-only tool as shipped runtime attack surface. It stays in components[].
excl_frag="${test_dir}/excl-fragments.d"
mkdir --parents -- "${excl_frag}"
cat > "${excl_frag}/e.cdx.json" <<'EOF'
{"type":"library","name":"debhelper","version":"13","bom-ref":"pkg:deb/debian/debhelper@13#build-depends","purl":"pkg:deb/debian/debhelper@13","scope":"excluded"}
EOF
excl_out="${test_dir}/excl.cdx.json"
printf '%s' "${wire_base}" | "${merge_tool}" "${excl_frag}" > "${excl_out}"
check "merge-tool: excluded-scope fragment stays in components[]" \
   "$(purl_count "${excl_out}" 'pkg:deb/debian/debhelper@13')" "1"
check "merge-tool: excluded-scope fragment NOT wired into root dependsOn" \
   "$(jq -r '[(.dependencies // [])[]|select(.ref=="root-ref")|(.dependsOn // [])[]]|length' "${excl_out}")" "0"

## A metadata-less base has no root component to anchor the graph: wiring is a
## no-op and NO 'dependencies' array is fabricated (the component still merges).
nometa_base='{"bomFormat":"CycloneDX","components":[]}'
nometa_out="${test_dir}/nometa.cdx.json"
printf '%s' "${nometa_base}" | "${merge_tool}" "${wire_frag}" > "${nometa_out}"
check "merge-tool: metadata-less base gets no fabricated dependencies" \
   "$(jq -r 'has("dependencies")' "${nometa_out}")" "false"
check "merge-tool: metadata-less base still merges the component" \
   "$(purl_count "${nometa_out}" 'pkg:generic/tb@1')" "1"

## A document fragment carrying its OWN dependencies[] graph is refused (fail
## closed), never silently dropped: merging an integrated dependency graph is
## out of scope, so the data must not be discarded in silence.
intdeps_frag="${test_dir}/intdeps-fragments.d"
mkdir --parents -- "${intdeps_frag}"
cat > "${intdeps_frag}/d.cdx.json" <<'EOF'
{"bomFormat":"CycloneDX","components":[{"type":"application","name":"X","bom-ref":"x@1"}],"dependencies":[{"ref":"x@1","dependsOn":[]}]}
EOF
check "merge-tool: fragment carrying its own dependencies[] fails closed" \
   "$(merge_rc "${wire_base}" "${intdeps_frag}")" "1"

## bom-ref uniqueness is enforced against NESTED components on both sides: a
## fragment's nested child colliding with a base top-level ref, and a base's
## nested child colliding with a fragment's top-level ref, both fail closed.
nest_col_frag="${test_dir}/nestcol-fragments.d"
mkdir --parents -- "${nest_col_frag}"
cat > "${nest_col_frag}/n.cdx.json" <<'EOF'
{"type":"application","name":"Parent","bom-ref":"parent","components":[{"type":"library","name":"child","bom-ref":"shared"}]}
EOF
base_topref='{"bomFormat":"CycloneDX","components":[{"type":"library","name":"base","bom-ref":"shared"}]}'
check "merge-tool: fragment nested bom-ref collision fails closed" \
   "$(merge_rc "${base_topref}" "${nest_col_frag}")" "1"
cat > "${nest_col_frag}/n.cdx.json" <<'EOF'
{"type":"application","name":"New","bom-ref":"shared"}
EOF
base_nestref='{"bomFormat":"CycloneDX","components":[{"type":"application","name":"parent","bom-ref":"parent","components":[{"type":"library","name":"old","bom-ref":"shared"}]}]}'
check "merge-tool: base nested bom-ref collision fails closed" \
   "$(merge_rc "${base_nestref}" "${nest_col_frag}")" "1"
safe-rm --recursive --force -- "${nest_col_frag}"

## A component reusing a bom-ref already present is a duplicate and is rejected,
## even when byte-identical: dedup for idempotency was deliberately removed (the
## NOTE in sbom-fragment-merge -- a silent dedup could mask a component nested
## under a different one).
idem_frag="${test_dir}/idem-fragments.d"
mkdir --parents -- "${idem_frag}"
cat > "${idem_frag}/i.cdx.json" <<'EOF'
{"type":"application","name":"tool","bom-ref":"tool@1"}
EOF
idem_base='{"bomFormat":"CycloneDX","components":[{"type":"application","name":"tool","bom-ref":"tool@1"}]}'
check "merge-tool: component reusing a present bom-ref is rejected" \
   "$(merge_rc "${idem_base}" "${idem_frag}")" "1"

## A schema-valid empty name is accepted (CycloneDX requires name present+string,
## no minimum length).
emptyname_frag="${test_dir}/emptyname-fragments.d"
mkdir --parents -- "${emptyname_frag}"
printf '%s\n' '{"type":"application","name":"","purl":"pkg:generic/en@1"}' > "${emptyname_frag}/e.cdx.json"
check "merge-tool: empty-string name accepted" \
   "$(merge_rc "${merge_base}" "${emptyname_frag}")" "0"

## A non-UTF-8 fragment fails closed CLEANLY (no traceback).
utf_frag="${test_dir}/utf-fragments.d"
mkdir --parents -- "${utf_frag}"
nonutf8_byte=$'\377'
printf '%s' "{${nonutf8_byte}}" > "${utf_frag}/u.cdx.json"
check "merge-tool: non-UTF-8 fragment fails closed" \
   "$(merge_rc "${merge_base}" "${utf_frag}")" "1"

## A document component missing the required type/name fails closed.
notype_frag="${test_dir}/notype-fragments.d"
mkdir --parents -- "${notype_frag}"
printf '%s\n' '{"bomFormat":"CycloneDX","components":[{}]}' > "${notype_frag}/n.cdx.json"
check "merge-tool: component missing type/name fails closed" \
   "$(merge_rc "${merge_base}" "${notype_frag}")" "1"

## The non-standard NaN token (Python accepts it; it is not valid JSON) fails closed.
nan_frag="${test_dir}/nan-fragments.d"
mkdir --parents -- "${nan_frag}"
printf '%s\n' '{"type":"application","name":"N","version":NaN}' > "${nan_frag}/n.cdx.json"
check "merge-tool: NaN fragment fails closed" \
   "$(merge_rc "${merge_base}" "${nan_frag}")" "1"

## Fragments live in a root-only-writable dir (/usr/share/sbom/fragments.d), so a
## symlink there is root-created and trusted: sbom-fragment-merge follows it with
## no symlink check (by design). Pin the decision -- the target's content merges,
## exit 0; a regression to refusal would flip both checks.
link_frag="${test_dir}/link-fragments.d"
mkdir --parents -- "${link_frag}"
printf '%s\n' '{"type":"application","name":"S","purl":"pkg:generic/linked@1"}' > "${test_dir}/outside.json"
ln --symbolic -- "${test_dir}/outside.json" "${link_frag}/link.cdx.json"
link_out="${test_dir}/link.out.cdx.json"
link_rc=0
printf '%s' "${merge_base}" | "${merge_tool}" "${link_frag}" > "${link_out}" 2>/dev/null || link_rc=$?
check "merge-tool: symlinked fragment followed (root-owned dir, trusted)" "${link_rc}" "0"
check "merge-tool: symlinked fragment content merged" \
   "$(purl_count "${link_out}" 'pkg:generic/linked@1')" "1"

## Malformed fragment JSON is a HARD error (never a silently-incomplete SBOM).
bad_frag="${test_dir}/bad-fragments.d"
mkdir --parents -- "${bad_frag}"
printf '%s\n' '{ not json' > "${bad_frag}/bad.cdx.json"
check "merge-tool: malformed fragment fails closed (exit 1)" \
   "$(merge_rc "${merge_base}" "${bad_frag}")" "1"

## A missing/mistyped FRAGMENTS_DIR is misconfiguration -> fail closed, never a
## silently fragment-less (incomplete) SBOM. An existing EMPTY dir is NOT an
## error (zero fragments -> base-only); the empty-dir assert pins that the
## fail-closed guard does not over-reach into failing on empty.
missing_frag="${test_dir}/does-not-exist.d"
check "merge-tool: non-existent FRAGMENTS_DIR fails closed (exit 1)" \
   "$(merge_rc "${merge_base}" "${missing_frag}")" "1"
notdir_frag="${test_dir}/notdir.cdx.json"
printf '%s\n' 'not a directory' > "${notdir_frag}"
check "merge-tool: non-directory FRAGMENTS_DIR fails closed (exit 1)" \
   "$(merge_rc "${merge_base}" "${notdir_frag}")" "1"
emptydir_frag="${test_dir}/empty-direct.d"
mkdir --parents -- "${emptydir_frag}"
emptydir_out="${test_dir}/empty-direct.cdx.json"
emptydir_rc=0
printf '%s' "${merge_base}" | "${merge_tool}" "${emptydir_frag}" > "${emptydir_out}" 2>/dev/null \
   || emptydir_rc=$?
check "merge-tool: empty-but-existing dir succeeds (exit 0)" "${emptydir_rc}" "0"
check "merge-tool: empty-but-existing dir yields base-only (base survives)" \
   "$(purl_count "${emptydir_out}" 'pkg:deb/debian/bash@5.2')" "1"

## An existing-but-UNLISTABLE fragments dir must fail closed, never silently emit
## a fragment-less SBOM: Path.glob swallows a listdir OSError, so the tool lists
## via os.scandir which propagates it -> die. (Suite runs non-root per its
## contract; root bypasses the mode bits.)
noread_frag="${test_dir}/noread-fragments.d"
mkdir --parents -- "${noread_frag}"
printf '%s\n' '{"type":"application","name":"nr","purl":"pkg:generic/nr@1"}' > "${noread_frag}/n.cdx.json"
chmod 000 -- "${noread_frag}"
noread_rc="$(merge_rc "${merge_base}" "${noread_frag}")"
chmod 755 -- "${noread_frag}"
check "merge-tool: unlistable fragments dir fails closed (exit 1)" "${noread_rc}" "1"

## A special file (fifo/device) in the fragments dir is not guarded: the dir is
## root-only writable, so a non-regular entry is a packaging bug, not an attack
## vector, and sbom-fragment-merge does no file-type check (by design). dpkg does
## not ship fifos, so this cannot arise in production -- nothing to assert.

## --- #13: argument-count misuse exits nonzero (no IndexError, no silent success)
## Pre-fix the usage line was printed but execution continued: extra args merged
## using argv[1] and exited 0; zero args raised an IndexError. Both now exit
## nonzero, and the zero-arg path reports usage cleanly (no Python traceback).
extra_rc=0
printf '%s' "${merge_base}" | "${merge_tool}" "${empty_frag}" "${empty_frag}" >/dev/null 2>&1 \
   || extra_rc=$?
check "merge-tool: extra arguments exit nonzero (not silent success)" \
   "$(if [ "${extra_rc}" -ne 0 ]; then printf '%s' nonzero; else printf '%s' zero; fi)" "nonzero"
noarg_rc=0
noarg_err="$(printf '%s' "${merge_base}" | "${merge_tool}" 2>&1 >/dev/null)" || noarg_rc=$?
check "merge-tool: zero arguments exit nonzero" \
   "$(if [ "${noarg_rc}" -ne 0 ]; then printf '%s' nonzero; else printf '%s' zero; fi)" "nonzero"
check "merge-tool: zero arguments report usage, not a Python traceback" \
   "$(if [[ "${noarg_err}" == *Traceback* ]]; then printf '%s' traceback; else printf '%s' clean; fi)" "clean"

## --- #14: a base service's bom-ref is reserved; a fragment reusing it fails closed
## Services are passed through to the output, so a fragment component reusing a
## base service's bom-ref would emit two objects sharing one reference and
## violate BOM-wide 'bom-ref' uniqueness. Pre-fix service refs were never
## registered, so the collision went undetected (exit 0).
svc_base='{"bomFormat":"CycloneDX","services":[{"name":"API","bom-ref":"shared-svc"}],"components":[]}'
svc_frag="${test_dir}/svc-fragments.d"
mkdir --parents -- "${svc_frag}"
cat > "${svc_frag}/s.cdx.json" <<'EOF'
{"type":"application","name":"Dup","bom-ref":"shared-svc"}
EOF
check "merge-tool: fragment reusing a base service bom-ref fails closed" \
   "$(merge_rc "${svc_base}" "${svc_frag}")" "1"

## A NESTED service's bom-ref is reserved too.
svc_nested_base='{"bomFormat":"CycloneDX","services":[{"name":"Outer","bom-ref":"outer-svc","services":[{"name":"Inner","bom-ref":"inner-svc"}]}],"components":[]}'
cat > "${svc_frag}/s.cdx.json" <<'EOF'
{"type":"application","name":"Dup","bom-ref":"inner-svc"}
EOF
check "merge-tool: fragment reusing a nested service bom-ref fails closed" \
   "$(merge_rc "${svc_nested_base}" "${svc_frag}")" "1"

## A service-bearing base with NO collision still merges; the service survives.
svc_ok_frag="${test_dir}/svc-ok-fragments.d"
mkdir --parents -- "${svc_ok_frag}"
cat > "${svc_ok_frag}/s.cdx.json" <<'EOF'
{"type":"application","name":"Uniq","purl":"pkg:generic/uniq@1"}
EOF
svc_ok_out="${test_dir}/svc-ok.cdx.json"
svc_ok_rc=0
printf '%s' "${svc_base}" | "${merge_tool}" "${svc_ok_frag}" > "${svc_ok_out}" 2>/dev/null \
   || svc_ok_rc=$?
check "merge-tool: service-bearing base without collision still merges" "${svc_ok_rc}" "0"
check "merge-tool: base service survives the merge" \
   "$(jq -r '[.services[]?|select(.["bom-ref"]=="shared-svc")]|length' "${svc_ok_out}" 2>/dev/null)" "1"
check "merge-tool: the unique fragment component is present" \
   "$(purl_count "${svc_ok_out}" 'pkg:generic/uniq@1')" "1"

printf '%s\n' "" "${pass} pass, ${fail} fail, 0 skip"
if [ "${fail}" -ne 0 ]; then
   printf '%s\n' "FAILED"
   exit 1
fi
printf '%s\n' "OK"
