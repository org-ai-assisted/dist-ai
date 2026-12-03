#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Negative-input regression for sbom_reproducible_assert.py checks 5 + 6. The sibling
## sbom_reproducible_test.sh drives the REAL emitter on a GOOD package (the assert passes);
## this feeds the assert crafted BAD SBOMs that each trip exactly one defect the hardening
## closed, so the assert's defect-detection cannot silently rot into a false green:
##   F1 -- no root dependency graph must FAIL check 6 (was a vacuous pass: depends_on=[])
##   F2 -- build dep leaked under an OPAQUE bom-ref must FAIL (was a name-substring miss)
##   F3 -- a duplicate UNLABELED debhelper-compat component must FAIL check 5 (next() took
##         only the first, excluded one; the unlabeled one defaults scope=required in 1.6)
##   F4 -- a root with NO bom-ref must NOT crash: report a check failure and still print
##         RESULT (was a KeyError that aborted before RESULT, dropping every diagnostic)
## Each fixture passes checks 1-4 so only the target defect decides the outcome -- a true
## canary: it PASSES (or, F4, crashes WITHOUT a RESULT line) on the pre-hardening assert and
## FAILS cleanly on the fixed one. python3 is always present (genmkfile Depends) -> no skip.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

## Drive the REAL sibling assert (no copy), resolved beside this test.
test_dir="$(dirname -- "$(readlink --canonicalize -- "${BASH_SOURCE[0]}")")"
assert_py="${test_dir}/sbom_reproducible_assert.py"
if [ ! -x "${assert_py}" ]; then
  printf '%s\n' "FATAL: sbom_reproducible_assert.py not found/executable beside the test: ${assert_py}" >&2
  exit 1
fi

workdir="$(mktemp --directory)"
cleanup() { safe-rm --recursive --force -- "${workdir}"; }
trap cleanup EXIT

## epoch 0 -> the assert's expected timestamp 1970-01-01T00:00:00+00:00, which every fixture
## embeds verbatim in metadata.timestamp so check 2 passes and only the target defect decides.
epoch=0

test_failures=0
pass_count=0
pass() { pass_count=$(( pass_count + 1 )); printf '%s\n' "PASS: $*"; }
fail() { test_failures=$(( test_failures + 1 )); printf '%s\n' "FAIL: $*" >&2; }

## Run the assert on a fixture (same bytes for run1+run2 so check 1 passes). Captures rc + stdout.
assert_rc=0
assert_out=''
run_assert() {
  local fixture="$1"
  cp -- "${fixture}" "${workdir}/run1.json"
  cp -- "${fixture}" "${workdir}/run2.json"
  assert_rc=0
  assert_out="$("${assert_py}" "${workdir}/run1.json" "${workdir}/run2.json" "${epoch}" 2>/dev/null)" \
    || assert_rc="$?"
}

## --- F1: no root dependency graph -> check 6 must FAIL (not vacuously pass) ---
cat > "${workdir}/f1.json" <<'EOF'
{
  "metadata": {
    "timestamp": "1970-01-01T00:00:00+00:00",
    "component": {"type": "library", "name": "demo", "bom-ref": "root-ref"}
  },
  "components": [
    {"type": "library", "name": "debhelper-compat", "scope": "excluded", "bom-ref": "bd-ref"},
    {"type": "library", "name": "bash", "bom-ref": "bash-ref"}
  ]
}
EOF
run_assert "${workdir}/f1.json"
if [ "${assert_rc}" -ne 0 ]; then
  pass "F1: a missing root dependency graph FAILS the assert (no vacuous check-6 pass)"
else
  fail "F1: the assert PASSED an SBOM with no root dependency graph (vacuous check 6 still live)"
fi

## --- F2: build dep leaked into root dependsOn under an OPAQUE bom-ref -> check 6 must FAIL ---
cat > "${workdir}/f2.json" <<'EOF'
{
  "metadata": {
    "timestamp": "1970-01-01T00:00:00+00:00",
    "component": {"type": "library", "name": "demo", "bom-ref": "root-ref"}
  },
  "components": [
    {"type": "library", "name": "debhelper-compat", "scope": "excluded", "bom-ref": "urn:uuid:11111111-1111-1111-1111-111111111111"},
    {"type": "library", "name": "bash", "bom-ref": "bash-ref"}
  ],
  "dependencies": [
    {"ref": "root-ref", "dependsOn": ["bash-ref", "urn:uuid:11111111-1111-1111-1111-111111111111"]}
  ]
}
EOF
run_assert "${workdir}/f2.json"
if [ "${assert_rc}" -ne 0 ]; then
  pass "F2: a build dep leaked under an opaque bom-ref FAILS the assert (bom-ref match, not substring)"
else
  fail "F2: the assert PASSED an opaque-ref build-dep leak (substring-only check 6 still live)"
fi

## --- F3: duplicate UNLABELED debhelper-compat component -> check 5 must FAIL ---
cat > "${workdir}/f3.json" <<'EOF'
{
  "metadata": {
    "timestamp": "1970-01-01T00:00:00+00:00",
    "component": {"type": "library", "name": "demo", "bom-ref": "root-ref"}
  },
  "components": [
    {"type": "library", "name": "debhelper-compat", "scope": "excluded", "bom-ref": "bd-ref-1"},
    {"type": "library", "name": "debhelper-compat", "bom-ref": "bd-ref-2"},
    {"type": "library", "name": "bash", "bom-ref": "bash-ref"}
  ],
  "dependencies": [
    {"ref": "root-ref", "dependsOn": ["bash-ref"]}
  ]
}
EOF
run_assert "${workdir}/f3.json"
if [ "${assert_rc}" -ne 0 ]; then
  pass "F3: a second UNLABELED debhelper-compat component FAILS check 5 (all instances inspected)"
else
  fail "F3: the assert PASSED a duplicate unlabeled build-dep component (next()-first check 5 still live)"
fi

## --- F4: root with NO bom-ref must fail-clean WITH a RESULT line, not crash ---
cat > "${workdir}/f4.json" <<'EOF'
{
  "metadata": {
    "timestamp": "1970-01-01T00:00:00+00:00",
    "component": {"type": "library", "name": "demo"}
  },
  "components": [
    {"type": "library", "name": "debhelper-compat", "scope": "excluded", "bom-ref": "bd-ref"},
    {"type": "library", "name": "bash", "bom-ref": "bash-ref"}
  ],
  "dependencies": [
    {"ref": "root-ref", "dependsOn": ["bash-ref"]}
  ]
}
EOF
run_assert "${workdir}/f4.json"
if [ "${assert_rc}" -ne 0 ] && grep --quiet '^RESULT:' <<< "${assert_out}"; then
  pass "F4: a root with no bom-ref reports a clean failure WITH the RESULT line (no KeyError crash)"
else
  fail "F4: missing-bom-ref did not fail-clean (rc=${assert_rc}; a pre-fix KeyError aborts before RESULT)"
fi

## --- F5: a SECOND excluded debhelper-compat whose bom-ref leaks -> check 6 must FAIL ---
cat > "${workdir}/f5.json" <<'EOF'
{
  "metadata": {
    "timestamp": "1970-01-01T00:00:00+00:00",
    "component": {"type": "library", "name": "demo", "bom-ref": "root-ref"}
  },
  "components": [
    {"type": "library", "name": "debhelper-compat", "scope": "excluded", "bom-ref": "bd-ref-1"},
    {"type": "library", "name": "debhelper-compat", "scope": "excluded", "bom-ref": "bd-ref-2"},
    {"type": "library", "name": "bash", "bom-ref": "bash-ref"}
  ],
  "dependencies": [
    {"ref": "root-ref", "dependsOn": ["bash-ref", "bd-ref-2"]}
  ]
}
EOF
run_assert "${workdir}/f5.json"
if [ "${assert_rc}" -ne 0 ]; then
  pass "F5: a leak from a SECOND excluded build-dep FAILS check 6 (all excluded instances inspected)"
else
  fail "F5: the assert PASSED a second-excluded-dep leak (next()-first check 6 still live)"
fi

## --- F6: a DUPLICATE root-ref dependencies entry leaking a build dep -> check 6 must FAIL ---
cat > "${workdir}/f6.json" <<'EOF'
{
  "metadata": {
    "timestamp": "1970-01-01T00:00:00+00:00",
    "component": {"type": "library", "name": "demo", "bom-ref": "root-ref"}
  },
  "components": [
    {"type": "library", "name": "debhelper-compat", "scope": "excluded", "bom-ref": "bd-ref"},
    {"type": "library", "name": "bash", "bom-ref": "bash-ref"}
  ],
  "dependencies": [
    {"ref": "root-ref", "dependsOn": ["bash-ref"]},
    {"ref": "root-ref", "dependsOn": ["bd-ref"]}
  ]
}
EOF
run_assert "${workdir}/f6.json"
if [ "${assert_rc}" -ne 0 ]; then
  pass "F6: a leak in a SECOND root-ref dependencies entry FAILS check 6 (all root entries aggregated)"
else
  fail "F6: the assert PASSED a leak hidden in a duplicate root dependencies entry (first-entry-only still live)"
fi

## --- F7: JSON null dependsOn must coerce to [] (no runtime deps) -> RESULT, never a crash ---
cat > "${workdir}/f7.json" <<'EOF'
{
  "metadata": {
    "timestamp": "1970-01-01T00:00:00+00:00",
    "component": {"type": "library", "name": "demo", "bom-ref": "root-ref"}
  },
  "components": [
    {"type": "library", "name": "debhelper-compat", "scope": "excluded", "bom-ref": "bd-ref"}
  ],
  "dependencies": [
    {"ref": "root-ref", "dependsOn": null}
  ]
}
EOF
run_assert "${workdir}/f7.json"
## The null-dependsOn fixture is VALID (nothing leaked) -> the assert must PASS (rc 0), not merely
## reach RESULT: a rc-1 rejection that still prints RESULT would wrongly read as handled here.
if [ "${assert_rc}" -eq 0 ] && grep --quiet '^RESULT:' <<< "${assert_out}"; then
  pass "F7: a JSON null dependsOn coerces to [] and the valid SBOM PASSES (rc 0, no TypeError crash)"
else
  fail "F7: a null dependsOn did not pass clean (rc=${assert_rc}; pre-fix 'in None' crash or wrong rejection)"
fi

## --- F8: JSON null dependencies must fail-clean WITH a RESULT line, not crash or pass vacuously ---
cat > "${workdir}/f8.json" <<'EOF'
{
  "metadata": {
    "timestamp": "1970-01-01T00:00:00+00:00",
    "component": {"type": "library", "name": "demo", "bom-ref": "root-ref"}
  },
  "components": [
    {"type": "library", "name": "debhelper-compat", "scope": "excluded", "bom-ref": "bd-ref"}
  ],
  "dependencies": null
}
EOF
run_assert "${workdir}/f8.json"
if [ "${assert_rc}" -ne 0 ] && grep --quiet '^RESULT:' <<< "${assert_out}"; then
  pass "F8: a JSON null dependencies fails-clean WITH the RESULT line (no vacuous pass, no crash)"
else
  fail "F8: null dependencies did not fail-clean (rc=${assert_rc}; pre-fix 'for ... in None' crash or vacuous pass)"
fi

## --- F9: a SCALAR dependsOn that IS the leaked ref -> check 6 must FAIL (not char-iterate) ---
cat > "${workdir}/f9.json" <<'EOF'
{
  "metadata": {
    "timestamp": "1970-01-01T00:00:00+00:00",
    "component": {"type": "library", "name": "demo", "bom-ref": "bd-ref"}
  },
  "components": [
    {"type": "library", "name": "debhelper-compat", "scope": "excluded", "bom-ref": "bd-ref"}
  ],
  "dependencies": [
    {"ref": "bd-ref", "dependsOn": "bd-ref"}
  ]
}
EOF
run_assert "${workdir}/f9.json"
if [ "${assert_rc}" -ne 0 ]; then
  pass "F9: a scalar dependsOn equal to the leaked ref FAILS check 6 (coerced to one ref, not characters)"
else
  fail "F9: the assert PASSED a scalar-dependsOn leak (set.update char-iteration still live)"
fi

## --- F10: a TRANSITIVE build-dep edge (root -> bash -> bd) -> check 6 must FAIL ---
cat > "${workdir}/f10.json" <<'EOF'
{
  "metadata": {
    "timestamp": "1970-01-01T00:00:00+00:00",
    "component": {"type": "library", "name": "demo", "bom-ref": "root-ref"}
  },
  "components": [
    {"type": "library", "name": "debhelper-compat", "scope": "excluded", "bom-ref": "bd-ref"},
    {"type": "library", "name": "bash", "bom-ref": "bash-ref"}
  ],
  "dependencies": [
    {"ref": "root-ref", "dependsOn": ["bash-ref"]},
    {"ref": "bash-ref", "dependsOn": ["bd-ref"]}
  ]
}
EOF
run_assert "${workdir}/f10.json"
if [ "${assert_rc}" -ne 0 ]; then
  pass "F10: a build dep reachable TRANSITIVELY from root FAILS check 6 (full closure, not direct-only)"
else
  fail "F10: the assert PASSED a transitive build-dep leak (direct-edge-only check 6 still live)"
fi

## --- F11: a non-list (scalar int) dependsOn must coerce to [] -> RESULT, never a crash ---
cat > "${workdir}/f11.json" <<'EOF'
{
  "metadata": {
    "timestamp": "1970-01-01T00:00:00+00:00",
    "component": {"type": "library", "name": "demo", "bom-ref": "root-ref"}
  },
  "components": [
    {"type": "library", "name": "debhelper-compat", "scope": "excluded", "bom-ref": "bd-ref"}
  ],
  "dependencies": [
    {"ref": "root-ref", "dependsOn": 1}
  ]
}
EOF
run_assert "${workdir}/f11.json"
if grep --quiet '^RESULT:' <<< "${assert_out}"; then
  pass "F11: a non-list dependsOn coerces to [] and reaches RESULT (no 'int not iterable' crash)"
else
  fail "F11: a non-list dependsOn crashed before RESULT (pre-fix 'or []'-only coercion still live)"
fi

## --- F12: a TRUTHY non-list (scalar) dependencies must fail-clean WITH RESULT, not crash ---
cat > "${workdir}/f12.json" <<'EOF'
{
  "metadata": {
    "timestamp": "1970-01-01T00:00:00+00:00",
    "component": {"type": "library", "name": "demo", "bom-ref": "root-ref"}
  },
  "components": [
    {"type": "library", "name": "debhelper-compat", "scope": "excluded", "bom-ref": "bd-ref"}
  ],
  "dependencies": 1
}
EOF
run_assert "${workdir}/f12.json"
if [ "${assert_rc}" -ne 0 ] && grep --quiet '^RESULT:' <<< "${assert_out}"; then
  pass "F12: a truthy non-list dependencies fails-clean WITH the RESULT line (no 'in 1' crash)"
else
  fail "F12: a scalar dependencies did not fail-clean (rc=${assert_rc}; pre-fix 'or []'-only coercion crashes)"
fi

## --- F13: a non-string (int) excluded bom-ref is UNVERIFIABLE -> check 6 must FAIL ---
cat > "${workdir}/f13.json" <<'EOF'
{
  "metadata": {
    "timestamp": "1970-01-01T00:00:00+00:00",
    "component": {"type": "library", "name": "demo", "bom-ref": "root-ref"}
  },
  "components": [
    {"type": "library", "name": "debhelper-compat", "scope": "excluded", "bom-ref": 1},
    {"type": "library", "name": "bash", "bom-ref": "bash-ref"}
  ],
  "dependencies": [
    {"ref": "root-ref", "dependsOn": ["bash-ref"]}
  ]
}
EOF
run_assert "${workdir}/f13.json"
if [ "${assert_rc}" -ne 0 ] && grep --quiet '^RESULT:' <<< "${assert_out}"; then
  pass "F13: a non-string excluded bom-ref fails CLEAN WITH RESULT (not matchable, not a vacuous pass, no crash)"
else
  fail "F13: an int excluded bom-ref did not fail-clean (rc=${assert_rc}; a pass or a pre-RESULT crash both fail here)"
fi

## --- F14: an EMPTY "" excluded bom-ref is UNVERIFIABLE -> check 6 must FAIL ---
cat > "${workdir}/f14.json" <<'EOF'
{
  "metadata": {
    "timestamp": "1970-01-01T00:00:00+00:00",
    "component": {"type": "library", "name": "demo", "bom-ref": "root-ref"}
  },
  "components": [
    {"type": "library", "name": "debhelper-compat", "scope": "excluded", "bom-ref": ""},
    {"type": "library", "name": "bash", "bom-ref": "bash-ref"}
  ],
  "dependencies": [
    {"ref": "root-ref", "dependsOn": ["bash-ref"]}
  ]
}
EOF
run_assert "${workdir}/f14.json"
if [ "${assert_rc}" -ne 0 ] && grep --quiet '^RESULT:' <<< "${assert_out}"; then
  pass "F14: an empty-string excluded bom-ref fails CLEAN WITH RESULT (not None, but unusable; no crash)"
else
  fail "F14: an empty-string excluded bom-ref did not fail-clean (rc=${assert_rc}; a pass or a pre-RESULT crash both fail here)"
fi

## --- F15: a dict excluded bom-ref must fail-clean WITH RESULT, not crash on `in` ---
cat > "${workdir}/f15.json" <<'EOF'
{
  "metadata": {
    "timestamp": "1970-01-01T00:00:00+00:00",
    "component": {"type": "library", "name": "demo", "bom-ref": "root-ref"}
  },
  "components": [
    {"type": "library", "name": "debhelper-compat", "scope": "excluded", "bom-ref": {"x": 1}},
    {"type": "library", "name": "bash", "bom-ref": "bash-ref"}
  ],
  "dependencies": [
    {"ref": "root-ref", "dependsOn": ["bash-ref"]}
  ]
}
EOF
run_assert "${workdir}/f15.json"
if [ "${assert_rc}" -ne 0 ] && grep --quiet '^RESULT:' <<< "${assert_out}"; then
  pass "F15: a dict excluded bom-ref fails-clean WITH RESULT (no unhashable 'in' crash)"
else
  fail "F15: a dict excluded bom-ref did not fail-clean (rc=${assert_rc}; pre-fix TypeError aborts before RESULT)"
fi

## --- F16: a non-string dependsOn LIST member hiding a leak edge -> check 6 must FAIL ---
cat > "${workdir}/f16.json" <<'EOF'
{
  "metadata": {
    "timestamp": "1970-01-01T00:00:00+00:00",
    "component": {"type": "library", "name": "demo", "bom-ref": "root-ref"}
  },
  "components": [
    {"type": "library", "name": "debhelper-compat", "scope": "excluded", "bom-ref": "bd-ref"},
    {"type": "library", "name": "bash", "bom-ref": "bash-ref"}
  ],
  "dependencies": [
    {"ref": "root-ref", "dependsOn": [{"ref": "bd-ref"}, "bash-ref"]}
  ]
}
EOF
run_assert "${workdir}/f16.json"
if [ "${assert_rc}" -ne 0 ] && grep --quiet '^RESULT:' <<< "${assert_out}"; then
  pass "F16: a non-string dependsOn member makes the graph unverifiable -> FAIL CLEAN WITH RESULT (no dropped leak edge, no crash)"
else
  fail "F16: a dict dependsOn member did not fail-clean (rc=${assert_rc}; a pass or a pre-RESULT crash both fail here)"
fi

## --- F17: a dependsOn that is a DICT (not a list) must make the graph unverifiable -> check 6 FAIL
## Distinct from F16 (a list with a dict MEMBER): here dependsOn ITSELF is a dict, so deps_of coerces
## the whole edge-set to [] and would DROP a leak edge expressed that way. CANARY: the pre-fix
## graph_malformed only inspected a dependsOn LIST, so a dict dependsOn passed vacuously (8 pass, 0 fail).
cat > "${workdir}/f17.json" <<'EOF'
{
  "metadata": {
    "timestamp": "1970-01-01T00:00:00+00:00",
    "component": {"type": "library", "name": "demo", "bom-ref": "root-ref"}
  },
  "components": [
    {"type": "library", "name": "debhelper-compat", "scope": "excluded", "bom-ref": "bd-ref"}
  ],
  "dependencies": [
    {"ref": "root-ref", "dependsOn": {"ref": "bd-ref"}}
  ]
}
EOF
run_assert "${workdir}/f17.json"
if [ "${assert_rc}" -ne 0 ] && grep --quiet '^RESULT:' <<< "${assert_out}"; then
  pass "F17: a dict dependsOn (not a list) makes the graph unverifiable -> FAIL CLEAN WITH RESULT"
else
  fail "F17: a dict dependsOn did not fail-clean (rc=${assert_rc}; pre-fix list-only graph_malformed passes vacuously)"
fi

## --- F18: a NON-DICT dependencies entry (a bare list) makes the graph unverifiable -> check 6 FAIL
## deps_of / root_has_entry both guard `isinstance(entry, dict)`, so a non-dict entry is SILENTLY
## skipped -- it could be the root's own edge-set, making the BFS under-reach and the leak pass
## vacuously. CANARY: the pre-fix graph_malformed only inspected dict entries, so the valid root
## entry made the whole SBOM pass clean (rc 0) despite the junk entry.
cat > "${workdir}/f18.json" <<'EOF'
{
  "metadata": {
    "timestamp": "1970-01-01T00:00:00+00:00",
    "component": {"type": "library", "name": "demo", "bom-ref": "root-ref"}
  },
  "components": [
    {"type": "library", "name": "debhelper-compat", "scope": "excluded", "bom-ref": "bd-ref"},
    {"type": "library", "name": "bash", "bom-ref": "bash-ref"}
  ],
  "dependencies": [
    {"ref": "root-ref", "dependsOn": ["bash-ref"]},
    ["bd-ref"]
  ]
}
EOF
run_assert "${workdir}/f18.json"
if [ "${assert_rc}" -ne 0 ] && grep --quiet '^RESULT:' <<< "${assert_out}"; then
  pass "F18: a non-dict dependencies entry makes the graph unverifiable -> FAIL CLEAN WITH RESULT"
else
  fail "F18: a non-dict dependencies entry did not fail-clean (rc=${assert_rc}; pre-fix dict-only graph_malformed passes vacuously)"
fi

## --- F19: a dependencies entry with a NON-STRING ref HIDES a leak edge -> check 6 FAIL
## The entry {"ref": 123, "dependsOn": ["bd-ref"]} declares the excluded bd-ref as a runtime edge, but
## deps_of matches on `entry.get("ref") == ref` (a str), so a non-str ref never matches and the edge is
## DROPPED. CANARY: pre-fix graph_malformed inspected only dependsOn shape (here a clean list), so the
## leak was invisible and the SBOM passed (rc 0).
cat > "${workdir}/f19.json" <<'EOF'
{
  "metadata": {
    "timestamp": "1970-01-01T00:00:00+00:00",
    "component": {"type": "library", "name": "demo", "bom-ref": "root-ref"}
  },
  "components": [
    {"type": "library", "name": "debhelper-compat", "scope": "excluded", "bom-ref": "bd-ref"},
    {"type": "library", "name": "bash", "bom-ref": "bash-ref"}
  ],
  "dependencies": [
    {"ref": "root-ref", "dependsOn": ["bash-ref"]},
    {"ref": 123, "dependsOn": ["bd-ref"]}
  ]
}
EOF
run_assert "${workdir}/f19.json"
if [ "${assert_rc}" -ne 0 ] && grep --quiet '^RESULT:' <<< "${assert_out}"; then
  pass "F19: a non-string entry ref makes the graph unverifiable -> FAIL CLEAN WITH RESULT (dropped leak edge caught)"
else
  fail "F19: a non-string entry ref did not fail-clean (rc=${assert_rc}; pre-fix ref-shape-blind graph_malformed hides the leak)"
fi

if [ "${test_failures}" -ne 0 ]; then
  printf '%s\n' "FAILED: ${test_failures} assertion(s) (${pass_count} passed)." >&2
  exit 1
fi
printf '%s\n' "OK: sbom assert negative-input regressions (${pass_count} assertions)."
