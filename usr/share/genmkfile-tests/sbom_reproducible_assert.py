#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Assert the genmkfile SBOM's reproducibility invariants for sbom_reproducible_test.sh.
## Standalone (not an inline 'python3 -c') per the R-193 style rule.
##
## Usage: sbom_reproducible_assert.py <run1.json> <run2.json> <source_date_epoch>

import json
import sys
from datetime import datetime, timezone


def main():
    run1_path, run2_path, source_date_epoch = sys.argv[1], sys.argv[2], sys.argv[3]
    with open(run1_path, "rb") as run1_file:
        run1_bytes = run1_file.read()
    with open(run2_path, "rb") as run2_file:
        run2_bytes = run2_file.read()
    document = json.loads(run1_bytes)

    passes = 0
    fails = []

    def check(condition, ok_message, fail_message):
        nonlocal passes
        if condition:
            print(f"PASS: {ok_message}")
            passes += 1
        else:
            fails.append(fail_message)

    ## 1. Byte-for-byte reproducible across runs.
    check(
        run1_bytes == run2_bytes,
        "SBOM byte-identical across two runs",
        "SBOM differs between runs (non-reproducible)",
    )

    ## 2. Timestamp equals the changelog release date (SOURCE_DATE_EPOCH), not wall-clock.
    expected_ts = datetime.fromtimestamp(
        int(source_date_epoch), tz=timezone.utc
    ).isoformat()
    got_ts = document["metadata"].get("timestamp", "")
    check(
        got_ts == expected_ts,
        f"timestamp from changelog date ({got_ts})",
        f"timestamp '{got_ts}' != changelog-derived '{expected_ts}' (wall-clock or absent?)",
    )

    ## 3. Every component -- root and deps -- typed 'library'.
    types = [document["metadata"]["component"]["type"]] + [
        component["type"] for component in document.get("components", [])
    ]
    non_library = [one_type for one_type in types if one_type != "library"]
    check(
        not non_library,
        "all components typed library (uniform)",
        f"component(s) not typed library: {non_library}",
    )

    ## 4. No random serialNumber.
    check(
        "serialNumber" not in document,
        "no serialNumber (reproducible)",
        "serialNumber present (non-reproducible)",
    )

    ## 5. Build-Depends emitted as scope=excluded component(s) (build-supply-chain
    ## transparency without runtime false positives). FAILS on the pre-change emitter,
    ## which emitted no build-dependency component at all -- true regression. EVERY
    ## debhelper-compat instance must be excluded: a duplicate UNLABELED component (scope
    ## defaults to "required" in CycloneDX 1.6) would otherwise re-admit the build tool as
    ## shipped runtime surface, so inspect all instances, not just the first.
    components = document.get("components", [])
    build_deps = [one for one in components if one.get("name") == "debhelper-compat"]
    check(
        bool(build_deps)
        and all(one.get("scope") == "excluded" for one in build_deps),
        "Build-Depends 'debhelper-compat' present, every instance scope=excluded",
        "Build-Depends 'debhelper-compat' missing or an instance not scope=excluded "
        f"(got: {build_deps})",
    )
    ## 6. NO build dependency may appear in the root's RUNTIME dependency graph -- the set of
    ## components REACHABLE from the root via dependsOn edges, DIRECT or TRANSITIVE: a scanner
    ## treats everything reachable from the root as shipped runtime attack surface, so a build
    ## tool pulled in through an intermediate runtime dep leaks just as a direct edge does.
    ## Matched by the build deps' ACTUAL bom-refs (an opaque UUID5/hash ref carries no name
    ## text), across EVERY excluded instance and EVERY dependencies entry. The root's bom-ref
    ## AND a dependencies entry for it must EXIST -- a missing bom-ref (optional in CycloneDX
    ## 1.6) or an absent graph must FAIL, never pass vacuously. dependsOn is coerced ROBUSTLY so
    ## a malformed SBOM neither crashes before the RESULT line nor sneaks a leak past the check:
    ## JSON null -> [] (nothing declared); a bare string -> that one ref (NOT iterated as its
    ## characters, which `set.update` would do, missing an exact-ref leak); a non-list of any
    ## other type -> []; a non-string element dropped (never an unhashable-list TypeError).
    root_ref = document.get("metadata", {}).get("component", {}).get("bom-ref")
    check(
        root_ref is not None,
        "root component carries a bom-ref",
        "root component has no bom-ref (cannot verify its runtime dependency graph)",
    )
    ## Coerce to a list as robustly as dependsOn below: a truthy NON-list
    ## "dependencies" (e.g. a scalar) would otherwise crash the iterations.
    deps_graph = document.get("dependencies")
    if not isinstance(deps_graph, list):
        deps_graph = []

    ## A dependsOn edge-set must be a LIST of string refs (CycloneDX), a bare string (one ref),
    ## or absent/null (nothing declared). ANY other shape is unverifiable: deps_of silently
    ## coerces it to [] and would DROP a leak edge expressed that way, so the graph fails closed.
    ##   - a LIST with a non-string member ({"ref": x}, a nested list, ...): the bad member is
    ##     dropped, hiding its edge;
    ##   - a dict or a scalar dependsOn (NOT a list, NOT a string): the whole edge-set is dropped.
    def dependson_malformed(raw):
        if raw is None or isinstance(raw, str):
            return False
        if isinstance(raw, list):
            return any(not isinstance(one, str) for one in raw)
        return True

    ## Every dependencies ENTRY must itself be well-formed, else the graph is unverifiable and must
    ## fail closed. deps_of / root_has_entry both guard `isinstance(entry, dict)` and match on
    ## `entry.get("ref")`, so a NON-dict entry (a bare list / scalar) or a dict with a NON-STRING or
    ## EMPTY ref is SILENTLY skipped -- and a skipped entry could be the root's own edge-set, making
    ## the BFS under-reach and the leak check pass VACUOUSLY (fail-open). Flag any such entry.
    def entry_malformed(entry):
        if not isinstance(entry, dict):
            return True
        ref = entry.get("ref")
        if not isinstance(ref, str) or not ref:
            return True
        return dependson_malformed(entry.get("dependsOn"))

    graph_malformed = any(entry_malformed(entry) for entry in deps_graph)

    def deps_of(ref):
        ## Union of the dependsOn of EVERY dependencies entry for <ref>, each coerced to a list
        ## of string refs. A duplicate entry for the same ref cannot hide a leak in a second copy.
        found: set[str] = set()
        for entry in deps_graph:
            if not isinstance(entry, dict) or entry.get("ref") != ref:
                continue
            raw = entry.get("dependsOn") or []
            if isinstance(raw, str):
                raw = [raw]
            elif not isinstance(raw, list):
                raw = []
            found.update(one for one in raw if isinstance(one, str))
        return found

    root_has_entry = root_ref is not None and any(
        isinstance(entry, dict) and entry.get("ref") == root_ref for entry in deps_graph
    )
    check(
        root_has_entry,
        "root component has a dependencies graph entry",
        "no dependencies entry for the root component -- the build-dep leak check "
        "would pass vacuously",
    )
    ## BFS the runtime closure reachable from the root (the root itself excluded).
    reachable: set[str] = set()
    if root_ref is not None:
        frontier = [root_ref]
        while frontier:
            for nxt in deps_of(frontier.pop()):
                if nxt not in reachable:
                    reachable.add(nxt)
                    frontier.append(nxt)
    excluded_refs = [
        one.get("bom-ref") for one in build_deps if one.get("scope") == "excluded"
    ]
    ## A usable excluded bom-ref is a NON-EMPTY STRING: absent (None), empty "", or a
    ## non-string (int/dict -- a dict would even crash the `in` test) cannot be matched
    ## against the reachable set, so it is UNVERIFIABLE and must fail closed.
    usable_refs = [ref for ref in excluded_refs if isinstance(ref, str) and ref]
    missing_ref = len(usable_refs) != len(excluded_refs)
    leaked = sorted(ref for ref in usable_refs if ref in reachable)
    check(
        bool(excluded_refs) and not missing_ref and not leaked and not graph_malformed,
        "every build dependency absent from the root runtime dependency closure",
        (
            f"build dependency bom-ref(s) reachable in the root runtime graph: {leaked}"
            if leaked
            else "the dependencies graph is malformed (bad entry or non-string ref) -- graph unverifiable"
            if graph_malformed
            else f"an excluded build dependency has no usable bom-ref (cannot verify): {excluded_refs}"
            if missing_ref
            else "no excluded build dependency component to verify"
        ),
    )

    for fail_message in fails:
        print(f"FAIL: {fail_message}", file=sys.stderr)
    print(f"RESULT: {passes} pass, {len(fails)} fail, 0 skip")
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
