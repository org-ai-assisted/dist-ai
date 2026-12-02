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
    ## The excluded build-dep component whose bom-ref check 6 keeps out of the runtime
    ## graph (None if check 5 failed -- check 6 then reports its own failure, never crashes).
    build_dep = next(
        (one for one in build_deps if one.get("scope") == "excluded"), None
    )

    ## 6. A build dependency must NOT appear in the root's RUNTIME dependency graph
    ## (dependsOn), else a scanner treats a build-only tool as shipped runtime attack
    ## surface. The root's bom-ref AND its dependency node must EXIST -- a missing bom-ref
    ## (optional in CycloneDX 1.6) or an absent dependencies graph must FAIL, never let the
    ## invariant pass vacuously. The leak is matched by the build dep's ACTUAL bom-ref, not
    ## a name substring: an opaque-ref (UUID5/hash) emitter leaking it carries no name text.
    root_ref = document.get("metadata", {}).get("component", {}).get("bom-ref")
    check(
        root_ref is not None,
        "root component carries a bom-ref",
        "root component has no bom-ref (cannot verify its runtime dependency graph)",
    )
    root_entry = None
    if root_ref is not None:
        root_entry = next(
            (
                entry
                for entry in document.get("dependencies", [])
                if entry.get("ref") == root_ref
            ),
            None,
        )
    check(
        root_entry is not None,
        "root component has a dependencies graph entry",
        "no dependencies entry for the root component -- the build-dep leak check "
        "would pass vacuously",
    )
    depends_on = root_entry.get("dependsOn", []) if root_entry is not None else []
    build_dep_ref = build_dep.get("bom-ref") if build_dep is not None else None
    check(
        build_dep_ref is not None and build_dep_ref not in depends_on,
        "build dependency absent from root runtime dependsOn",
        f"build dependency bom-ref {build_dep_ref!r} leaked into root runtime "
        f"dependsOn: {depends_on}",
    )

    for fail_message in fails:
        print(f"FAIL: {fail_message}", file=sys.stderr)
    print(f"RESULT: {passes} pass, {len(fails)} fail, 0 skip")
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
