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
    ## 6. NO build dependency may appear in the root's RUNTIME dependency graph (dependsOn),
    ## else a scanner treats a build-only tool as shipped runtime attack surface. Matched by the
    ## build deps' ACTUAL bom-refs (an opaque UUID5/hash ref carries no name text), across EVERY
    ## excluded instance and EVERY root dependencies entry -- a SECOND excluded component, or a
    ## SECOND entry for the root ref, must not smuggle a leak past a first-only check. The root's
    ## bom-ref AND a dependencies graph entry for it must EXIST -- a missing bom-ref (optional in
    ## CycloneDX 1.6) or an absent graph must FAIL, never pass vacuously. A present-but-null
    ## dependencies / dependsOn (JSON null) coerces to [] -- "nothing declared", not a TypeError
    ## crash before the RESULT line.
    root_ref = document.get("metadata", {}).get("component", {}).get("bom-ref")
    check(
        root_ref is not None,
        "root component carries a bom-ref",
        "root component has no bom-ref (cannot verify its runtime dependency graph)",
    )
    deps_graph = document.get("dependencies") or []
    root_entries = (
        [
            entry
            for entry in deps_graph
            if isinstance(entry, dict) and entry.get("ref") == root_ref
        ]
        if root_ref is not None
        else []
    )
    check(
        bool(root_entries),
        "root component has a dependencies graph entry",
        "no dependencies entry for the root component -- the build-dep leak check "
        "would pass vacuously",
    )
    depends_on: set[str] = set()
    for entry in root_entries:
        depends_on.update(entry.get("dependsOn") or [])
    excluded_refs = [
        one.get("bom-ref") for one in build_deps if one.get("scope") == "excluded"
    ]
    missing_ref = any(ref is None for ref in excluded_refs)
    leaked = sorted(ref for ref in excluded_refs if ref is not None and ref in depends_on)
    check(
        bool(excluded_refs) and not missing_ref and not leaked,
        "every build dependency absent from root runtime dependsOn",
        (
            f"build dependency bom-ref(s) leaked into root runtime dependsOn: {leaked}"
            if leaked
            else f"an excluded build dependency has no bom-ref (cannot verify): {excluded_refs}"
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
