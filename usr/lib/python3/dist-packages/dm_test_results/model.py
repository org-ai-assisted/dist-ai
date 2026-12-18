## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""Single source of truth for the per-run result.json schema (dm-test-result/v1).

The shape follows the cross-ecosystem test-report convention (CTRF envelope:
schema tag + explicit per-status summary counts + a steps[] array; epoch-second
timestamps; {name, mediaType, path} attachments), tightened with the honest enum
of richer runners (Allure/GitLab keep `broken` distinct from `failed`, and carry
an explicit `unknown`), plus a `stage`/`stop` split so a crashed or truncated run
is STRUCTURALLY detectable rather than silently green.

No-false-green invariants this module enforces:
  - A step `status` is REQUIRED and defaults to `unknown`. `passed` is never the
    absent/implied state, so truncated or missing data reads `unknown`, not green.
  - `stage` (did it finish) is separate from the per-step pass/fail outcome. A run
    with stage != "finished" or no `stop` cannot be presented as a clean result.
  - `summary` counts are explicit and are ASSERTED against steps[]; a mismatch is
    itself a corruption signal the generator can refuse on.

This module is pure: it builds, validates, and deterministically serializes the
model. It performs no filesystem or image work.
"""

import datetime
import json

SCHEMA = "dm-test-result/v1"

## Per-step functional status. `unknown` is the fail-closed default/sentinel: any
## absent, unmappable, or corrupt status lands here, never on `passed`.
STATUS_PASSED = "passed"
STATUS_FAILED = "failed"
STATUS_BROKEN = "broken"
STATUS_SKIPPED = "skipped"
STATUS_TIMEDOUT = "timedout"
STATUS_UNKNOWN = "unknown"
STATUS_DEFAULT = STATUS_UNKNOWN
VALID_STATUS = (
    STATUS_PASSED,
    STATUS_FAILED,
    STATUS_BROKEN,
    STATUS_SKIPPED,
    STATUS_TIMEDOUT,
    STATUS_UNKNOWN,
)
## The ONE green status. Everything else (incl. skipped/unknown) is not green.
STATUS_GREEN = STATUS_PASSED

## Run-level functional verdict (the lane's overall outcome).
VERDICT_PASS = "PASS"
VERDICT_FAIL = "FAIL"
VERDICT_INCONCLUSIVE = "INCONCLUSIVE"

## Per-screenshot CONTENT validation, orthogonal to the step's functional status: did the shot
## show the RIGHT thing (its stage's expected text)? 'unvalidated' is the fail-closed default --
## a shot with no recorded validation (an old result.json, or a stage with no golden) is NEVER
## shown green. 'ocr-error' is a transient OCR read failure (also not green).
VALIDATION_VALIDATED = "validated"
VALIDATION_MISMATCH = "mismatch"
VALIDATION_UNVALIDATED = "unvalidated"
VALIDATION_OCR_ERROR = "ocr-error"
VALID_VALIDATION = (
    VALIDATION_VALIDATED,
    VALIDATION_MISMATCH,
    VALIDATION_UNVALIDATED,
    VALIDATION_OCR_ERROR,
)

## Run lifecycle stage, orthogonal to the pass/fail outcome.
STAGE_SCHEDULED = "scheduled"
STAGE_RUNNING = "running"
STAGE_FINISHED = "finished"
STAGE_INTERRUPTED = "interrupted"
VALID_STAGE = (STAGE_SCHEDULED, STAGE_RUNNING, STAGE_FINISHED, STAGE_INTERRUPTED)

## Image provenance. `built` = we built it; `downloaded` = an official published
## artifact we fetched + signature-verified (the dm-release-run lane).
ORIGIN_BUILT = "built"
ORIGIN_DOWNLOADED = "downloaded"
VALID_ORIGIN = (ORIGIN_BUILT, ORIGIN_DOWNLOADED)

## Hypervisor the run executed under. Distinguishes a VirtualBox cell from a native-KVM cell for
## the SAME lane/version/builder/origin (run_key axis), so one never clobbers the other. Absent on
## a pre-field record -> virtualbox (the default backend when this field did not exist), so old
## results and their first post-upgrade reruns stay one cell.
TARGET_VIRTUALBOX = "virtualbox"
TARGET_KVM = "kvm"
VALID_TARGET = (TARGET_VIRTUALBOX, TARGET_KVM)
TARGET_DEFAULT = TARGET_VIRTUALBOX


def run_target(run):
    """The run's hypervisor target for grouping/render: absent OR null coalesce to the default,
    a valid value is itself. The single coalescing point so grouping and the generator never see a
    phantom None (a plain run.get(..., DEFAULT) returns None for an explicit null key). validate()
    rejects any present-but-invalid target first, so a bad string never reaches here."""
    target = run.get("target")
    return target if target in VALID_TARGET else TARGET_DEFAULT


class ModelError(Exception):
    """A schema violation: invalid input, or summary that disagrees with steps."""


def verdict_from_rc(rc):
    """Map a lane rc to the run verdict. Single source so the console summary and
    result.json never drift: 0 = PASS; the reserved SETUP/inconclusive code 2 =
    INCONCLUSIVE (a provisioning/infra gap or inconclusive probe -- NOT a product
    failure, so neither green nor a leak); any other non-zero = FAIL."""
    if rc == 0:
        return VERDICT_PASS
    if rc == 2:
        return VERDICT_INCONCLUSIVE
    return VERDICT_FAIL


def step_status_from_rc(rc):
    """Map a step's exit code to its functional status, consistent with
    verdict_from_rc: 0 -> passed; 2 (SETUP/inconclusive) -> broken (an infra/setup
    error, distinct from an assertion failure); any other non-zero -> failed."""
    if rc == 0:
        return STATUS_PASSED
    if rc == 2:
        return STATUS_BROKEN
    return STATUS_FAILED


def _require_token(name, value):
    """A token sink (identifier/short label) must be a non-empty ASCII string with
    no control chars. Fail closed on anything else -- these land in a public page."""
    if not isinstance(value, str) or value == "":
        raise ModelError("%s must be a non-empty string" % name)
    try:
        value.encode("ascii")
    except UnicodeEncodeError:
        raise ModelError("%s must be ASCII: %r" % (name, value))
    if any(ord(ch) < 0x20 for ch in value):
        raise ModelError("%s must not contain control characters: %r" % (name, value))
    return value


def _require_safe_component(name, value):
    """A value used as a single path component (a filename relative to the run dir)
    must contain no slash and be neither '.' nor '..', so it can never escape the
    run dir. Fail closed: an attachment path is written + served as-is."""
    _require_token(name, value)
    if "/" in value or value in (".", ".."):
        raise ModelError("%s must be a safe filename (no '/' or '..'): %r" % (name, value))
    return value


def time_pair(unix):
    """A timestamp as both wall-clock UTC (human) and epoch seconds (machine),
    derived from one integer so the two can never disagree. None -> None (an
    unmeasured time is rendered honestly, never faked)."""
    if unix is None:
        return None
    if not isinstance(unix, int) or isinstance(unix, bool):
        raise ModelError("unix time must be an int: %r" % (unix,))
    try:
        utc = datetime.datetime.fromtimestamp(
            unix, tz=datetime.timezone.utc
        ).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError) as exc:
        raise ModelError("unix time out of range: %r (%s)" % (unix, exc))
    return {"utc": utc, "unix": unix}


def make_attachment(name, media_type, path, validation=None):
    """One artifact reference: {name, mediaType, path} plus an optional per-shot content
    'validation' (one of VALID_VALIDATION). path is relative to the run dir. A screenshot is
    just an attachment with an image/* mediaType -- there is no separate screenshot field, so
    text-only and screenshot steps share one shape. A validation outside the enum is coerced to
    'unvalidated' (fail-closed); None leaves the key absent, which the generator also reads as
    unvalidated (so an old result.json stays honest)."""
    attachment = {
        "name": _require_token("attachment name", name),
        "mediaType": _require_token("attachment mediaType", media_type),
        "path": _require_safe_component("attachment path", path),
    }
    if validation is not None:
        attachment["validation"] = (
            validation if validation in VALID_VALIDATION else VALIDATION_UNVALIDATED)
    return attachment


def make_step(
    name,
    status,
    exit_code,
    start_unix=None,
    stop_unix=None,
    stdout_tail="",
    stderr_tail="",
    attachments=None,
):
    """One ordered step. `status` is required and must be a known value; an unknown
    or empty status is coerced to the fail-closed `unknown` sentinel, never dropped
    or defaulted to passed. attachments is 0+ (text-only step -> [])."""
    _require_token("step name", name)
    if status not in VALID_STATUS:
        status = STATUS_UNKNOWN
    if not isinstance(exit_code, int) or isinstance(exit_code, bool):
        raise ModelError("step exit must be an int: %r" % (exit_code,))
    if attachments is None:
        attachments = []
    return {
        "name": name,
        "status": status,
        "rawStatus": str(exit_code),
        "exit": exit_code,
        "start": time_pair(start_unix),
        "stop": time_pair(stop_unix),
        "stdout_tail": stdout_tail if isinstance(stdout_tail, str) else "",
        "stderr_tail": stderr_tail if isinstance(stderr_tail, str) else "",
        "attachments": list(attachments),
    }


def summarize(steps):
    """Explicit per-status counts over steps[] (CTRF/GitLab convention: counts live
    in the envelope, not derived-only, so a summary-vs-steps mismatch is detectable).
    Every status key is always present so a reader never has to distinguish "0" from
    "absent"."""
    counts = {key: 0 for key in VALID_STATUS}
    for step in steps:
        counts[step["status"]] += 1
    counts["total"] = len(steps)
    return counts


def build_result(
    *,
    run_id,
    lane,
    version,
    builder,
    mode,
    origin,
    rc,
    generated_unix,
    stop_unix,
    test_user="",
    target=TARGET_DEFAULT,
    start_unix=None,
    stage=STAGE_FINISHED,
    expect=None,
    steps=None,
    provenance=None,
    environment=None,
):
    """Assemble a dm-test-result/v1 document. `reproducibility` is reserved null (a
    later phase fills {determinism, rebuild} sub-blocks without moving any existing
    field). The result is validated before return."""
    _require_token("run id", run_id)
    _require_token("lane", lane)
    _require_token("mode", mode)
    _require_token("builder", builder)
    if origin not in VALID_ORIGIN:
        raise ModelError("origin must be one of %r: %r" % (VALID_ORIGIN, origin))
    if stage not in VALID_STAGE:
        raise ModelError("stage must be one of %r: %r" % (VALID_STAGE, stage))
    if not isinstance(rc, int) or isinstance(rc, bool):
        raise ModelError("rc must be an int: %r" % (rc,))
    if steps is None:
        steps = []
    if expect is None:
        expect = []
    for token in expect:
        _require_token("expect token", token)
    ## Producer-side safe default: a typo/None lands on virtualbox rather than raising at
    ## construction. The hard rejection of a STORED bad value is validate()'s job (untrusted
    ## input), mirroring environment.firmware.match (producer coerces, validator rejects).
    target = target if target in VALID_TARGET else TARGET_DEFAULT

    if provenance is None:
        provenance = {}
    prov = {
        "origin": origin,
        "artifact": {"digest": {"sha256": provenance.get("artifact_sha256")}},
        "source": {
            "uri": provenance.get("source_uri"),
            "gitCommit": provenance.get("source_commit"),
        },
        "builder": {"id": builder},
        "built_utc": provenance.get("built_utc"),
    }
    ## localRepo: present ONLY on a local-repo run (the fast-iteration apt-repo lane). It records
    ## what was DELIVERED under test -- derivative, host repoPath, build sourceSha, and the
    ## name=version list from the repo's Packages index. Omit the key entirely otherwise (no null
    ## noise), so a downloaded/official run's provenance is byte-unchanged.
    local_repo = provenance.get("local_repo")
    if local_repo is not None:
        prov["localRepo"] = local_repo

    result = {
        "schema": SCHEMA,
        "generated": time_pair(generated_unix),
        "run": {
            "id": run_id,
            "lane": lane,
            "version": version if isinstance(version, str) else "",
            "mode": mode,
            "target": target,
            "test_user": test_user if isinstance(test_user, str) else "",
            "builder": builder,
            "stage": stage,
            "start": time_pair(start_unix),
            "stop": time_pair(stop_unix),
            "rc": rc,
            "verdict": verdict_from_rc(rc),
            "expect": list(expect),
        },
        "summary": summarize(steps),
        "steps": list(steps),
        "provenance": prov,
        "reproducibility": None,
        ## Per-run environment EVIDENCE (null when not captured). firmware carries the proof of
        ## the boot lane the guest ACTUALLY ran -- {declared, detected, evidence (command+output),
        ## match} -- so a detail page shows it, not just the harness's --firmware label.
        "environment": environment if isinstance(environment, dict) else None,
    }
    validate(result)
    return result


def validate(result):
    """Re-derive the summary from steps and refuse any disagreement, plus the
    structural no-false-green invariants. Also the UNTRUSTED-INPUT guard: a
    consumer (the site generator) validates a result.json it did not write with
    this, so run id / lane / attachment paths that would escape an output or
    golden dir are rejected here -- a malformed or hand-edited result is dropped
    (NO-DATA), never read. Raises ModelError on any violation."""
    ## Type-defensive throughout: a consumer validates an untrusted result.json, so
    ## a non-dict at any level must raise ModelError (-> NO-DATA), never an
    ## AttributeError/TypeError that escapes the caller's ModelError catch.
    if not isinstance(result, dict) or result.get("schema") != SCHEMA:
        raise ModelError("schema must be %r" % (SCHEMA,))
    run = result.get("run")
    if not isinstance(run, dict):
        raise ModelError("run must be an object")
    if run.get("stage") not in VALID_STAGE:
        raise ModelError("run.stage invalid: %r" % (run.get("stage"),))
    ## run.target is the hypervisor axis (virtualbox|kvm). ABSENT (key missing) is allowed -- a
    ## pre-field record must stay valid, treated as virtualbox downstream via run_target(). A
    ## PRESENT value outside the enum -- INCLUDING an explicit null -- is a corrupt/hand-edited
    ## record -> NO-DATA, never silently coerced, so a bad target can neither collapse onto nor
    ## mis-group a real cell (an explicit null would otherwise slip past a `is not None` guard and
    ## downstream coalesce to a phantom None group / blank cell).
    if "target" in run and run["target"] not in VALID_TARGET:
        raise ModelError("run.target invalid: %r" % (run["target"],))
    ## id + lane become path components (output dir, golden path); a '/' or '..'
    ## would escape. Keep them safe components.
    _require_safe_component("run.id", run.get("id"))
    _require_safe_component("run.lane", run.get("lane"))
    ## stop/start are read as (run.get(key) or {}).get("unix") by the generator
    ## (freshness, pruning) OUTSIDE a try; a truthy non-dict would raise there. Each
    ## must be null or an object whose unix (when present) is an int.
    for key in ("start", "stop"):
        val = run.get(key)
        if val is None:
            continue
        if not isinstance(val, dict):
            raise ModelError("run.%s must be null or an object: %r" % (key, val))
        unix = val.get("unix")
        if unix is not None and (not isinstance(unix, int) or isinstance(unix, bool)):
            raise ModelError("run.%s.unix must be an int: %r" % (key, unix))
    ## provenance is read as result.get("provenance").get(...) by the generator
    ## (run_key / run_fields) OUTSIDE a try; a truthy non-dict (which the generator's
    ## `or {}` / absent-key default does NOT rescue) raises AttributeError there. Must
    ## be null or an object, like run.start / run.stop above.
    provenance = result.get("provenance")
    if provenance is not None and not isinstance(provenance, dict):
        raise ModelError("provenance must be null or an object: %r" % (provenance,))
    ## environment is read as result.get("environment") by the generator; a truthy non-dict
    ## would break the render. Must be null or an object (like provenance).
    environment = result.get("environment")
    if environment is not None and not isinstance(environment, dict):
        raise ModelError("environment must be null or an object: %r" % (environment,))
    ## environment.firmware is read as (env or {}).get("firmware") then .get(...) by the
    ## generator (run_fields) OUTSIDE a try; a truthy non-dict (e.g. a string) is NOT
    ## rescued by that `or {}` and raises AttributeError there, halting the whole site.
    ## Must be null or an object, so a malformed one lands as NO-DATA, not a crash.
    firmware = environment.get("firmware") if environment is not None else None
    if firmware is not None and not isinstance(firmware, dict):
        raise ModelError("environment.firmware must be null or an object: %r" % (firmware,))
    ## firmware.match is the wrong-lane verdict; mismatch detection keys off the bool False, so a
    ## non-bool (e.g. the string "false") would evade it and read GREEN. Require a real bool.
    if (isinstance(firmware, dict) and firmware.get("match") is not None
            and not isinstance(firmware["match"], bool)):
        raise ModelError("environment.firmware.match must be a bool or null: %r" % (firmware["match"],))
    ## provenance.localRepo is read as prov.get("localRepo") then .get(...) by the generator
    ## (run_fields / _local_repo_block) OUTSIDE a try; a truthy non-dict (e.g. a string) is NOT
    ## rescued by the `or {}` default and raises AttributeError there, halting the whole site.
    ## Must be null or an object, so a malformed one lands as NO-DATA, not a crash (like firmware).
    local_repo = provenance.get("localRepo") if provenance is not None else None
    if local_repo is not None:
        ## Accept a LIST of repo objects (a derivative run delivers its whole chain -- kicksecure
        ## base + whonix) OR a single object (older single-repo result.json). Anything else is
        ## malformed -> NO-DATA, never a crash in the generator (which reads it outside a try).
        if isinstance(local_repo, list):
            repo_objs = local_repo
        elif isinstance(local_repo, dict):
            repo_objs = [local_repo]
        else:
            raise ModelError(
                "provenance.localRepo must be null, an object, or a list of objects: %r"
                % (local_repo,))
        for repo_obj in repo_objs:
            if not isinstance(repo_obj, dict):
                raise ModelError(
                    "provenance.localRepo entries must be objects: %r" % (repo_obj,))
            ## packages feeds '\n'.join(pkgs) in the site renderer; a non-list or a non-str
            ## entry raises TypeError there and aborts the whole site -> reject it here so the
            ## run lands NO-DATA instead. The scalar identity fields are rendered verbatim too.
            pkgs = repo_obj.get("packages")
            if pkgs is not None and (not isinstance(pkgs, list)
                                     or any(not isinstance(p, str) for p in pkgs)):
                raise ModelError(
                    "provenance.localRepo.packages must be a list of strings: %r" % (pkgs,))
            for key in ("derivative", "repoPath", "sourceSha"):
                val = repo_obj.get(key)
                if val is not None and not isinstance(val, str):
                    raise ModelError(
                        "provenance.localRepo.%s must be a string: %r" % (key, val))
    steps = result.get("steps")
    if not isinstance(steps, list):
        raise ModelError("steps must be a list")
    for step in steps:
        if not isinstance(step, dict):
            raise ModelError("each step must be an object")
        if step.get("status") not in VALID_STATUS:
            raise ModelError("step status invalid: %r" % (step.get("status"),))
        _require_safe_component("step.name", step.get("name"))
        ## The tails are rendered via _tail(), which does len(text) OUTSIDE a try; a
        ## truthy non-str (e.g. an int) raises TypeError there. null/absent is fine
        ## (_tail coerces it to ''), but a present value must be a string.
        for tail_key in ("stdout_tail", "stderr_tail"):
            tail = step.get(tail_key)
            if tail is not None and not isinstance(tail, str):
                raise ModelError("step.%s must be a string: %r" % (tail_key, tail))
        attachments = step.get("attachments")
        if not isinstance(attachments, list):
            raise ModelError("step.attachments must be a list")
        for att in attachments:
            if not isinstance(att, dict):
                raise ModelError("each attachment must be an object")
            ## name AND path both become path components (name feeds the screenshot
            ## id -> golden path when a step has >1 shot), so both must be safe.
            _require_safe_component("attachment name", att.get("name"))
            _require_safe_component("attachment path", att.get("path"))
            validation = att.get("validation")
            if validation is not None and validation not in VALID_VALIDATION:
                raise ModelError(
                    "attachment validation must be one of %r: %r" % (VALID_VALIDATION, validation))
    expected = summarize(steps)
    if result.get("summary") != expected:
        raise ModelError(
            "summary disagrees with steps: %r != %r" % (result.get("summary"), expected)
        )
    return True


def dumps(result):
    """Deterministic ASCII serialization with a trailing newline. Field order is the
    dict insertion order above (stable), so re-emitting identical input yields a
    byte-identical file."""
    return json.dumps(result, ensure_ascii=True, indent=2, separators=(",", ": ")) + "\n"
