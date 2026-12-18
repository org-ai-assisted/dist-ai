#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Shell-invocation guard.
"exec" "bash" "-c" "printf '%s\n' '$0: ERROR: Do not execute this script with bash!' >&2; exit 1"

"""Unit + canary tests for the dm-test-result/v1 schema model.

Canaries (each fails on a schema that is NOT no-false-green):
  - an unknown/empty step status coerces to `unknown`, never to `passed` (a model
    that defaulted a missing status to passed would fail this);
  - `validate` refuses a summary that disagrees with steps[] (a model that trusted
    a hand-supplied count would fail this);
  - rc 2 maps to run INCONCLUSIVE and step `broken`, distinct from FAIL/`failed`;
  - serialization is deterministic and ASCII.

Exit: 0 all pass, 1 any fail.
"""

import os
import sys

_LIB = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.realpath(__file__)))),
    "lib", "python3", "dist-packages")
if os.path.isdir(_LIB) and _LIB not in sys.path:
    sys.path.insert(0, _LIB)

from dm_test_results import model  # noqa: E402

_failures = 0


def check(label, cond):
    global _failures
    if cond:
        print("ok: %s" % label)
    else:
        print("FAIL: %s" % label, file=sys.stderr)
        _failures += 1


def check_raises(label, func):
    try:
        func()
    except model.ModelError:
        print("ok: %s" % label)
        return
    print("FAIL: %s (no ModelError raised)" % label, file=sys.stderr)
    global _failures
    _failures += 1


def _passed_step(name="s1"):
    return model.make_step(name=name, status=model.STATUS_PASSED, exit_code=0)


## verdict + step-status rc mapping (single source shared with the bash console line).
check("rc 0 -> PASS", model.verdict_from_rc(0) == model.VERDICT_PASS)
check("rc 2 -> INCONCLUSIVE", model.verdict_from_rc(2) == model.VERDICT_INCONCLUSIVE)
check("rc 5 -> FAIL", model.verdict_from_rc(5) == model.VERDICT_FAIL)
check("step rc 0 -> passed", model.step_status_from_rc(0) == model.STATUS_PASSED)
check("step rc 2 -> broken", model.step_status_from_rc(2) == model.STATUS_BROKEN)
check("step rc 5 -> failed", model.step_status_from_rc(5) == model.STATUS_FAILED)

## No-false-green keystone: an unknown/empty status is coerced to the fail-closed
## `unknown` sentinel, NEVER to passed.
check(
    "unknown status coerces to unknown (not passed)",
    model.make_step(name="x", status="bogus", exit_code=0)["status"] == model.STATUS_UNKNOWN,
)
check(
    "empty status coerces to unknown (not passed)",
    model.make_step(name="x", status="", exit_code=0)["status"] == model.STATUS_UNKNOWN,
)
check("the only green status is passed", model.STATUS_GREEN == model.STATUS_PASSED)

## A text-only step has an empty attachments[]; a screenshot step has one.
check("text-only step has no attachments", _passed_step()["attachments"] == [])
shot_step = model.make_step(
    name="r4", status=model.STATUS_PASSED, exit_code=0,
    attachments=[model.make_attachment("screenshot", "image/png", "r4.png")],
)
check("screenshot step has one attachment", len(shot_step["attachments"]) == 1)

## summary is derived and must agree with steps[]; validate refuses a mismatch.
built = model.build_result(
    run_id="lane-1", lane="kicksecure-lxqt", version="18.2.3.5",
    builder="dm-release-run", mode="calamares-install", origin=model.ORIGIN_DOWNLOADED,
    rc=0, generated_unix=1700000000, stop_unix=1700000000,
    expect=["Kicksecure"], steps=[_passed_step()],
)
check("summary passed count", built["summary"]["passed"] == 1)
check("summary total count", built["summary"]["total"] == 1)
check("reproducibility reserved null", built["reproducibility"] is None)

## environment.firmware.match is the wrong-lane verdict; mismatch detection keys off the bool
## False, so a non-bool (e.g. the string "false") must be REFUSED (else it reads green). null
## (uncaptured) and real bools are accepted.
def _fw(match):
    return model.build_result(
        run_id="fw-1", lane="kicksecure-lxqt", version="18.2.3.5",
        builder="dm-release-run", mode="calamares-install", origin=model.ORIGIN_DOWNLOADED,
        rc=0, generated_unix=1700000000, stop_unix=1700000000,
        expect=["Kicksecure"], steps=[_passed_step()],
        environment={"firmware": {"declared": "efi", "detected": "efi", "match": match}},
    )
check_raises("validate refuses a non-bool firmware.match", lambda: model.validate(_fw("false")))
model.validate(_fw(None))
model.validate(_fw(True))
check("validate accepts null/bool firmware.match", True)
check("provenance origin preserved", built["provenance"]["origin"] == model.ORIGIN_DOWNLOADED)

## run.target (the hypervisor axis). Omitted -> virtualbox (the only backend before this field),
## so every existing caller is byte-unchanged. An explicit value is preserved. The producer
## COERCES a bogus value to the safe default (never raises at construction); the UNTRUSTED-INPUT
## rejection of a stored bad value is validate()'s job (below), mirroring firmware.match.
check("build_result default target is virtualbox", built["run"]["target"] == model.TARGET_VIRTUALBOX)


def _with_target(target):
    return model.build_result(
        run_id="tgt-1", lane="kicksecure-lxqt", version="18.2.3.5",
        builder="dm-release-run", mode="calamares-install", origin=model.ORIGIN_DOWNLOADED,
        rc=0, generated_unix=1700000000, stop_unix=1700000000,
        steps=[_passed_step()], target=target,
    )


check("build_result preserves target=kvm", _with_target(model.TARGET_KVM)["run"]["target"] == model.TARGET_KVM)
check("build_result coerces a bogus target to the default",
      _with_target("qemu-but-not-a-target")["run"]["target"] == model.TARGET_VIRTUALBOX)
## An OLD record predates run.target entirely; it must stay valid (-> virtualbox downstream).
model.validate((lambda r: (r["run"].pop("target"), r)[1])(_with_target(model.TARGET_VIRTUALBOX)))
check("validate accepts an absent run.target (old record)", True)


def _tampered_summary():
    bad = model.build_result(
        run_id="lane-2", lane="l", version="v", builder="b", mode="m",
        origin=model.ORIGIN_BUILT, rc=0, generated_unix=1, stop_unix=1,
        steps=[_passed_step()],
    )
    bad["summary"]["passed"] = 999
    model.validate(bad)


check_raises("validate refuses summary that disagrees with steps", _tampered_summary)


def _bad_status():
    bad = model.build_result(
        run_id="lane-3", lane="l", version="v", builder="b", mode="m",
        origin=model.ORIGIN_BUILT, rc=0, generated_unix=1, stop_unix=1,
        steps=[_passed_step()],
    )
    bad["steps"][0]["status"] = "nonsense"
    model.validate(bad)


check_raises("validate refuses an invalid step status", _bad_status)


def _tamper(mutate):
    bad = model.build_result(
        run_id="r", lane="kicksecure-lxqt", version="v", builder="b", mode="m",
        origin=model.ORIGIN_BUILT, rc=0, generated_unix=1, stop_unix=1,
        steps=[model.make_step(
            name="s1", status=model.STATUS_PASSED, exit_code=0,
            attachments=[model.make_attachment("screenshot", "image/png", "s1.png")],
        )],
    )
    mutate(bad)
    model.validate(bad)


## validate() is the UNTRUSTED-INPUT guard the site generator relies on: a loaded
## result.json whose id / lane / attachment path would escape an output or golden
## dir must be refused (-> NO-DATA), never read.
check_raises("validate refuses an escaping attachment path",
             lambda: _tamper(lambda r: r["steps"][0]["attachments"][0].__setitem__("path", "../../x.png")))
check_raises("validate refuses an absolute attachment path",
             lambda: _tamper(lambda r: r["steps"][0]["attachments"][0].__setitem__("path", "/etc/shadow")))
check_raises("validate refuses a lane with a slash",
             lambda: _tamper(lambda r: r["run"].__setitem__("lane", "a/b")))
check_raises("validate refuses a run id with ..",
             lambda: _tamper(lambda r: r["run"].__setitem__("id", "../escape")))
## An attachment NAME feeds the screenshot id -> golden path when a step has >1 shot.
check_raises("validate refuses an escaping attachment name",
             lambda: _tamper(lambda r: r["steps"][0]["attachments"][0].__setitem__("name", "../../x")))
## A STORED bad run.target (hand-edited / corrupt record) is NO-DATA, never coerced on the
## consumer path -- so it can neither collapse onto nor mis-group a real cell.
check_raises("validate refuses an invalid run.target",
             lambda: _tamper(lambda r: r["run"].__setitem__("target", "qemu-but-not-a-target")))
## An explicit null target is PRESENT-but-invalid, not absent: it must be rejected (an `is not None`
## guard would let it slip through to a phantom None group / blank cell downstream).
check_raises("validate refuses an explicit null run.target",
             lambda: _tamper(lambda r: r["run"].__setitem__("target", None)))

## Malformed STRUCTURE (untrusted result.json) must raise ModelError, never an
## AttributeError/TypeError that escapes the consumer's catch and denies the site.
check_raises("validate refuses a non-dict result", lambda: model.validate(["not", "a", "dict"]))
check_raises("validate refuses a non-dict step",
             lambda: _tamper(lambda r: r.__setitem__("steps", ["x"])))
check_raises("validate refuses a non-dict attachment",
             lambda: _tamper(lambda r: r["steps"][0].__setitem__("attachments", ["x"])))
check_raises("validate refuses a non-dict run",
             lambda: _tamper(lambda r: r.__setitem__("run", "nope")))
## run.stop/start are read as (run.get(k) or {}).get("unix") by the generator; a
## truthy non-dict would crash it, so validate must refuse it (-> NO-DATA).
check_raises("validate refuses a non-dict run.stop",
             lambda: _tamper(lambda r: r["run"].__setitem__("stop", "now")))
check_raises("validate refuses a non-int run.stop.unix",
             lambda: _tamper(lambda r: r["run"].__setitem__("stop", {"unix": "soon"})))
## provenance is read as result.get("provenance").get(...) by run_key / run_fields
## OUTSIDE a try; a truthy non-dict (not rescued by their `or {}` / absent-key
## default) crashes it, so validate must refuse it (-> NO-DATA).
check_raises("validate refuses a non-dict provenance",
             lambda: _tamper(lambda r: r.__setitem__("provenance", "built")))
## environment + environment.firmware are read as result.get("environment") then
## (env or {}).get("firmware").get(...) by run_fields OUTSIDE a try; a truthy non-dict at
## either level is NOT rescued by that `or {}` and crashes the render (AttributeError),
## halting the whole site. validate must refuse both (-> NO-DATA for that run only).
check_raises("validate refuses a non-dict environment",
             lambda: _tamper(lambda r: r.__setitem__("environment", "uefi")))
check_raises("validate refuses a non-dict environment.firmware",
             lambda: _tamper(lambda r: r.__setitem__("environment", {"firmware": "uefi"})))
## provenance.localRepo is read as prov.get("localRepo").get(...) by run_fields / _local_repo_block
## OUTSIDE a try; a truthy non-dict crashes the render (AttributeError), halting the site. validate
## must refuse it (-> NO-DATA for that run only), like environment.firmware.
check_raises("validate refuses a non-dict provenance.localRepo",
             lambda: _tamper(lambda r: r.__setitem__("provenance", {"localRepo": "pkgs"})))
## localRepo.packages feeds '\n'.join in the site renderer; a non-list or a non-str entry would
## raise TypeError there and abort site generation, so validate must refuse it (-> NO-DATA).
check_raises("validate refuses a non-string localRepo package entry",
             lambda: _tamper(lambda r: r.__setitem__(
                 "provenance", {"localRepo": {"packages": ["ok", 123]}})))
check_raises("validate refuses a non-list localRepo packages",
             lambda: _tamper(lambda r: r.__setitem__(
                 "provenance", {"localRepo": {"packages": "notalist"}})))
check_raises("validate refuses a non-string localRepo sourceSha",
             lambda: _tamper(lambda r: r.__setitem__(
                 "provenance", {"localRepo": {"sourceSha": 5}})))
## A well-formed localRepo object stays valid, including the honest-unverified case (empty
## sourceSha + empty packages) -- do not over-reject.
model.validate(model.build_result(
    run_id="r", lane="l", version="v", builder="b", mode="m", origin=model.ORIGIN_BUILT,
    rc=0, generated_unix=1, stop_unix=1, steps=[_passed_step()],
    provenance={"local_repo": {"derivative": "whonix", "repoPath": "/x", "sourceSha": "", "packages": []}}))
check("validate accepts a well-formed localRepo (incl empty sha/packages)", True)
## The step tails feed _tail() -> len() OUTSIDE a try; a truthy non-str crashes it.
check_raises("validate refuses a non-str step.stdout_tail",
             lambda: _tamper(lambda r: r["steps"][0].__setitem__("stdout_tail", 5)))
check_raises("validate refuses a non-str step.stderr_tail",
             lambda: _tamper(lambda r: r["steps"][0].__setitem__("stderr_tail", ["x"])))
## A null provenance / null tails stay valid (the generator coerces them): do not
## over-reject.
_null_ok = model.build_result(
    run_id="r", lane="l", version="v", builder="b", mode="m",
    origin=model.ORIGIN_BUILT, rc=0, generated_unix=1, stop_unix=1,
    steps=[_passed_step()],
)
_null_ok["provenance"] = None
_null_ok["steps"][0]["stdout_tail"] = None
_null_ok["steps"][0]["stderr_tail"] = None
check("validate accepts null provenance and null tails", model.validate(_null_ok) is True)
## A well-formed environment.firmware object (and a null / absent one) stays valid -- do not
## over-reject the real firmware-evidence shape the emitter writes.
_fw_ok = model.build_result(
    run_id="r", lane="l", version="v", builder="b", mode="m",
    origin=model.ORIGIN_BUILT, rc=0, generated_unix=1, stop_unix=1, steps=[_passed_step()],
    environment={"firmware": {"declared": "efi", "detected": "UEFI", "match": True}},
)
check("validate accepts a well-formed environment.firmware object",
      model.validate(_fw_ok) is True)
_fw_null = model.build_result(
    run_id="r", lane="l", version="v", builder="b", mode="m",
    origin=model.ORIGIN_BUILT, rc=0, generated_unix=1, stop_unix=1, steps=[_passed_step()],
    environment={"firmware": None},
)
check("validate accepts a null environment.firmware", model.validate(_fw_null) is True)
check_raises(
    "build_result refuses a bad origin",
    lambda: model.build_result(
        run_id="r", lane="l", version="v", builder="b", mode="m",
        origin="smuggled", rc=0, generated_unix=1, stop_unix=1, steps=[_passed_step()],
    ),
)

## time_pair: None stays None (unmeasured, rendered honestly); an int yields both forms.
check("time_pair(None) is None", model.time_pair(None) is None)
tp = model.time_pair(1700000000)
check("time_pair carries unix", tp["unix"] == 1700000000)
check("time_pair carries utc Z", tp["utc"] == "2023-11-14T22:13:20Z")
## An out-of-range time is a ModelError, not a raw OverflowError traceback (so the
## emitter reports it cleanly instead of crashing, and the publish fails cleanly).
check_raises("time_pair rejects an out-of-range unix", lambda: model.time_pair(10 ** 30))

## An attachment path must be a safe basename: no '/' and not '..' (it is written
## and served as-is). Canary for the root-write / escape-the-run-dir class.
check_raises(
    "attachment path rejects a slash",
    lambda: model.make_attachment("screenshot", "image/png", "a/b.png"),
)
check_raises(
    "attachment path rejects ..",
    lambda: model.make_attachment("screenshot", "image/png", ".."),
)
check(
    "a plain basename attachment path is accepted",
    model.make_attachment("screenshot", "image/png", "r4-first-boot.png")["path"]
    == "r4-first-boot.png",
)

## Per-shot content validation (new field): each enum value is kept; an unknown value coerces to
## 'unvalidated' (fail-closed, never shown green); omitting it leaves the key absent (an old
## result.json then reads as unvalidated in the generator); validate refuses an out-of-enum value.
for _v in model.VALID_VALIDATION:
    check(
        "make_attachment keeps validation=%s" % _v,
        model.make_attachment("screenshot", "image/png", "v.png", validation=_v).get("validation")
        == _v,
    )
check(
    "make_attachment coerces an unknown validation to unvalidated",
    model.make_attachment("screenshot", "image/png", "v.png", validation="bogus").get("validation")
    == model.VALIDATION_UNVALIDATED,
)
check(
    "make_attachment leaves validation absent when not given",
    "validation" not in model.make_attachment("screenshot", "image/png", "v.png"),
)
check_raises(
    "validate refuses an out-of-enum attachment validation",
    lambda: _tamper(lambda r: r["steps"][0]["attachments"][0].__setitem__("validation", "bogus")),
)

## Deterministic + ASCII serialization.
a = model.dumps(built)
b = model.dumps(built)
check("dumps is byte-identical over identical input", a == b)
check("dumps ends with newline", a.endswith("\n"))
try:
    a.encode("ascii")
    check("dumps is ASCII", True)
except UnicodeEncodeError:
    check("dumps is ASCII", False)

if _failures:
    print("\n%d model assertion(s) failed" % _failures, file=sys.stderr)
    sys.exit(1)
print("\nall model assertions passed")
