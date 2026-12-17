#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
update-torbrowser's --install-policy option carries the Tor Browser download
fail mode (closed|open) as an ARGUMENT rather than via the environment. ('none'
= do not install is decided before the updater runs, not a fail mode.)

Why it must be an argument: update-torbrowser --postinst drops privileges by
re-executing itself under 'setpriv --reset-env' (via sandbox-update-torbrowser).
--reset-env strips the environment -- so anon_shared_inst_tb passed only via the
env vanishes in the privilege-dropped download, the policy defaults to 'open',
and 'closed' silently FAILS OPEN (a failed download does not abort the build).
argv survives setpriv, so the policy carried as --install-policy reaches the
inner process and 'closed' fails closed as intended.

The regression spans three links, each canaried here or in a sibling suite:
  1. the postinst FORWARDS the policy as --install-policy -> the postinst-drive
     tests below (removing the forward makes update-torbrowser default open);
  2. update-torbrowser's parser BINDS the policy and tb_exit_function ENFORCES
     it -> the sourced-function tests below;
  3. setpriv keeps argv while clearing the env -> test_setpriv_tb_updater.py.
"""

import os
import subprocess
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import tb_updater_testlib as T  # noqa: E402

try:
    UPDATE_TB = T.update_torbrowser_script()
except SystemExit as exc:
    if exc.code != 77:
        raise
    pytest.skip("update-torbrowser not available", allow_module_level=True)


## ---------------------------------------------------------------------------
## Parser / enforcement: drive the REAL update-torbrowser (source-able via its
## was_executed guard) through tb_parse_cmd_options + tb_exit_function.
## ---------------------------------------------------------------------------

## Fail DRIVE_UNUSABLE (not a wrong-path run) on an older script lacking either
## hook the tests depend on.
REQUIRE = (
    'declare -f tb_parse_cmd_options >/dev/null '
    '&& declare -f tb_exit_function >/dev/null || {\n'
    '   printf \'%s\\n\' "parse/exit hooks missing" >&2\n'
    f'   exit {T.DRIVE_UNUSABLE}\n'
    '}'
)

## log -> stderr (so an error message stays checkable; the acceptance tests put
## their result on stdout). tb_print_help -> sink. The real tb_parse_cmd_options
## and tb_exit_function are exercised unchanged.
SETUP_COMMON = (
    'log() { shift || true; printf \'%s\\n\' "$*" >&2; }\n'
    "tb_print_help() { :; }\n"
)


def _drive(run_body, env=None):
    setup = SETUP_COMMON + "__run() { " + run_body + "; }\n"
    proc = T.drive_sourced_function(
        UPDATE_TB, "__run", setup=setup, require=REQUIRE, env=env)
    ## A sourcing / REQUIRE failure exits DRIVE_UNUSABLE; without this guard the
    ## '!= 0' assertions below would pass vacuously on an unusable subject.
    assert proc.returncode != T.DRIVE_UNUSABLE, proc.stdout + proc.stderr
    return proc


def _parse_and_show(args):
    return (f"tb_parse_cmd_options {args}; "
            'printf "POLICY=%s\\n" "${anon_shared_inst_tb:-UNSET}"')


def test_flag_sets_policy():
    proc = _drive(_parse_and_show("--install-policy closed"),
                  env={"anon_shared_inst_tb": None})
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "POLICY=closed" in proc.stdout, proc.stdout + proc.stderr


def test_rejects_none():
    ## 'none' (do not install at all) is decided before the updater runs -- it
    ## is not a fail mode, so update-torbrowser rejects it as a value rather
    ## than accepting it and then installing anyway.
    proc = _drive(_parse_and_show("--install-policy none"),
                  env={"anon_shared_inst_tb": None})
    assert proc.returncode != 0, proc.stdout + proc.stderr
    ## Rejected by --install-policy's OWN validation, not the unknown-option
    ## catch-all (matching test_rejects_bad_value/_missing_value): a pre-feature
    ## update-torbrowser with no --install-policy would otherwise false-pass via
    ## that catch-all (non-zero exit, empty stdout, no such diagnostic).
    assert "install-policy requires" in proc.stderr, proc.stdout + proc.stderr
    assert "POLICY=none" not in proc.stdout, proc.stdout + proc.stderr


def test_flag_overrides_env():
    ## Parsed after the env is read, so an explicit flag wins. (In the real
    ## privilege-dropped run the env is already gone; this pins the precedence.)
    proc = _drive(_parse_and_show("--install-policy closed"),
                  env={"anon_shared_inst_tb": "open"})
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "POLICY=closed" in proc.stdout, proc.stdout + proc.stderr


def test_closed_fails_closed():
    ## closed + a failure must abort (non-zero). Asserting POLICY=closed was
    ## printed first makes this non-vacuous: an unknown-option abort (exit 4,
    ## older script) or a flag that fails to bind the var (POLICY=UNSET) both
    ## leave POLICY=closed absent, so they FAIL here rather than pass on the
    ## bare non-zero.
    proc = _drive(
        'tb_parse_cmd_options --postinst --install-policy closed; '
        'printf "POLICY=%s\\n" "${anon_shared_inst_tb:-UNSET}"; '
        'tb_exit_function 1',
        env={"anon_shared_inst_tb": None})
    assert "POLICY=closed" in proc.stdout, (
        "parser did not bind closed from the flag:\n"
        + proc.stdout + proc.stderr)
    assert proc.returncode != 0, (
        "closed did not fail closed:\n" + proc.stdout + proc.stderr)


def test_open_fails_open():
    ## open + a failure must fail OPEN (exit 0), with the policy actually bound.
    proc = _drive(
        'tb_parse_cmd_options --postinst --install-policy open; '
        'printf "POLICY=%s\\n" "${anon_shared_inst_tb:-UNSET}"; '
        'tb_exit_function 1',
        env={"anon_shared_inst_tb": None})
    assert "POLICY=open" in proc.stdout, (
        "parser did not bind open from the flag:\n"
        + proc.stdout + proc.stderr)
    assert proc.returncode == 0, (
        "open did not fail open:\n" + proc.stdout + proc.stderr)


def test_rejects_bad_value():
    ## A bad value is rejected by --install-policy's OWN validation, not merely
    ## by the unknown-option catch-all: assert the specific diagnostic, so an
    ## older script (no such option) fails this with "Unknown option" instead.
    proc = _drive(_parse_and_show("--install-policy bogus"),
                  env={"anon_shared_inst_tb": None})
    assert proc.returncode != 0, proc.stdout + proc.stderr
    assert "install-policy requires" in proc.stderr, (
        proc.stdout + proc.stderr)
    assert "POLICY=bogus" not in proc.stdout, proc.stdout + proc.stderr


def test_rejects_missing_value():
    ## A bare --install-policy with no value is rejected by its own validation.
    proc = _drive(_parse_and_show("--install-policy"),
                  env={"anon_shared_inst_tb": None})
    assert proc.returncode != 0, proc.stdout + proc.stderr
    assert "install-policy requires" in proc.stderr, (
        proc.stdout + proc.stderr)


def test_bad_value_hard_fails_even_under_open():
    ## A malformed value is a usage error and must fail HARD -- never routed
    ## through tb_exit_function, which fails OPEN (exit 0) under an 'open'
    ## policy and would silently mask the broken invocation.
    proc = _drive(_parse_and_show("--install-policy bogus"),
                  env={"anon_shared_inst_tb": "open"})
    assert proc.returncode != 0, (
        "bad value failed open under an 'open' policy:\n"
        + proc.stdout + proc.stderr)


## ---------------------------------------------------------------------------
## Forwarding: drive the REAL postinst and record the argv update-torbrowser is
## called with, so removing the postinst's --install-policy forward is caught.
##
## The postinst needs its own subject plus helper-scripts + stecho/sanitize-string.
## Those are resolved PER-TEST (a function-level skip), NOT at module level: a
## module-level skip would also drop the parser/enforcement tests above, which
## depend on none of this -- an unauthorized silent skip of unrelated coverage.
## ---------------------------------------------------------------------------

PRE_BSH = "/usr/libexec/helper-scripts/pre.bsh"
LOG_RUN_DIE = "/usr/libexec/helper-scripts/log_run_die.sh"


def _require_postinst_env():
    ## Resolve the postinst + its runnable deps, skipping THIS test (never the
    ## module) when a genuinely optional one is absent. A FATAL resolve
    ## (broken/partial install -> exit != 77) propagates as an error. The
    ## postinst sources helper-scripts from the INSTALLED path, so the installed
    ## pre.bsh/log_run_die.sh are what it needs here, not a checkout.
    try:
        postinst = T.postinst_script()
    except SystemExit as exc:
        if exc.code != 77:
            raise
        pytest.skip("tb-updater postinst not available")
    if not (os.path.isfile(PRE_BSH) and os.path.isfile(LOG_RUN_DIE)):
        pytest.skip(f"helper-scripts not installed ({PRE_BSH})")
    helper_bindir = T.sanitize_string_bindir()
    if not (helper_bindir
            and os.path.isfile(os.path.join(helper_bindir, "stecho"))
            and os.path.isfile(os.path.join(helper_bindir, "sanitize-string"))):
        if not (os.path.isfile("/usr/bin/stecho")
                and os.path.isfile("/usr/bin/sanitize-string")):
            pytest.skip("stecho / sanitize-string not available")
        helper_bindir = "/usr/bin"
    return postinst, helper_bindir


## Non-chroot run (TEST_IN_CHROOT unset) keeps download() to the plain
## update-torbrowser call. The update-torbrowser stub records its argv (one
## token per line) and exits 0 so the postinst runs to completion.
POSTINST_STUBS = {
    "adduser": "#!/bin/bash\nexit 0\n",
    "mkdir": "#!/bin/bash\nexit 0\n",
    "ischroot": "#!/bin/bash\nexit 1\n",
    ## Record argv NUL-delimited (see _read_argv). Truncate first so a 0-arg
    ## call leaves an EMPTY file (-> []), distinct from a 1-arg empty string
    ## ("\0" -> [""]). Both redirects are >| (clobber-safe): an inherited
    ## SHELLOPTS=noclobber would make a plain > to the existing file fail,
    ## leaving a 0-byte argv file -> [] -> the security tests pass VACUOUSLY.
    "update-torbrowser": (
        '#!/bin/bash\n'
        'if [ -n "${TEST_UT_ARGV:-}" ]; then\n'
        '  : >| "${TEST_UT_ARGV}"\n'
        '  [ "$#" -gt 0 ] && printf \'%s\\0\' "$@" >| "${TEST_UT_ARGV}"\n'
        'fi\n'
        'exit 0\n'),
    "update-mullvadbrowser": "#!/bin/bash\nexit 0\n",
    "pam-auth-update": "#!/bin/bash\nexit 0\n",
}

STRIP_ENV = ("anon_shared_inst_tb", "DPKG_MAINTSCRIPT_PACKAGE",
             "DPKG_MAINTSCRIPT_NAME", "TEST_UT_ARGV")


def _read_argv(argv_file):
    ## NUL-delimited, read as BYTES: the recorder writes printf '%s\0', so a
    ## token containing whitespace, a newline, or a CR round-trips as ONE token
    ## -- a NUL can never appear inside a C-string argv element, so it is an
    ## unambiguous boundary. read_bytes (NOT read_text) avoids universal-newline
    ## translation (which would re-alias \r / \r\n / \n inside a token on the
    ## read side) and the strict-UTF-8 crash on non-UTF-8 argv bytes (the
    ## postinst runs under LC_ALL=C); surrogateescape round-trips any byte.
    ## An empty file is a 0-arg call -> []; otherwise drop the empty element
    ## trailing the final NUL terminator.
    tokens = argv_file.read_bytes().split(b"\0")
    if tokens and tokens[-1] == b"":
        tokens.pop()
    return [t.decode("utf-8", errors="surrogateescape") for t in tokens]


def _run_postinst(tmp_path, extra_env):
    postinst, helper_bindir = _require_postinst_env()
    stub_bin = tmp_path / "bin"
    stub_bin.mkdir()
    for name, body in POSTINST_STUBS.items():
        path = stub_bin / name
        path.write_text(body)
        path.chmod(0o755)
    argv_file = tmp_path / "ut-argv"
    env = {k: v for k, v in os.environ.items() if k not in STRIP_ENV}
    parts = [str(stub_bin), helper_bindir, env.get("PATH", "")]
    env["PATH"] = os.pathsep.join(p for p in parts if p)
    env["TEST_UT_ARGV"] = str(argv_file)
    env.update(extra_env)
    proc = subprocess.run(
        ["bash", postinst, "configure"],
        capture_output=True, text=True, env=env, check=False)
    argv = _read_argv(argv_file) if argv_file.exists() else None
    return proc, argv


def _policy_value(argv):
    ## Return the single --install-policy value, asserting EXACTLY one
    ## occurrence with an adjacent value: a later flag overriding an earlier
    ## one, or a trailing flag with no value, must not slip through (index()+1
    ## would read the first occurrence or raise IndexError).
    assert argv.count("--install-policy") == 1, argv
    i = argv.index("--install-policy")
    assert i + 1 < len(argv), f"--install-policy has no value: {argv}"
    return argv[i + 1]


def test_argv_recorder_roundtrips_any_token(tmp_path):
    ## Recorder fidelity: the NUL recorder + _read_argv must round-trip ANY argv
    ## faithfully -- the security property test_postinst_does_not_forward_garbage
    ## depends on it. Drives the REAL recorder stub (POSTINST_STUBS); each case
    ## is RED on a specific regression (newline delimiter, read_text newline
    ## translation, strict UTF-8, missing 0-arg guard).
    ut = tmp_path / "update-torbrowser"
    ut.write_text(POSTINST_STUBS["update-torbrowser"])
    ut.chmod(0o755)
    argv_file = tmp_path / "ut-argv"

    def record(args):
        subprocess.run([str(ut), *args],
                       env={"TEST_UT_ARGV": str(argv_file)}, check=True)
        return _read_argv(argv_file)

    ## Embedded newline / CR / CRLF each stay ONE distinct token.
    assert record(["--install-policy\nclosed"]) == ["--install-policy\nclosed"]
    assert record(["--install-policy\rclosed"]) == ["--install-policy\rclosed"]
    assert record(["--p\r\nq"]) == ["--p\r\nq"]
    ## Non-UTF-8 argv byte (postinst runs LC_ALL=C) round-trips via
    ## surrogateescape instead of crashing a strict decode.
    assert record(["x\udcff"]) == ["x\udcff"]
    ## A genuine empty-string argument is distinct from a zero-arg call.
    assert record([""]) == [""]
    assert record([]) == []


def test_argv_recorder_survives_inherited_noclobber(tmp_path):
    ## An inherited SHELLOPTS=noclobber must not disable the recorder: a plain
    ## '>' to the (truncate-created) file would fail under noclobber, leaving a
    ## 0-byte argv file -> [] -> test_postinst_does_not_forward_garbage /
    ## _no_flag pass VACUOUSLY (the security regression check silently off).
    ## The stub's >| redirects defeat that. SHELLOPTS is inherited by bash, so
    ## setting it in the child env reproduces a noclobber-enabled builder shell.
    ut = tmp_path / "update-torbrowser"
    ut.write_text(POSTINST_STUBS["update-torbrowser"])
    ut.chmod(0o755)
    argv_file = tmp_path / "ut-argv"
    env = {"TEST_UT_ARGV": str(argv_file), "SHELLOPTS": "noclobber"}
    ## Two invocations: the second proves >| overwrites an already-existing file.
    subprocess.run([str(ut), "--install-policy", "closed"], env=env, check=True)
    subprocess.run([str(ut), "--install-policy", "open"], env=env, check=True)
    assert _read_argv(argv_file) == ["--install-policy", "open"]


def test_postinst_forwards_closed(tmp_path):
    ## anon_shared_inst_tb=closed -> the postinst must pass '--install-policy
    ## closed' to update-torbrowser, so it survives the later reset-env drop.
    ## Removing the forward (policy_args) drops it from the recorded argv.
    _proc, argv = _run_postinst(tmp_path, {"anon_shared_inst_tb": "closed"})
    assert argv is not None, "update-torbrowser was never invoked"
    assert _policy_value(argv) == "closed", argv


def test_postinst_no_flag_when_policy_unset(tmp_path):
    ## Unset policy -> no flag forwarded; update-torbrowser applies its own
    ## 'open' default. (none is covered by test_postinst_strict_mode.)
    _proc, argv = _run_postinst(tmp_path, {})
    assert argv is not None, "update-torbrowser was never invoked"
    assert "--install-policy" not in argv, argv


def test_postinst_does_not_forward_garbage(tmp_path):
    ## Only closed|open are forwarded. A stray value (here one that looks like a
    ## flag) must NOT be passed through as the --install-policy argument, or a
    ## downstream naive scanner could mis-read it as an option.
    _proc, argv = _run_postinst(tmp_path, {"anon_shared_inst_tb": "--input"})
    assert argv is not None, "update-torbrowser was never invoked"
    assert "--install-policy" not in argv, argv


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-v"]))
