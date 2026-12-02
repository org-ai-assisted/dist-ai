#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Formal verification of privleap's argument-count codec -- the pure framing
primitive on the untrusted wire path. Every privleap message carries its
argument count as one Base64-like character (int_to_msg_arg_count /
msg_arg_count_to_int in privleap.py), which an unprivileged client controls, so
a decode that returned an out-of-range or wrong count would mis-frame the
message the server then parses.

Two complementary methods per theorem, mirroring the stdisplay / secure-terminal
verify_*_formal.py suites:
  - Z3 (SMT): prove the property over a SYMBOLIC model of the codec's arithmetic,
    so it holds for the whole domain, not sampled points.
  - ENUMERATION against the REAL functions: run the ACTUAL codec from the
    checkout over its ENTIRE input domain (all 64 counts; every Unicode code
    point as a decode input) and confirm it matches the model point-for-point.
    This anchors the symbolic model to the real code, so the proof is about
    privleap's codec, not a detached copy.
  - CANARIES: every method is also run against a deliberately BROKEN model that
    it MUST catch, so a green run has teeth.

The codec alphabet is standard Base64 order: 0-9, A-Z, a-z, '+', '/', mapping
counts 0..63 to one character and back.

Theorems:
  T1  Bijection -- decode(encode(n)) == n for every count 0..63, so a client
      cannot make the server read a count other than the one it framed.
  T2  Decode soundness -- a character decodes iff it is in the alphabet, and any
      accepted character maps to a count in 0..63; every other character (all
      1.1M code points outside the alphabet) is REJECTED, never silently
      mapped to a value.
  T3  Encode range -- every count 0..63 encodes to exactly one alphabet
      character, and a count outside 0..63 is rejected rather than encoded.

Also verified here (theorems A1-A5): the AUTHORIZATION decision
(privleapd.authorize_user) -- the crown-jewel gate, since an action runs a
root-configured command and an authorization bypass is code execution as root.
The decision is a small TOTAL function of a handful of booleans (caller exists,
is root, action restricted, caller named in auth_uids, caller in an auth_gid);
Z3 proves its security properties over that whole boolean domain, and every
combination is enumerated against the REAL authorize_user to anchor the model.

SCOPE -- honest. This verifies the pure integer/character codec and the
authorization DECISION logic. The uid/gid RESOLUTION that feeds the decision
(reading the system password database, group membership) and the id validator
(regex over whole strings) are not pure functions of these inputs and remain
covered by the Hypothesis property tests and authorizer_test.py.
"""

import sys
from typing import Any

sys.dont_write_bytecode = True

try:
    import z3
except (ImportError, OSError) as exc:  # any z3 load failure must FAIL clean
    sys.stderr.write(
        "privleap-tests(verify_privleap_formal): FAIL missing dependency "
        "(z3 / python3-z3): %s\n" % exc
    )
    sys.exit(1)

## Import privleap the way the rest of the suite does: honour PRIVLEAP_REPO,
## exit 77 only when privleap is genuinely absent, exit 1 on a broken target.
from pl_testlib import import_privleap, import_privleapd  # noqa: E402

pl = import_privleap()
PrivleapCommon = pl.PrivleapCommon
PrivleapValidateType = pl.PrivleapValidateType
privleapd: Any = import_privleapd()
AuthStatus = privleapd.PrivleapdAuthStatus


## --- alphabet code points, as literals (ASCII-only source) ---
DIGIT_0 = 0x30  # '0'
DIGIT_9 = 0x39  # '9'
UPPER_A = 0x41  # 'A'
UPPER_Z = 0x5A  # 'Z'
LOWER_A = 0x61  # 'a'
LOWER_Z = 0x7A  # 'z'
PLUS = 0x2B  # '+'
SLASH = 0x2F  # '/'
MAX_COUNT = 63
MAX_CP = 0x10FFFF
INVALID = -1  # model sentinel for "the real decoder raises ValueError"


FAIL = 0
CANARIES_VERIFIED = [0]


def fail(msg):
    global FAIL
    FAIL += 1
    sys.stderr.write("FAIL: " + msg + "\n")


def _expect_caught(label, caught):
    if caught:
        CANARIES_VERIFIED[0] += 1
    else:
        fail("canary %s: a broken model was NOT caught" % label)


def z3_prove(name, claim, assumptions=(), report=True):
    solver = z3.Solver()
    for assumption in assumptions:
        solver.add(assumption)
    solver.add(z3.Not(claim))
    result = solver.check()
    if result == z3.unsat:
        return True
    if not report:
        return False
    if result == z3.sat:
        fail("Z3 %s: COUNTEREXAMPLE %s" % (name, solver.model()))
    else:
        fail("Z3 %s: proof INCOMPLETE (solver returned %s)" % (name, result))
    return False


## --- Z3 model of the codec, mirroring privleap.py ---


def _encode_z3(n, broken_off_by_one=False):
    """Symbolic count -> character code."""
    bias = 1 if broken_off_by_one else 0  # BUG: shifts the digit block by one
    return z3.If(
        n <= 9,
        DIGIT_0 + n + bias,
        z3.If(
            n <= 35,
            UPPER_A + (n - 10),
            z3.If(
                n <= 61,
                LOWER_A + (n - 36),
                z3.If(n == 62, z3.IntVal(PLUS), z3.IntVal(SLASH)),
            ),
        ),
    )


def _decode_z3(c, broken_widen=False):
    """Symbolic character code -> count, or INVALID for a non-alphabet code."""
    upper_hi = UPPER_Z + 1 if broken_widen else UPPER_Z  # BUG: accepts '['
    return z3.If(
        z3.And(c >= DIGIT_0, c <= DIGIT_9),
        c - DIGIT_0,
        z3.If(
            z3.And(c >= UPPER_A, c <= upper_hi),
            (c - UPPER_A) + 10,
            z3.If(
                z3.And(c >= LOWER_A, c <= LOWER_Z),
                (c - LOWER_A) + 36,
                z3.If(
                    c == PLUS,
                    z3.IntVal(62),
                    z3.If(c == SLASH, z3.IntVal(63), z3.IntVal(INVALID)),
                ),
            ),
        ),
    )


def _alphabet_z3(c):
    """The character code c is in the codec alphabet."""
    return z3.Or(
        z3.And(c >= DIGIT_0, c <= DIGIT_9),
        z3.And(c >= UPPER_A, c <= UPPER_Z),
        z3.And(c >= LOWER_A, c <= LOWER_Z),
        c == PLUS,
        c == SLASH,
    )


## --- pure-Python mirror of the Z3 model, for fast full-domain enumeration
## (invoking Z3 per code point would be far too slow). The enumeration confirms
## the REAL codec matches this mirror point-for-point, and the Z3 theorems above
## prove the mirror's logic, so the two together anchor the proof to real code.


def _encode_model_py(n):
    if 0 <= n <= 9:
        return DIGIT_0 + n
    if 10 <= n <= 35:
        return UPPER_A + (n - 10)
    if 36 <= n <= 61:
        return LOWER_A + (n - 36)
    if n == 62:
        return PLUS
    if n == 63:
        return SLASH
    return INVALID


def _decode_model_py(cp):
    if DIGIT_0 <= cp <= DIGIT_9:
        return cp - DIGIT_0
    if UPPER_A <= cp <= UPPER_Z:
        return (cp - UPPER_A) + 10
    if LOWER_A <= cp <= LOWER_Z:
        return (cp - LOWER_A) + 36
    if cp == PLUS:
        return 62
    if cp == SLASH:
        return 63
    return INVALID


## --- real-codec adapters (raising -> INVALID sentinel) ---


def _real_decode(cp):
    try:
        return PrivleapCommon.msg_arg_count_to_int(chr(cp))
    except ValueError:
        return INVALID


def _real_encode_code(n):
    try:
        return ord(PrivleapCommon.int_to_msg_arg_count(n))
    except ValueError:
        return INVALID


## --- T1: bijection ---


def t1_z3():
    n = z3.Int("n")
    dom = [n >= 0, n <= MAX_COUNT]
    z3_prove("T1-roundtrip", _decode_z3(_encode_z3(n)) == n, dom)


def t1_enumerate():
    for n in range(MAX_COUNT + 1):
        ch = PrivleapCommon.int_to_msg_arg_count(n)
        if PrivleapCommon.msg_arg_count_to_int(ch) != n:
            fail("T1-enum: real roundtrip broke at n=%d" % n)
            return
        ## Anchor the model's encode to the real one at this point.
        if _encode_model_py(n) != ord(ch):
            fail("T1-enum: model encode != real encode at n=%d" % n)
            return


def t1_canaries():
    n = z3.Int("n")
    dom = [n >= 0, n <= MAX_COUNT]
    _expect_caught(
        "T1-offbyone",
        not z3_prove(
            "T1-canary",
            _decode_z3(_encode_z3(n, broken_off_by_one=True)) == n,
            dom,
            report=False,
        ),
    )


## --- T2: decode soundness ---


def t2_z3():
    c = z3.Int("c")
    ## An accepted character (not INVALID) always yields a count in 0..63.
    z3_prove(
        "T2-decode-in-range",
        z3.Implies(
            _decode_z3(c) != INVALID,
            z3.And(_decode_z3(c) >= 0, _decode_z3(c) <= MAX_COUNT),
        ),
    )
    ## The accepted set is EXACTLY the alphabet.
    z3_prove(
        "T2-accepts-alphabet-only",
        (_decode_z3(c) != INVALID) == _alphabet_z3(c),
    )


def t2_enumerate():
    ## The whole Unicode code-point space, against the real decoder: every code
    ## point in the alphabet decodes to the model's value, every other code
    ## point is rejected.
    for cp in range(MAX_CP + 1):
        real = _real_decode(cp)
        if real != _decode_model_py(cp):
            fail(
                "T2-enum: real decode(%d)=%d but model=%d"
                % (cp, real, _decode_model_py(cp))
            )
            return
        if real != INVALID and not (0 <= real <= MAX_COUNT):
            fail("T2-enum: real decode(%d)=%d out of range" % (cp, real))
            return


def t2_canaries():
    c = z3.Int("c")
    ## A decoder that also accepted '[' (0x5B) would break "accepts alphabet
    ## only"; the widened model must be refuted.
    _expect_caught(
        "T2-widened",
        not z3_prove(
            "T2-canary",
            (_decode_z3(c, broken_widen=True) != INVALID) == _alphabet_z3(c),
            report=False,
        ),
    )
    ## And the real decoder must reject that same out-of-alphabet character.
    _expect_caught("T2-real-rejects-bracket", _real_decode(0x5B) == INVALID)


## --- T3: encode range ---


def t3_z3():
    n = z3.Int("n")
    ## Every count in range encodes to an alphabet character.
    z3_prove(
        "T3-encode-in-alphabet",
        _alphabet_z3(_encode_z3(n)),
        [n >= 0, n <= MAX_COUNT],
    )


def t3_enumerate():
    ## In range: exactly one alphabet character. Out of range: rejected.
    for n in range(MAX_COUNT + 1):
        ch = PrivleapCommon.int_to_msg_arg_count(n)
        if len(ch) != 1 or not _in_alphabet(ord(ch)):
            fail("T3-enum: encode(%d)=%r not a single alphabet char" % (n, ch))
            return
    for n in (-1, -1000, MAX_COUNT + 1, 1000):
        if _real_encode_code(n) != INVALID:
            fail("T3-enum: encode(%d) was accepted; should reject" % n)
            return


def t3_canaries():
    ## A model that claimed an out-of-range count still lands in the alphabet
    ## must be refuted (the unconstrained-domain proof is sat).
    n = z3.Int("n")
    _expect_caught(
        "T3-unbounded",
        not z3_prove(
            "T3-canary", _alphabet_z3(_encode_z3(n)), report=False
        ),
    )


def _in_alphabet(cp):
    return (
        DIGIT_0 <= cp <= DIGIT_9
        or UPPER_A <= cp <= UPPER_Z
        or LOWER_A <= cp <= LOWER_Z
        or cp == PLUS
        or cp == SLASH
    )


## ===========================================================================
## Authorization decision (privleapd.authorize_user) -- A1..A5.
## authorize_user (privleapd.py:748-781) is a TOTAL function of five booleans:
##   exists  is_root  restricted  in_uids (caller named in auth_uids)
##   in_gid  (caller is a member of a named auth_gid)
## Z3 proves its security properties over the whole boolean domain; the
## enumeration then drives the REAL function through every combination.
## ===========================================================================

## Symbolic result codes (distinct namespace from the codec's INVALID).
Z_MISSING = 0
Z_AUTHORIZED = 1
Z_UNAUTHORIZED = 2


def _authz_z3(exists, is_root, restricted, in_uids, in_gid, broken_allow=False):
    """
    Symbolic mirror of authorize_user's control flow. An empty auth set can
    never contain the caller, so `in_uids` / `in_gid` already fold the real
    code's `len(...) != 0` guards. `broken_allow` flips the final deny to a
    grant -- the canary the anti-ACE proof MUST refute.
    """
    default = z3.IntVal(Z_AUTHORIZED if broken_allow else Z_UNAUTHORIZED)
    return z3.If(
        z3.Not(exists),
        z3.IntVal(Z_MISSING),
        z3.If(
            is_root,
            z3.IntVal(Z_AUTHORIZED),
            z3.If(
                z3.Not(restricted),
                z3.IntVal(Z_AUTHORIZED),
                z3.If(
                    in_uids,
                    z3.IntVal(Z_AUTHORIZED),
                    z3.If(in_gid, z3.IntVal(Z_AUTHORIZED), default),
                ),
            ),
        ),
    )


def a_z3():
    exists, is_root, restricted, in_uids, in_gid = z3.Bools(
        "exists is_root restricted in_uids in_gid"
    )
    result = _authz_z3(exists, is_root, restricted, in_uids, in_gid)
    ## A1 anti-ACE: no grant without a matching rule.
    z3_prove(
        "A1-no-grant-without-rule",
        z3.Implies(
            result == Z_AUTHORIZED,
            z3.Or(is_root, z3.Not(restricted), in_uids, in_gid),
        ),
        [exists],
    )
    ## A1' the exact restricted-and-unmatched case denies (not missing/allow).
    z3_prove(
        "A1-restricted-unmatched-denied",
        z3.Implies(
            z3.And(
                exists,
                z3.Not(is_root),
                restricted,
                z3.Not(in_uids),
                z3.Not(in_gid),
            ),
            result == Z_UNAUTHORIZED,
        ),
    )
    ## A2 root always authorized.
    z3_prove(
        "A2-root-authorized",
        z3.Implies(z3.And(exists, is_root), result == Z_AUTHORIZED),
    )
    ## A3 an unrestricted action is authorized for any existing user.
    z3_prove(
        "A3-unrestricted-authorized",
        z3.Implies(
            z3.And(exists, z3.Not(restricted)), result == Z_AUTHORIZED
        ),
    )
    ## A4 a matching uid or group grant is honoured.
    z3_prove(
        "A4-uid-grant",
        z3.Implies(z3.And(exists, in_uids), result == Z_AUTHORIZED),
    )
    z3_prove(
        "A4-gid-grant",
        z3.Implies(z3.And(exists, in_gid), result == Z_AUTHORIZED),
    )
    ## A5 a nonexistent caller is reported missing, never authorized.
    z3_prove(
        "A5-missing", z3.Implies(z3.Not(exists), result == Z_MISSING)
    )


def a_canaries():
    exists, is_root, restricted, in_uids, in_gid = z3.Bools(
        "exists is_root restricted in_uids in_gid"
    )
    broken = _authz_z3(
        exists, is_root, restricted, in_uids, in_gid, broken_allow=True
    )
    ## A model that defaults to allow must FAIL the anti-ACE property.
    _expect_caught(
        "A1-default-allow",
        not z3_prove(
            "A1-canary",
            z3.Implies(
                broken == Z_AUTHORIZED,
                z3.Or(is_root, z3.Not(restricted), in_uids, in_gid),
            ),
            [exists],
            report=False,
        ),
    )


def _authz_model_py(exists, is_root, restricted, in_uids, in_gid):
    if not exists:
        return AuthStatus.USER_MISSING
    if is_root:
        return AuthStatus.AUTHORIZED
    if not restricted:
        return AuthStatus.AUTHORIZED
    if in_uids:
        return AuthStatus.AUTHORIZED
    if in_gid:
        return AuthStatus.AUTHORIZED
    return AuthStatus.UNAUTHORIZED


def _make_authz_action(restricted, in_uids, in_gid):
    ## The constructor mandates at least one auth user/group (every real action
    ## is restricted); pass a placeholder to get a valid object, then set the
    ## three decision inputs authorize_user actually reads. This exercises
    ## authorize_user's logic directly, INCLUDING the defensively-unrestricted
    ## branch a constructed action never reaches.
    action = pl.PrivleapAction(
        action_name="verify-authz",
        action_command="echo hi",
        auth_user_ids=["root"],
        auth_group_ids=None,
        target_user_id=None,
        target_group_id=None,
    )
    action.auth_restricted = restricted
    ## auth_uids / auth_gids resolve FRESH from the name lists (properties), so
    ## drive the two decision inputs via names; _authz_enumerate mocks
    ## normalize_user_id / normalize_group_id to resolve a non-empty list to the
    ## caller uid / gid 7 (matching fake_getgrouplist), so in_uids / in_gid hold.
    action.auth_user_names = ["verify-authz-u"] if in_uids else []
    action.auth_group_names = ["verify-authz-g"] if in_gid else []
    return action


def _authz_enumerate(report=True):
    """
    Drive the REAL authorize_user through all 32 boolean combinations and
    compare to the model. Returns True if any mismatch was found. `report`
    False is the canary path: a mismatch is EXPECTED, so it is returned rather
    than printed as a FAIL.
    """
    import pwd as real_pwd  # pylint: disable=import-outside-toplevel
    import grp as real_grp  # pylint: disable=import-outside-toplevel

    orig_getpwuid = privleapd.pwd.getpwuid
    orig_getgrouplist = privleapd.os.getgrouplist
    ## auth_uids / auth_gids are properties resolving the name lists via these
    ## staticmethods; mock them so a non-empty list resolves to the caller uid /
    ## gid 7. Save the raw staticmethod descriptors for an exact restore.
    orig_norm_user = PrivleapCommon.__dict__["normalize_user_id"]
    orig_norm_group = PrivleapCommon.__dict__["normalize_group_id"]
    try:
        for exists in (False, True):
            for is_root in (False, True):
                for restricted in (False, True):
                    for in_uids in (False, True):
                        for in_gid in (False, True):
                            uid = 0 if is_root else 1000

                            def fake_getpwuid(
                                arg, _exists=exists, _uid=uid
                            ):
                                if not _exists:
                                    raise KeyError(arg)
                                return real_pwd.struct_passwd(
                                    ("verifyuser", "x", _uid, 500, "", "", "")
                                )

                            def fake_getgrouplist(
                                _name, _gid, _in_gid=in_gid
                            ):
                                return [7] if _in_gid else [99]

                            def fake_norm_user(_name, _uid=uid):
                                return real_pwd.struct_passwd(
                                    ("verifyuser", "x", _uid, 500, "", "", "")
                                )

                            def fake_norm_group(_name):
                                return real_grp.struct_group(
                                    ("verifygroup", "x", 7, [])
                                )

                            privleapd.pwd.getpwuid = fake_getpwuid
                            privleapd.os.getgrouplist = fake_getgrouplist
                            PrivleapCommon.normalize_user_id = staticmethod(
                                fake_norm_user
                            )
                            PrivleapCommon.normalize_group_id = staticmethod(
                                fake_norm_group
                            )
                            action = _make_authz_action(
                                restricted, in_uids, in_gid
                            )
                            real = privleapd.authorize_user(action, uid)
                            model = _authz_model_py(
                                exists, is_root, restricted, in_uids, in_gid
                            )
                            if real != model:
                                if report:
                                    fail(
                                        "A-enum: real authorize_user != model "
                                        "at (exists=%s is_root=%s restricted=%s"
                                        " in_uids=%s in_gid=%s): real=%s "
                                        "model=%s"
                                        % (
                                            exists,
                                            is_root,
                                            restricted,
                                            in_uids,
                                            in_gid,
                                            real,
                                            model,
                                        )
                                    )
                                return True
    finally:
        privleapd.pwd.getpwuid = orig_getpwuid
        privleapd.os.getgrouplist = orig_getgrouplist
        PrivleapCommon.normalize_user_id = orig_norm_user
        PrivleapCommon.normalize_group_id = orig_norm_group
    return False


def a_enumerate():
    _authz_enumerate(report=True)


def a_enumerate_canary():
    """The enumeration must CATCH a real function that grants by default: patch
    authorize_user's deny path and confirm the model comparison flags it."""
    orig = privleapd.authorize_user

    def broken_authorize(action, user_uid):
        status = orig(action, user_uid)
        ## Turn every UNAUTHORIZED into a grant -- an anti-ACE regression.
        if status == AuthStatus.UNAUTHORIZED:
            return AuthStatus.AUTHORIZED
        return status

    privleapd.authorize_user = broken_authorize
    try:
        caught = _authz_enumerate(report=False)
    finally:
        privleapd.authorize_user = orig
    _expect_caught("A-enum-default-allow", caught)


## ===========================================================================
## validate_id alphabet (V) -- EXHAUSTIVE per-code-point verification.
## validate_id is an anchored [class]+ regex, not integer arithmetic, so this
## uses the file's ENUMERATION method rather than Z3: it sweeps EVERY Unicode
## code point as a single-character name and checks the security invariant
## directly -- nothing validate_id accepts, for ANY type, is whitespace, a
## control byte, NUL, or non-ASCII (the bytes that would split a protocol field
## or a config line). Because each validator anchors a single character class,
## a per-character alphabet free of forbidden bytes extends to whole strings;
## the length bound is checked at its boundary.
## ===========================================================================

_ALL_VTYPES = list(PrivleapValidateType)


def _vid_accepts(cp, vtype):
    return PrivleapCommon.validate_id(chr(cp), vtype)


def _is_forbidden_byte(cp):
    ch = chr(cp)
    return cp == 0 or cp > 0x7F or ch.isspace() or not ch.isprintable()


def _v_sweep(accepts, report=True):
    """Sweep every code point, every validate type: return True if `accepts`
    grants a forbidden byte. `report` False is the canary path (a hit is
    EXPECTED, so it is returned rather than printed as a FAIL)."""
    for cp in range(MAX_CP + 1):
        if not _is_forbidden_byte(cp):
            continue
        for vtype in _ALL_VTYPES:
            if accepts(cp, vtype):
                if report:
                    fail(
                        "V-enum: validate_id accepted forbidden byte U+%04X "
                        "for %s" % (cp, vtype)
                    )
                return True
    return False


def v_enumerate():
    ## An accepted single-character name is never a forbidden byte.
    _v_sweep(_vid_accepts, report=True)


def v_length():
    ## The 100-character bound holds for every type: a 101-char string built
    ## only from that type's own accepted characters is still rejected.
    for vtype in _ALL_VTYPES:
        sample = None
        for cp in range(0x80):
            if _vid_accepts(cp, vtype):
                sample = chr(cp)
                break
        if sample is None:
            continue  ## a type that accepts no single char (e.g. CONFIG_FILE)
        if PrivleapCommon.validate_id(sample * 101, vtype):
            fail("V-length: 101 accepted chars not rejected for %s" % vtype)
            return


def v_canary():
    ## The sweep has teeth only if it CATCHES a validator that accepts a
    ## forbidden byte: run the REAL sweep against the real validator widened to
    ## also accept space, and confirm it flags it.
    def _accepts_space(cp, vtype):
        return _vid_accepts(cp, vtype) or cp == 0x20

    _expect_caught(
        "V-catches-space-acceptor", _v_sweep(_accepts_space, report=False)
    )


def main():
    sys.stdout.write(
        "verify_privleap_formal: Z3 + full-domain enumeration of the "
        "argument-count codec\n"
    )
    sys.stdout.write("  T1  bijection -- Z3 roundtrip + real 0..63 enumeration\n")
    t1_z3()
    t1_enumerate()
    t1_canaries()

    sys.stdout.write(
        "  T2  decode soundness -- Z3 range/alphabet + real full-Unicode sweep\n"
    )
    t2_z3()
    t2_enumerate()
    t2_canaries()

    sys.stdout.write(
        "  T3  encode range -- Z3 alphabet image + real in/out-of-range enum\n"
    )
    t3_z3()
    t3_enumerate()
    t3_canaries()

    sys.stdout.write(
        "  A1-A5  authorization decision -- Z3 security properties + real "
        "authorize_user over all 32 input combinations\n"
    )
    a_z3()
    a_enumerate()
    a_canaries()
    a_enumerate_canary()

    sys.stdout.write(
        "  V  validate_id alphabet -- exhaustive per-code-point sweep: no "
        "accepted name carries a forbidden byte\n"
    )
    v_enumerate()
    v_length()
    v_canary()

    sys.stdout.write(
        "verify_privleap_formal: %d canaries verified, %d obligations failed\n"
        % (CANARIES_VERIFIED[0], FAIL)
    )
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
