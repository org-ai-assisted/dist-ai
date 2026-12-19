#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Regression tests for kloak's privilege-separation hardening.

kloak was split into a libinput proxy (/usr/bin/kloak) that fork+execve's a
sandboxed Wayland adapter (/usr/bin/kloakwl). kloakwl builds an in-process
sandbox: an unprivileged user namespace plus mnt/net/ipc/pid/uts/cgroup
namespaces, pivot_root into an empty root, a drop of all capabilities, and a
drop to the unprivileged kloakwl uid/gid. Because kloakwl inherits the systemd
unit's seccomp filter and namespace policy, and is launched via an AppArmor
transition, several invariants must hold together or the daemon dies at startup:

  * kloak.service SystemCallFilter must be GROUP-based, not a hand-maintained
    list of individual syscall names. Groups are arch-neutral (systemd expands
    each to the syscalls that exist on the running arch), so no x86-only name can
    be silently omitted on arm64 -- the root cause of the original arm64 SIGSYS
    crash loop. A bare hand-list is the regression this guards against. It must
    carry @system-service (baseline, which already includes @setuid for the
    uid/gid drop) and @mount (kloakwl's mount/pivot_root/chroot, NOT part of
    @system-service). @sandbox (seccomp/landlock) and @privileged are NOT needed:
    kloakwl uses neither seccomp nor landlock, and its unshare runs under the
    baseline. Verified empirically: kloakwl's full unshare(CLONE_NEW*) plus
    mount/pivot_root run under `@system-service @mount`.
  * RestrictNamespaces, IF SET, must PERMIT the namespaces kloakwl unshares; a
    bare RestrictNamespaces=true denies all of them and kills the sandbox. It is
    OPTIONAL: absent (no restriction, every namespace allowed) is the current,
    correct state -- even a specific allow-list did not cleanly permit
    CLONE_NEWTIME on systemd < 258.
  * NoNewPrivileges must not be =true: kloak execs kloakwl under a SEPARATE,
    broader AppArmor profile (Px), and no_new_privs forbids an exec transition to
    a non-subset profile, so the spawn is denied ("info=no new privs"). Absent
    (default no) is correct; only an explicit =true breaks it.
  * CapabilityBoundingSet must grant CAP_SETUID/CAP_SETGID: kloakwl drops to an
    unprivileged uid BEFORE it unshares, while its effective set is masked to the
    bounding set, so the drop fails EPERM without them. sys_admin/sys_chroot are
    NOT needed -- kloakwl's mount/pivot_root run inside its own new user namespace.
  * usr.bin.kloak must AUTHORIZE the exec of /usr/bin/kloakwl, or AppArmor denies
    the spawn.
  * a usr.bin.kloakwl profile must exist and grant the sandbox operations (user
    namespace creation, mount, pivot_root), capability dac_override (to traverse
    the user-owned /run/user/<uid> to the Wayland socket), the numeric-pid
    uid/gid map writes (AppArmor mediates the resolved pid path, not /proc/self),
    and /tmp for the pivot_root tmpfs tree.
  * the unprivileged kloakwl user/group must be created, or kloakwl FATALs when
    it looks them up to drop privileges.

All files are read from the REAL kloak checkout (resolved via KLOAK_REPO); no
copy, no body-cut.
"""

import os
import re
import tempfile
import unittest
from unittest import mock

## systemd syscall groups kloak's unit genuinely needs, arch-neutral (the
## replacement for a bare arm64-fragile hand-list):
##   * @system-service -- the service baseline; already includes @setuid
##     (kloakwl's setresuid/setgid/setgroups drop) and @process, so neither is
##     listed separately.
##   * @mount -- kloakwl's mount/pivot_root/chroot; NOT part of @system-service.
## NOT required: @sandbox (seccomp/landlock -- kloakwl uses neither) and
## @privileged (kloakwl's unshare + mount run via @system-service/@mount; no
## privileged syscall is needed). Verified empirically: kloakwl's full
## unshare(CLONE_NEW*) + mount/pivot_root run under `@system-service @mount`.
REQUIRED_SYSCALL_GROUPS = (
    '@system-service',
    '@mount',
)

## Namespaces kloakwl's self_sandbox unshares that RestrictNamespaces must allow;
## omitting any one makes systemd deny that unshare (EPERM) and the sandbox dies.
## CLONE_SYSVSEM and CLONE_NEWTIME have no RestrictNamespaces token, so are not
## listed here.
REQUIRED_NAMESPACES = ('user', 'pid', 'net', 'ipc', 'uts', 'cgroup', 'mnt')

## Every namespace type systemd's RestrictNamespaces understands. With no
## assignment (or an explicit false) all of them are allowed; a positive list
## is an allow-list that restricts to the listed set.
ALL_SYSTEMD_NAMESPACES = frozenset(
    ('cgroup', 'ipc', 'net', 'mnt', 'pid', 'user', 'uts'))

## systemd's full boolean spellings (src/basic/parse-util.c parse_boolean):
## a RestrictNamespaces=/NoNewPrivileges= value equal to one of these IS a
## boolean, not a namespace token. No namespace name collides with them.
SYSTEMD_TRUE = frozenset(('1', 'yes', 'y', 'true', 't', 'on'))
SYSTEMD_FALSE = frozenset(('0', 'no', 'n', 'false', 'f', 'off'))

## Maps each MS_* flag the kloakwl XKB read-only remount passes to its AppArmor
## mount-option token. MS_REMOUNT is the `remount` rule KEYWORD (not an options=
## token) and is handled separately; every other flag must appear in the rule's
## options=(...)/in(...) set. A flag kloakwl passes with no entry here fails the
## drift guard loudly (a flag it cannot check is a flag that can silently drift),
## so extend this map when the C remount gains a flag.
MS_FLAG_TO_AA_OPTION = {
    'MS_RDONLY': 'ro',
    'MS_BIND': 'bind',
    'MS_NOSUID': 'nosuid',
    'MS_NODEV': 'nodev',
    'MS_NOEXEC': 'noexec',
    'MS_NOSYMFOLLOW': 'nosymfollow',
}


def _repo() -> str:
    return os.path.abspath(os.environ.get('KLOAK_REPO', '').strip() or '/')


def _read(rel_path: str) -> str:
    with open(os.path.join(_repo(), rel_path), encoding='utf-8') as handle:
        return handle.read()


def _require_source() -> None:
    ## Skip unless KLOAK_REPO points at a kloak SOURCE checkout. Every config
    ## file setUpClass reads (kloak.service, the apparmor profiles, the sysusers
    ## drop-in) also exists on an INSTALLED system under '/', so keying the guard
    ## on one of them lets an installed-only invocation (KLOAK_REPO unset -> '/')
    ## pass and then crash setUpClass with FileNotFoundError. The debian/
    ## packaging dir exists ONLY in a source checkout, so it is the right
    ## discriminator: a real checkout (debian/ present) RUNS the assertions -- a
    ## present-but-wrong config is caught, not skipped -- while an installed
    ## system skips cleanly.
    if not os.path.isdir(os.path.join(_repo(), 'debian')):
        ## style-ok: allow-skip: kloak source absent (not a --component run)
        raise unittest.SkipTest(
            'kloak source (debian/) not found under %s -- set KLOAK_REPO or '
            'install the kloak source' % _repo())


class PrivsepHardening(unittest.TestCase):
    service_text: str
    kloak_aa: str
    kloakwl_aa: str
    sysusers_text: str

    @classmethod
    def setUpClass(cls) -> None:
        _require_source()
        cls.service_text = _read('usr/lib/systemd/system/kloak.service')
        cls.kloak_aa = _read('etc/apparmor.d/usr.bin.kloak')
        cls.kloakwl_aa = _read('etc/apparmor.d/usr.bin.kloakwl')
        cls.sysusers_text = _read('usr/lib/sysusers.d/kloak.conf')

    def _directive_tokens(self, text: str, name: str) -> list[str]:
        ## systemd MERGES repeated SystemCallFilter=/RestrictNamespaces= (and the
        ## other list directives) -- it does NOT take the last line -- so union the
        ## tokens of every matching line. An assignment with an empty value resets
        ## the list (systemd.exec(5)).
        tokens: list[str] = []
        for line in text.splitlines():
            match = re.match(r'\s*%s=(.*)' % re.escape(name), line)
            if match is None:
                continue
            value = match.group(1).strip()
            if value == '':
                tokens = []
                continue
            tokens.extend(value.split())
        return tokens

    def _directive_values(self, text: str, name: str) -> list[str]:
        ## The ordered raw value of EACH matching assignment (not unioned), for a
        ## directive whose repeated-assignment merge is order-sensitive. An empty
        ## value is kept -- it resets the directive (systemd.exec(5)).
        values: list[str] = []
        for line in text.splitlines():
            match = re.match(r'\s*%s=(.*)' % re.escape(name), line)
            if match is None:
                continue
            values.append(match.group(1).strip())
        return values

    def _syscall_additive_tokens(self, text: str) -> list[str]:
        ## The ADDITIVE SystemCallFilter tokens only -- what the arm64
        ## bare-syscall guard must vet; a subtraction never reintroduces that
        ## risk. systemd subtracts via TWO mechanisms (systemd.exec(5)):
        ##   * a whole assignment whose FIRST char is '~' is a deny-list -- every
        ##     name on that line is subtracted (e.g. '~memfd_create memfd_secret'
        ##     removes both), so skip the line entirely;
        ##   * on an otherwise-additive line, an inline '~name' removes just that
        ##     name (kloak's '@system-service @mount ~memfd_create'), so drop the
        ##     '~'-prefixed tokens and keep the rest.
        ## An empty value resets the list.
        additive: list[str] = []
        for line in text.splitlines():
            match = re.match(r'\s*SystemCallFilter=(.*)', line)
            if match is None:
                continue
            value = match.group(1).strip()
            if value == '':
                additive = []
                continue
            if value.startswith('~'):
                continue
            additive.extend(
                token for token in value.split() if not token.startswith('~'))
        return additive

    def _check_syscall_filter_group_based(self, text: str) -> None:
        ## Shared body so a regression test can drive it with a synthetic
        ## SystemCallFilter= config, not only the real service.
        tokens = self._directive_tokens(text, 'SystemCallFilter')
        self.assertTrue(tokens, 'kloak.service has no SystemCallFilter')
        ## The first (post-reset) token sets the filter MODE. It must be an
        ## allow-list of groups, never a deny-list. A later ~syscall subtracts
        ## from the allow-list (e.g. ~memfd_create so MemoryDenyWriteExecute
        ## works) and does NOT reintroduce the bare individual-syscall arm64
        ## SIGSYS risk this guards against -- the required groups still cover it.
        self.assertFalse(
            tokens[0].startswith('~'),
            'SystemCallFilter starts as a deny-list (%r); kloak uses an '
            'allow-list of groups with optional ~subtractions' % tokens)
        ## The arm64 SIGSYS guard proper: every ADDITIVE token must be a @group,
        ## never a bare individual syscall name (a hand-list silently omits
        ## arm64-only syscalls). Polarity is PER ASSIGNMENT: a leading '~'
        ## subtracts the whole line, so a '~a b' line adds nothing to vet.
        additive = self._syscall_additive_tokens(text)
        non_groups = [
            token for token in additive if not token.startswith('@')]
        self.assertFalse(
            non_groups,
            'SystemCallFilter lists bare individual syscalls %r, not arch-neutral '
            '@groups; a hand-list is the arm64 SIGSYS regression this guards. '
            'Filter: %r' % (non_groups, tokens))
        for group in REQUIRED_SYSCALL_GROUPS:
            self.assertIn(
                group, additive,
                "SystemCallFilter is missing the %s syscall group kloak needs "
                "(@system-service = baseline incl. @setuid; @mount = kloakwl's "
                "mount/pivot_root). Filter: %r" % (group, tokens))

    def test_syscall_filter_is_group_based(self) -> None:
        self._check_syscall_filter_group_based(self.service_text)

    def test_syscall_filter_subtraction_forms_accepted(self) -> None:
        ## Both systemd subtraction forms are valid and must pass:
        ##   * inline '~name' on an additive line (kloak's real service);
        ##   * a whole line whose first char is '~' (every name subtracted) -- a
        ##     per-token check wrongly rejected its 2nd+ bare name as additive.
        inline = 'SystemCallFilter=@system-service @mount ~memfd_create\n'
        self._check_syscall_filter_group_based(inline)
        deny_line = (
            'SystemCallFilter=@system-service @mount\n'
            'SystemCallFilter=~memfd_create memfd_secret\n')
        self._check_syscall_filter_group_based(deny_line)

    def test_syscall_filter_rejects_bare_additive_syscall(self) -> None:
        ## The arm64 SIGSYS guard still fires: a bare (non-@group, non-'~')
        ## syscall on an additive line is the hand-list regression it catches.
        bare = 'SystemCallFilter=@system-service @mount read\n'
        with self.assertRaises(AssertionError):
            self._check_syscall_filter_group_based(bare)

    def test_restrictnamespaces_permits_sandbox(self) -> None:
        values = self._directive_values(self.service_text, 'RestrictNamespaces')
        if not values:
            ## Absent RestrictNamespaces = no namespace restriction = every
            ## namespace kloakwl unshares is permitted; this is the current,
            ## correct service. A PRESENT value must still permit the required
            ## namespaces (checked below) so a future re-add cannot silently
            ## reintroduce the RestrictNamespaces=true sandbox kill.
            return
        ## Compute the EFFECTIVE allowed namespace set the way systemd merges
        ## repeated RestrictNamespaces= in order (systemd.exec(5)); kloakwl can
        ## only unshare a namespace that ends up allowed:
        ##   * true/yes/1/on     -> allow NONE (restrict all)
        ##   * false/no/0/off/"" -> allow ALL (reset to no restriction)
        ##   * a bare list       -> an allow-list: the FIRST restricts to the
        ##                          listed set, later ones UNION more in
        ##   * a '~' list        -> a deny-list: REMOVE the listed from allowed
        ## So a trailing `=true`, a shortened list, or a '~' deny of a needed
        ## namespace leaves it un-allowed -- the regression this guards. A
        ## boolean is NOT fatal on its own: `=true` followed by the allow-list
        ## re-grants every namespace (verified with systemctl show -p
        ## RestrictNamespaces), so rejecting a boolean token outright would
        ## false-positive on a working config.
        ## Scope: this models the realistic single-[Service] directive -- boolean
        ## reset, positive-list union, '~' deny. It deliberately does NOT
        ## reimplement systemd's full parser (section-keyed directive tables, or
        ## the atomic rejection of a list carrying an unknown token): kloak.service
        ## is one [Service] line, none of those are realistic regressions here,
        ## and a typo that drops a REQUIRED namespace is already caught below.
        allowed = set(ALL_SYSTEMD_NAMESPACES)
        restricted = False
        for value in values:
            lowered = value.lower()
            if value == '' or lowered in SYSTEMD_FALSE:
                allowed = set(ALL_SYSTEMD_NAMESPACES)
                restricted = False
            elif lowered in SYSTEMD_TRUE:
                allowed = set()
                restricted = True
            elif value.startswith('~'):
                deny = {token.lstrip('~') for token in value.split()}
                base = allowed if restricted else set(ALL_SYSTEMD_NAMESPACES)
                allowed = base - deny
                restricted = True
            else:
                listed = set(value.split())
                allowed = listed if not restricted else (allowed | listed)
                restricted = True
        missing = [ns for ns in REQUIRED_NAMESPACES if ns not in allowed]
        self.assertFalse(
            missing,
            "effective RestrictNamespaces does not allow %r that kloakwl's "
            "self_sandbox unshares; allowed set is %r. Assignments (in order): "
            "%r" % (missing, sorted(allowed), values))

    def test_no_new_privileges_off_for_profile_transition(self) -> None:
        tokens = self._directive_tokens(self.service_text, 'NoNewPrivileges')
        if not tokens:
            ## Absent NoNewPrivileges defaults to no (off), which is what the
            ## kloak->kloakwl AppArmor Px transition needs. Absence is correct;
            ## only an explicit =true would break the transition (checked below).
            return
        self.assertNotIn(
            tokens[-1].lower(), SYSTEMD_TRUE,
            "NoNewPrivileges=%s blocks the kloak->kloakwl AppArmor Px transition: "
            "no_new_privs forbids a transition to kloakwl's broader (non-subset) "
            "profile, so kloak restart-loops" % tokens[-1])

    def test_bounding_set_permits_privilege_drop(self) -> None:
        tokens = self._directive_tokens(self.service_text, 'CapabilityBoundingSet')
        self.assertTrue(tokens, 'kloak.service has no CapabilityBoundingSet')
        for cap in ('CAP_SETUID', 'CAP_SETGID'):
            self.assertIn(
                cap, tokens,
                "CapabilityBoundingSet lacks %s; kloakwl's pre-unshare privilege "
                "drop (setgroups/setresuid) fails EPERM. Value: %r" % (cap, tokens))

    def test_kloak_apparmor_requires_kloakwl_profile_transition(self) -> None:
        ## kloak must exec kloakwl under a discrete/child AppArmor PROFILE
        ## transition (Px/Cx family) -- the thing that gives the privilege
        ## separation: kloakwl runs under its OWN broader profile. An inherit
        ## (ix) transition would run kloakwl under kloak's narrow profile (no
        ## separation, and the sandbox build is then denied); an unconfined
        ## (ux/Ux) transition would drop confinement entirely. Either is a
        ## privsep regression, so a bare ix/ux/Ux must fail this -- it is NOT
        ## enough that SOME transition authorizes the execve. A FALLBACK form
        ## (PUx/Pux, Pix/Cix, ...) must fail too: it runs kloakwl unconfined or
        ## under kloak's own profile when the target profile is absent, silently
        ## losing the separation. So require a BARE profile transition (exactly
        ## P/p/C/c, optionally after read/mem perms). Absence of any rule means
        ## AppArmor denies the spawn.
        match = re.search(
            r'^\s*/usr/bin/kloakwl\s+([^,]*?)\s*,', self.kloak_aa, re.MULTILINE)
        self.assertIsNotNone(
            match,
            'usr.bin.kloak has no exec rule for /usr/bin/kloakwl, so AppArmor '
            'denies the kloak->kloakwl execve')
        assert match is not None  # narrow for mypy; asserted above
        perms = match.group(1).strip()
        ## Split off a named-transition target (`Px -> profile`) first, then read
        ## the exec mode from the head. apparmor_parser accepts file-perm letters
        ## (r/m/w/l/k/a) on EITHER side of the exec 'x' (rPx, Pxr, Pixr all parse),
        ## and 'x' is the only exec marker, so capture the run of transition
        ## letters [pPcCuUi] immediately before that sole 'x'.
        head, named, target = perms.partition('->')
        mode = re.search(r'([pPcCuUi]*)x', head)
        self.assertIsNotNone(
            mode,
            'usr.bin.kloak kloakwl rule %r carries no exec (x) transition mode'
            % perms)
        assert mode is not None  # narrow for mypy; asserted above
        qualifier = mode.group(1)
        self.assertRegex(
            qualifier, r'^[PpCc]$',
            "usr.bin.kloak execs kloakwl with transition mode '%sx', not a BARE "
            "profile (Px/Cx) transition: 'ix' inherits kloak's profile (no "
            "separation), 'ux'/'Ux' runs kloakwl unconfined, and a fallback form "
            "(e.g. 'PUx'/'Pix') drops to unconfined/inherit when the target "
            "profile is absent -- all defeat the privsep" % qualifier)
        ## A named transition must target kloakwl's OWN profile. A bare `Px,`
        ## (no `->`) already transitions to the profile named for the executable
        ## (/usr/bin/kloakwl), which is correct; `-> usr.bin.kloak` (kloak's own
        ## narrow profile) or any other target runs kloakwl confined to the wrong
        ## profile, so its sandbox build (userns/mount/pivot_root) is denied.
        if named:
            self.assertEqual(
                target.strip(), '/usr/bin/kloakwl',
                "usr.bin.kloak execs kloakwl with a named transition to %r, not "
                "kloakwl's own profile (/usr/bin/kloakwl); the wrong target "
                "profile denies kloakwl's sandbox build" % target.strip())

    def test_kloakwl_apparmor_profile_grants_sandbox(self) -> None:
        self.assertIn(
            '/usr/bin/kloakwl', self.kloakwl_aa,
            'usr.bin.kloakwl does not attach to /usr/bin/kloakwl')
        for rule in ('userns', 'mount', 'pivot_root'):
            self.assertRegex(
                self.kloakwl_aa, r'(?m)^\s*%s\b' % rule,
                "usr.bin.kloakwl is missing the '%s' rule kloakwl's sandbox "
                "needs; AppArmor would deny it" % rule)

    def test_kloakwl_apparmor_profile_privdrop_and_mapping(self) -> None:
        self.assertRegex(
            self.kloakwl_aa, r'(?m)^\s*capability\s+dac_override\b',
            'usr.bin.kloakwl lacks capability dac_override; as root (pre-drop) it '
            'cannot traverse the user-owned /run/user/<uid> to the Wayland socket')
        ## The three map files may be written as separate lines
        ## (@{PROC}/@{pid}/uid_map rw) or as one brace alternation
        ## (@{PROC}/@{pid}/{uid_map,gid_map,setgroups} rw); apparmor_parser expands
        ## the brace, so both are equivalent. Accept either shape -- do NOT
        ## reimplement apparmor's full alternation grammar (the realistic profile
        ## is one of these two forms). What matters is a writable rule on the
        ## numeric-@{pid} path, not /proc/self. The brace branch requires the map
        ## name to be a COMPLETE comma-delimited alternative (bounded by { or , on
        ## the left and , or } on the right), not a substring: a \b word boundary
        ## would wrongly accept {uid_map.bak,...} or {task/uid_map,...}, which
        ## AppArmor expands to the .bak / task/ paths, NOT the real map files.
        for mapfile in ('uid_map', 'gid_map', 'setgroups'):
            self.assertRegex(
                self.kloakwl_aa,
                r'(?m)^\s*@\{PROC\}/@\{pid\}/(?:%s|\{(?:[^}]*,)?%s(?:,[^}]*)?\})'
                r'\s+\S*w' % (mapfile, mapfile),
                "usr.bin.kloakwl lacks a writable @{PROC}/@{pid}/%s rule; AppArmor "
                "mediates the resolved numeric-pid path, not the /proc/self magic "
                "symlink, so a @{PROC}/self rule never matches" % mapfile)
        self.assertRegex(
            self.kloakwl_aa, r'(?m)^\s*/tmp/\S*\s+\S*w',
            'usr.bin.kloakwl lacks /tmp write; kloakwl cannot build the tmpfs tree '
            'it pivot_roots into')

    def test_kloakwl_system_user_created(self) -> None:
        ## sysusers 'u' line creates the user and its matching group; kloakwl
        ## getpwnam/getgrnam("kloakwl") and FATALs if either is absent.
        self.assertRegex(
            self.sysusers_text, r'(?m)^\s*u!?\s+kloakwl(?=\s|$)',
            'usr/lib/sysusers.d/kloak.conf does not create the kloakwl system user')


class XkbRemountFlagParity(unittest.TestCase):
    ## Drift guard: usr.bin.kloakwl's `remount` rule for the XKB tree must match
    ## the flags src/kloakwl.c's read-only remount actually passes. Nothing else
    ## cross-checks them -- the e2e lane runs kloakwl UNCONFINED (profiles attach
    ## by path to /usr/bin, untouched by the build-tree run), the static apparmor
    ## tests only assert a `mount` rule EXISTS (not its flags), and
    ## `apparmor_parser -Q` compiles a too-narrow rule happily. So a remount that
    ## gained MS_NOSUID|MS_NODEV|MS_NOEXEC|MS_NOSYMFOLLOW while the rule stayed
    ## `options=(ro, bind)` ships green yet EACCESes "Could not make XKB
    ## bind-mount read-only" at startup on an enforcing host (Whonix/Kicksecure).
    ## kloakwl passes the flags UNCONDITIONALLY (independent of host hardening),
    ## so the rule must permit them on every host.
    kloakwl_c: str
    kloakwl_aa: str

    @classmethod
    def setUpClass(cls) -> None:
        _require_source()
        cls.kloakwl_c = _read('src/kloakwl.c')
        cls.kloakwl_aa = _read('etc/apparmor.d/usr.bin.kloakwl')

    def _c_remount_flags(self) -> "set[str]":
        ## The XKB read-only remount is the sole mount() whose FIRST arg is "" and
        ## whose target is "/tmp/usr/share/X11/xkb" (the bind mount one line above
        ## passes the SOURCE path as its first arg, so "" disambiguates). Grab that
        ## call's flag argument (up to ", NULL)") and pull the MS_* tokens out --
        ## a targeted match on one known call, NOT a C parser.
        call = re.search(
            r'mount\s*\(\s*""\s*,\s*"/tmp/usr/share/X11/xkb"\s*,\s*""\s*,'
            r'(?P<flags>.*?),\s*NULL\s*\)',
            self.kloakwl_c, re.DOTALL)
        self.assertIsNotNone(
            call,
            'could not find the XKB read-only remount mount() call in '
            'src/kloakwl.c; the drift guard cannot verify the AppArmor rule')
        assert call is not None  # narrow for mypy; asserted above
        ## Tokenize the flag expression and require every token to be a literal
        ## MS_* name. A macro or computed flag (e.g. a #define'd alias) is
        ## INVISIBLE to a text scan and could hide a flag the profile must list,
        ## so refuse it LOUDLY rather than read a partial set -- never a silent
        ## false pass. The real call ORs the flags together literally with `|`.
        tokens = [t for t in re.split(r'[|\s]+', call.group('flags')) if t]
        nonflag = sorted(t for t in tokens
                         if not re.fullmatch(r'MS_[A-Z0-9_]+', t))
        self.assertEqual(
            nonflag, [],
            'the XKB remount flag expression in src/kloakwl.c has non-literal '
            'token(s) %s; this drift guard reads literal MS_* flags, so a macro '
            'or computed flag would hide from it -- keep the flags literal or '
            'extend the guard' % nonflag)
        flags = set(tokens)
        self.assertIn(
            'MS_REMOUNT', flags,
            'the matched XKB mount() call carries no MS_REMOUNT; the drift-guard '
            'anchor matched the wrong call')
        return flags

    def _aa_remount_option_set(self) -> "frozenset[str]":
        ## Return the option-token set of the SINGLE standard allow rule the
        ## profile ships -- `remount options=(<flags>) /tmp/usr/share/X11/xkb/,`
        ## -- with the implied `remount` keyword dropped. This is a text scan, not
        ## an apparmor policy simulator, so it REFUSES loudly (never silently
        ## blesses) every shape whose mount-flag effect it cannot read off the
        ## tokens:
        ##   * `options in (...)` makes each listed flag DON'T-CARE (optional),
        ##     which would let a regressed profile silently permit a rw/suid/dev/
        ##     exec remount; the shipped profile uses exact `options=(...)`.
        ##   * a `deny remount` on the path overrides the allow (runtime EACCES).
        ##   * zero or >1 matching remount rules (a second rule, here or in
        ##     another profile block, ORs in -- a single-rule check cannot reason
        ##     about it).
        ## Canonical flag spellings only (ro/bind/nosuid/...): an alias
        ## (r/B/read-only) or a bare `remount /path,` (no options= == permit-any)
        ## FAILS loudly, which is safe (a maintainer updates the guard), never a
        ## false pass. Do NOT grow this into an apparmor flag-grammar parser.
        path = '/tmp/usr/share/X11/xkb/'
        ## A remount rule is one line ending in `<path> ,` (commas inside the
        ## options parens, so match the whole line, not up to the first comma).
        ## `(?:#.*)?$` tolerates a valid trailing inline AppArmor comment after
        ## the rule's terminating comma; without it a commented rule would match
        ## 0 times and fail spuriously (safe direction, but a needless red).
        anyrule = re.compile(
            r'(?m)^\s*(?P<deny>deny\s+)?remount\b.*?'
            + re.escape(path) + r'\s*,\s*(?:#.*)?$')
        matches = list(anyrule.finditer(self.kloakwl_aa))
        self.assertEqual(
            len(matches), 1,
            'expected exactly one `remount ... %s,` rule in usr.bin.kloakwl, '
            'found %d; this drift guard validates a single standard allow rule '
            'and cannot reason about multiple or overriding remount rules -- '
            'review the profile by hand or extend the guard' % (path,
                                                                len(matches)))
        self.assertIsNone(
            matches[0].group('deny'),
            'the sole `remount ... %s,` rule is a `deny` rule, which overrides '
            'any allow and makes kloakwl EACCES at startup; the profile must '
            'ALLOW the remount' % path)
        exact = re.match(
            r'^\s*remount\s+options\s*=\s*\((?P<opts>[^)]*)\)\s+'
            + re.escape(path) + r'\s*,\s*(?:#.*)?$',
            matches[0].group(0))
        self.assertIsNotNone(
            exact,
            'the `remount ... %s,` rule is not the exact `options=(...)` form '
            'this guard validates (e.g. `options in (...)`, which makes flags '
            "optional/don't-care, or no options= at all, which permits any "
            'flags). The shipped profile uses exact `options=(...)`; if it '
            'intentionally changed, revisit the guard AND the security '
            'implication' % path)
        assert exact is not None  # narrow for mypy; asserted above
        opts = set(
            tok.strip() for tok in exact.group('opts').split(',') if tok.strip())
        ## `remount` can appear as a redundant options= token (same MS_REMOUNT
        ## bit as the rule keyword); it is not a hardening flag, drop it.
        opts.discard('remount')
        return frozenset(opts)

    def test_xkb_remount_rule_matches_c_flags(self) -> None:
        c_flags = self._c_remount_flags()
        ## MS_REMOUNT is the `remount` rule keyword, not an options= token.
        option_flags = c_flags - {'MS_REMOUNT'}
        unmapped = sorted(f for f in option_flags
                          if f not in MS_FLAG_TO_AA_OPTION)
        self.assertEqual(
            unmapped, [],
            "src/kloakwl.c's XKB remount sets %s, which this drift guard has no "
            'AppArmor-option mapping for; extend MS_FLAG_TO_AA_OPTION so the rule '
            'can be verified' % unmapped)
        expected = frozenset(MS_FLAG_TO_AA_OPTION[f] for f in option_flags)
        listed = self._aa_remount_option_set()
        ## options=(...) is exact: apparmor denies any SET flag not listed AND
        ## requires every LISTED flag to be set, so the rule's set must EQUAL the
        ## flags the syscall passes.
        self.assertEqual(
            listed, expected,
            'usr.bin.kloakwl `remount options=(%s) ...` does not match the XKB '
            'remount flags src/kloakwl.c passes (%s). apparmor options=(...) '
            'denies any set flag not listed AND requires every listed flag to be '
            'set, so kloakwl EACCESes "Could not make XKB bind-mount read-only" '
            'at startup on an enforcing host. Sync the rule to: remount '
            'options=(%s) /tmp/usr/share/X11/xkb/,'
            % (', '.join(sorted(listed)), ', '.join(sorted(expected)),
               ', '.join(sorted(expected))))


class RequireSourceGuard(unittest.TestCase):
    ## _require_source gates the privsep assertions, and must get two things
    ## right:
    ##   * SKIP in LOCKSTEP with the real suite when there is no kloak source
    ##     checkout -- an always-passing guard test would make run-unittest.py
    ##     read a subject-absent run (every real class skipped) as a green PASS
    ##     instead of SKIP (exit 78), hiding that the seccomp/namespace/AppArmor/
    ##     sysusers checks never ran.
    ##   * key on a SOURCE marker (debian/), not an installed-present file, so a
    ##     real checkout with a present-but-wrong config is asserted, not skipped.
    ## setUpClass is the lockstep: no source checkout -> this class skips too.
    @classmethod
    def setUpClass(cls) -> None:
        _require_source()

    def test_installed_tree_skips(self) -> None:
        ## kloak.service present (as on an installed system) but no debian/.
        with tempfile.TemporaryDirectory() as tmp:
            unit_dir = os.path.join(tmp, 'usr', 'lib', 'systemd', 'system')
            os.makedirs(unit_dir)
            with open(os.path.join(unit_dir, 'kloak.service'),
                      'w', encoding='utf-8'):
                pass
            with mock.patch.dict(os.environ, {'KLOAK_REPO': tmp}):
                with self.assertRaises(unittest.SkipTest):
                    _require_source()

    def test_source_tree_runs(self) -> None:
        ## debian/ present -> a source checkout -> the guard must NOT skip. A
        ## bare SkipTest here would be recorded as a skip (green), not a failure,
        ## so catch it and fail explicitly -- otherwise this test cannot go red
        ## for the over-skip regression it guards.
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, 'debian'))
            with mock.patch.dict(os.environ, {'KLOAK_REPO': tmp}):
                try:
                    _require_source()
                except unittest.SkipTest:
                    self.fail('guard skipped a source checkout (debian/ present)')


if __name__ == '__main__':
    unittest.main()
