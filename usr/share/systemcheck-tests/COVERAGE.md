# systemcheck test coverage

<!-- AI-Assisted -->

Map of what the suite exercises and where the gaps are. Run everything (both
suites, strict skip policy) with:

    dist-ai-tests-all --component systemcheck --component-root /path/to/systemcheck \
       --helper-scripts-root /path/to/helper-scripts

## Test layers

1. **Syntax** (`test_syntax.py`) - `bash -n` over EVERY bash script systemcheck
   ships: the `*.bsh` fragments, `log-checker`, the `systemcheck` entrypoint,
   and the sibling scripts (canary, check-env, crypt-check, pkexec-test, ...).
2. **Static invariants** (`test_regression_invariants.py`) - locks in hardening
   / cleanup fixes (output_opts quoting, the shared `$status_ok` token, no
   literal OK tokens, no `->` breadcrumbs, shared helpers defined, log-checker
   sanitizes before br_add, parse_cmd has no duplicate short option).
3. **Helper unit tests** (`test_bash_helpers.py`) - `leaprun_cmd_describe`,
   `remediation_instructions` run in isolation.
4. **Scenario / path tests** (`test_check_scenarios.py`) - run a check function
   in isolation via `run_check_scenario`, stub the commands it calls, and assert
   the SEVERITY it emits (info vs warning vs error) plus `$EXIT_CODE`, driving
   each check down its info / warning / error branches.
5. **Isolated scenario tests** - `run_check_scenario_isolated` runs the same way
   but inside a bubblewrap mount namespace, so checks gated on absolute-path
   files (`[ -f /usr/share/qubes/marker-vm ]`) or that call a binary by absolute
   path can be steered: overlay a tmpfs to hide a guard file, `touch` one to make
   it present, or bind a fake executable over the real one. These live in the
   `systemcheck-tests-bwrap` sub-suite (`usr/share/systemcheck-tests-bwrap/`),
   the only systemcheck suite CI may authorize to skip (no unprivileged user
   namespaces on GitHub runners); unauthorized, an unusable bubblewrap is FATAL.

## Checks with scenario (branch) coverage

| Check | info | warning | error | notes |
|-------|------|---------|-------|-------|
| check_environment_variables | yes | yes | -   | + verbose-gating + both-channels assertions |
| check_tempdir               | yes | yes | -   | all-correct / verbose-gating / var-wrong / var-unset / hostile-value-not-rendered / base-not-root / symlink-peruser / wrong-mode-peruser / variable and directory both wrong (stubbed id/stat/test) |
| check_man                   | yes | yes | -   | |
| check_dpkg                  | yes | -   | yes | error fails the run even when not verbose |
| check_hostname              | yes | -   | yes | all-ok / all-wrong / single-field-wrong / machine-skip |
| check_meta_packages         | yes | yes | -   | |
| check_unwanted_packages     | yes | yes | -   | + name patterns |
| check_user_sysmaint_split   | yes | -   | -   | Installed / Not installed + USER/SYSMAINT session |
| check_grub_security         | yes | yes | -   | isolated: Enabled/Disabled + qubes/VM skip |
| check_full_disk_encryption  | yes | -   | -   | isolated: Enabled/Partial/Disabled via fake crypt-check |
| check_tirdad_module         | yes | yes | -   | isolated: loaded / missing-fails / qubes-benign |
| check_apparmor              | yes | -   | yes | isolated: enforcing-OK / not-confining-fails (fake disallowed-test) |
| check_secure_boot           | yes | -   | -   | isolated: Unavailable/Enabled/Disabled/Unknown + mokutil line |
| check_tor_config            | yes | -   | yes | isolated (gateway marker): valid / invalid |
| check_tor_running           | yes | -   | yes | isolated: running / not-running + templatevm skip |
| check_tor_enabled           | yes | yes | -   | isolated: enabled / disabled + templatevm skip |
| check_qubes_network_interface | yes | yes | yes | isolated: 8 branches (ok / daemon-fail / invalid-ip / no-netvm read failure / other read result / netvm-unset / netvm-ok / templatevm skip) |
| check_qubes_vm_type         | yes | -   | yes | isolated: gateway/workstation ok + wrong-type + machine no-op |
| check_qubes_persistent_mounts | - | yes | -   | isolated: each directory reported / other mount silent |
| check_unrestricted_mode_in_template | - | yes | - | isolated: unrestricted / restricted / unknown |
| check_ip_forwarding_disabled | yes | -  | yes | isolated: IPv4 / IPv6 enabled, disabled, no IPv6 support |
| check_package_manager_running | yes | yes | - | finished in time / time limit, progress bar steps and text |
| check_audio                 | yes | yes | -   | not requested / CI / no pw-play; isolated: no file / played / failed |
| check_kernel_hardening_cmdline | yes | yes | -   | isolated: all-present / all-missing / each-token-individually-missing / substring-collision / qubes-info / empty-cmdline-info / verbose gating |
| check_stream_isolation      | yes | -   | yes | isolated: no leak tests / SocksPort or TransPort failed / same or different address / no Tor / silent levels |
| check_anondate              | yes | -   | yes | isolated: consensus verified, unverified, missing / clock out of range / wrong folder owner |
| check_control_port_filter   | yes | -   | yes | isolated: running / starts late / never starts / not a Gateway |
| check_network_interfaces    | yes | yes | -   | isolated: Kicksecure with and without network / eth0, eth1 down / TemplateVM skip |
| check_warrant_canary        | yes | yes | yes | isolated: every skip reason / file missing, unsafe, unreadable, invalid, outdated, valid |
| check_apt_repository        | yes | yes | -   | isolated: Enabled / Disabled / Legacy; Disabled fails even under --ci (security-update channel off is never masked) |

## Coverage gaps (ranked)

**G1. Checks gated on absolute-path files (CLOSED).** Plain
`run_check_scenario` can stub bare commands and set globals, but not a guard like
`[ -f /usr/share/qubes/marker-vm ]`, `[ -d /sys/firmware/efi ]`, or
`[ -f /run/qubes/... ]`. `run_check_scenario_isolated` handles these via a
bubblewrap mount namespace and is applied to check_grub_security,
check_full_disk_encryption, check_tirdad_module, check_secure_boot, the
check_tor.* trio, the check_qubes.* pair, check_stream_isolation, check_anondate,
check_control_port_filter, check_network_interfaces, and check_warrant_canary.

**G2. Checks that invoke a binary by absolute path (CLOSED).** A bash function
stub only shadows bare names. `run_check_scenario_isolated` places a fake at the
absolute path -- via `place=` (tmpfs the dedicated parent, or its nearest
existing ancestor when absent, + write, for
check_full_disk_encryption's `/usr/libexec/systemcheck/crypt-check`) or
`bind_files=` (single-file overlay that leaves the rest of the directory intact,
for check_apparmor's `/usr/bin/disallowed-test` in shared `/usr/bin`).

**G3. Async / multi-stage checks are only smoke-tested.**
check_operating_system (backgrounds `leaprun apt-get-update`, waits, then
branches on the exit code) and check_tor_bootstrap (progress-bar wait loops)
have many branches reachable only by orchestrating timing and multiple stubbed
stages. Currently covered only by the live `systemcheck --cli` integration run.

**G4. Tractable-but-not-yet-covered checks.** These are stubbable today and are
the cheapest coverage wins to add next: check_timezone (zoneinfo/localtime
files under a temp HOME), check_nonfree (vrms), check_spectre_meltdown,
check_virtualizer, check_entropy.

**G5. Mode-dependent branches.** check_apt_repository's unreadable-file branch
(derivative.sources present but `test -r` false -> permission warning, exit 1)
needs a 0000-mode file; neither `place=` nor `bind_files=` can set an arbitrary
mode, so this one branch is uncovered (its sibling Enabled/Disabled/Legacy
branches are covered).

## Adding a scenario test

Subclass `ScenarioTestBase` (from systemcheck_testlib) -- it gives you
`self.check("check_foo.bsh")` and `self.assertCleanRun(r)` (call the latter
before asserting `r.records == []`, so a silent bash crash cannot pass vacuously).

    r = run_check_scenario(
        self.check("check_foo.bsh"), "check_foo",
        env_setup="vm_lower_case_short=machine\nverbose=1",
        stubs="somecmd() { return 1; }")
    self.assertTrue(r.has_severity("error"))
    self.assertEqual(r.exit_code, "1")

For a check gated on an absolute path or that calls a binary by absolute path,
use the isolated runner, in a test module under `usr/share/systemcheck-tests-bwrap/`
(`test_bwrap_split_policy.py` fails if one is left in the strict parent suite):

    r = run_check_scenario_isolated(
        self.check("check_foo.bsh"), "check_foo",
        env_setup="systemcheck_virtualizer_detected=none",
        hide_dirs=["/usr/share/qubes"],                    # make marker-vm absent
        place=[("/usr/share/qubes/marker-vm", "", False),  # dedicated dir: tmpfs+write
               ("/usr/libexec/systemcheck/foo", "#!/bin/bash\nexit 1\n", True)],
        bind_files=[("/usr/bin/some-tool",                 # shared dir: single-file bind
                     "#!/bin/bash\necho denied\n", True)])

`r.records` is a list of `(channel, severity, message)`; helpers: `has_severity`,
`severities`, `messages`, `joined`.
