/*
 * Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
 * See the file COPYING for copying conditions.
 */

/*
 * AI-Assisted
 *
 * Deterministic unit test for emerg-shutdown's panic-combo decision. Drives the
 * REAL shipped code: emerg-shutdown.c is compiled in under EMERG_SHUTDOWN_NO_MAIN
 * (its own guard, which omits main()), so the test calls the actual
 * panic_combo_satisfied() and bitset_set/bitset_get -- no copy, no reimplementation.
 *
 * Pins the invariants the per-device key-state design guarantees:
 *   - the combo fires IFF every panic group is held by some SURVIVING (fd >= 0)
 *     device, read from ONE in-memory snapshot;
 *   - a dropped (fd -1) device contributes nothing (c1bV): its held keys can
 *     neither complete a group nor the combo;
 *   - any alias in a key group satisfies that group (alias correctness).
 * The adversarial RED-on-pre-fix proof lives in the CBMC canaries; this is the
 * fast forward guard.
 */

#define EMERG_SHUTDOWN_NO_MAIN
/* The subject under test, by its clean #include name (a build-dir symlink maps
 * the '#security-misc-shared' install suffix). */
#include "emerg-shutdown.c"

#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static int failures = 0;
static int checks = 0;

#define CHECK(cond, msg)                                                    \
  do {                                                                      \
    checks++;                                                               \
    if (!(cond)) {                                                          \
      fprintf(stderr, "FAIL: %s\n", (msg));                                 \
      failures++;                                                           \
    }                                                                       \
  } while (0)

/* Arbitrary valid, nonzero key codes (0 terminates a key group). */
enum { K_CTRL = 29, K_RCTRL = 97, K_ALT = 56 };

/* Point the real globals at a scenario, then evaluate the real decision. */
static bool run_combo(size_t num_dev, int *fds, uint64_t **bitmaps,
    size_t num_groups, uint32_t **groups) {
  event_fd_list_len = num_dev;
  event_fd_list = fds;
  event_key_state_list = bitmaps;
  panic_keygroup_list_len = num_groups;
  panic_key_list = groups;
  return panic_combo_satisfied();
}

static void clear_bitmap(uint64_t *bm) {
  memset(bm, 0, KEY_FLAGS_BYTE_LEN);
}

int main(void) {
  /* Two groups, one key each: group0 = Ctrl, group1 = Alt. */
  uint32_t group0[2] = { K_CTRL, 0 };
  uint32_t group1[2] = { K_ALT, 0 };
  uint32_t *groups2[2] = { group0, group1 };

  uint64_t bm0[KEY_FLAGS_LEN];
  uint64_t bm1[KEY_FLAGS_LEN];
  uint64_t *bitmaps[2] = { bm0, bm1 };

  /* Test A: both groups held across surviving devices -> combo completes. */
  {
    int fds[2] = { 3, 4 };
    clear_bitmap(bm0);
    clear_bitmap(bm1);
    bitset_set(bm0, K_CTRL, true);
    bitset_set(bm1, K_ALT, true);
    CHECK(run_combo(2, fds, bitmaps, 2, groups2),
      "A: both groups held on surviving devices completes the combo");
  }

  /* Test B: a dropped (fd -1) device holding both keys contributes nothing. */
  {
    int fds[2] = { -1, 4 };
    clear_bitmap(bm0);
    clear_bitmap(bm1);
    bitset_set(bm0, K_CTRL, true);
    bitset_set(bm0, K_ALT, true);
    /* bm1 empty, dev1 surviving but holds nothing. */
    CHECK(!run_combo(2, fds, bitmaps, 2, groups2),
      "B: a dropped device's held keys do not count");
  }

  /* Test C (c1bV): Ctrl held on a surviving device, Alt held on a dropped one.
   * The combo must NOT be complete (group1 has no surviving holder). */
  {
    int fds[2] = { 3, -1 };
    clear_bitmap(bm0);
    clear_bitmap(bm1);
    bitset_set(bm0, K_CTRL, true);
    bitset_set(bm1, K_ALT, true);
    CHECK(!run_combo(2, fds, bitmaps, 2, groups2),
      "C: a stale key on a dropped device cannot complete the combo");
  }

  /* Test D: alias group {Ctrl|RCtrl}. Holding only the RCtrl alias satisfies the
   * group (the old global-bool path cleared the group on any release). */
  {
    uint32_t alias_group[3] = { K_CTRL, K_RCTRL, 0 };
    uint32_t *groups1[1] = { alias_group };
    int fds[1] = { 3 };
    uint64_t *one[1] = { bm0 };
    clear_bitmap(bm0);
    bitset_set(bm0, K_RCTRL, true);
    CHECK(run_combo(1, fds, one, 1, groups1),
      "D: a held alias satisfies its key group");
  }

  /* Test E: bitset_set / bitset_get roundtrip across a word boundary. */
  {
    clear_bitmap(bm0);
    bitset_set(bm0, 0, true);
    bitset_set(bm0, 63, true);
    bitset_set(bm0, 64, true);
    bitset_set(bm0, 130, true);
    CHECK(bitset_get(bm0, 0) && bitset_get(bm0, 63) && bitset_get(bm0, 64)
      && bitset_get(bm0, 130), "E: set bits read back as set");
    CHECK(!bitset_get(bm0, 1) && !bitset_get(bm0, 65),
      "E: unset bits read back as unset");
    bitset_set(bm0, 64, false);
    CHECK(!bitset_get(bm0, 64), "E: cleared bit reads back as unset");
    CHECK(bitset_get(bm0, 0) && bitset_get(bm0, 130),
      "E: clearing one bit leaves others intact");
  }

  /* Test F (macro parenthesization): KEY_FLAGS_BYTE_LEN / KEY_FLAGS_BIT_LEN must
   * span the FULL KEY_FLAGS_LEN-word bitmap. Unparenthesized, the '+ 1' bound
   * after a later '*', so BYTE_LEN was 19 (not 96) and BIT_LEN 75 (not 768) --
   * EVIOCGKEY/memset touched 19 of 96 bytes and the live-event bound dropped key
   * codes >= 75. Compared against sizeof(bm0) (the array dim, which uses
   * KEY_FLAGS_LEN standalone and was always correct), NOT against
   * KEY_FLAGS_LEN * sizeof(uint64_t) -- that repeats the same precedence slip and
   * would wrongly match the broken macro. */
  {
    CHECK(KEY_FLAGS_BYTE_LEN == sizeof(bm0),
      "F: KEY_FLAGS_BYTE_LEN covers the whole bitmap");
    CHECK(KEY_FLAGS_BIT_LEN == sizeof(bm0) * CHAR_BIT,
      "F: KEY_FLAGS_BIT_LEN covers every key code");
    /* A high key code (word >= 2; KEY_F24 = 194) must clear and roundtrip -- on
     * the broken macro clear_bitmap left these bytes uninitialized. */
    clear_bitmap(bm0);
    CHECK(!bitset_get(bm0, 194), "F: high key code starts cleared");
    bitset_set(bm0, 194, true);
    CHECK(bitset_get(bm0, 194) && !bitset_get(bm0, 193) && !bitset_get(bm0, 195),
      "F: high key code sets, reads back, and does not bleed to neighbors");
  }

  /* Test G (stale-release drain primitive): a key RELEASED on an existing device
   * but still QUEUED (unread this wakeup -- past the 64-event cap, or on an fd
   * that was not POLLIN) leaves its bit stale-set, so the cross-device union in
   * panic_combo_satisfied() can read it as still held. drain_pending_events()
   * must apply that queued release and clear the bit. This is the primitive
   * check_panic_combo()'s kill validation relies on (Test H drives the full
   * decision). Deterministic via pipe fds (no sub-poll timing): WITHOUT the drain
   * the stale state satisfies the combo, WITH it it does not. */
  {
    int pipe_stale[2];
    int pipe_empty[2];
    struct input_event rel[2];
    int fds[2];
    bool ign[2] = { false, false };
    int stale_rc = pipe(pipe_stale);
    int empty_rc = pipe(pipe_empty);
    CHECK(stale_rc == 0 && empty_rc == 0, "G: pipes created");
    if (stale_rc == 0 && empty_rc == 0) {
      (void)fcntl(pipe_stale[0], F_SETFL, O_NONBLOCK);
      (void)fcntl(pipe_empty[0], F_SETFL, O_NONBLOCK);
      memset(rel, 0, sizeof(rel));
      rel[0].type = EV_KEY;  rel[0].code = K_CTRL;      rel[0].value = 0; /* UP */
      rel[1].type = EV_SYN;  rel[1].code = SYN_REPORT;  rel[1].value = 0;
      CHECK(write(pipe_stale[1], rel, sizeof(rel)) == (ssize_t)sizeof(rel),
        "G: queued the Ctrl release");

      fds[0] = pipe_stale[0]; /* existing device: Ctrl released-but-unread */
      fds[1] = pipe_empty[0]; /* freshly hotplugged device: Alt held, no queue */
      clear_bitmap(bm0);
      clear_bitmap(bm1);
      bitset_set(bm0, K_CTRL, true); /* stale: the release is still queued */
      bitset_set(bm1, K_ALT, true);  /* fresh EVIOCGKEY seed on the new device */

      event_fd_list_len = 2;
      event_fd_list = fds;
      event_key_state_list = bitmaps;
      event_ignoring_dropped_list = ign;
      panic_keygroup_list_len = 2;
      panic_key_list = groups2;

      CHECK(panic_combo_satisfied(),
        "G: WITHOUT draining, stale Ctrl + fresh Alt falsely satisfy the combo");
      drain_pending_events();
      CHECK(!panic_combo_satisfied(),
        "G: draining applies the queued Ctrl release, so the combo is NOT satisfied");
      CHECK(!bitset_get(bm0, K_CTRL),
        "G: the queued release cleared the stale Ctrl bit");

      close(pipe_stale[0]);
      close(pipe_stale[1]);
      close(pipe_empty[0]);
      close(pipe_empty[1]);
    } else {
      /* pipe() leaves its array unspecified on failure -- close only successes. */
      if (stale_rc == 0) { close(pipe_stale[0]); close(pipe_stale[1]); }
      if (empty_rc == 0) { close(pipe_empty[0]); close(pipe_empty[1]); }
    }
  }

  /* Test H (drain-validated kill wiring): check_panic_combo() must DRAIN and
   * re-check before the irreversible power-off, so a stale "pressed" bit from a
   * queued-unread release cannot fire a false shutdown. Forked so the debug-mode
   * exit(0) ("would kill") is observed without ending the suite, and so a real
   * kill_system() can never run (debug_mode exits first). Pre-fix (no
   * drain-validate) the child exits 0 (false kill); post-fix the drain clears the
   * stale bit, check_panic_combo() returns, and the child exits with the
   * sentinel. Canary: RED on the pre-fix check_panic_combo. */
  {
    int pipe_stale[2];
    int pipe_fresh[2];
    struct input_event rel[2];
    int fds[2];
    bool ign[2] = { false, false };
    int stale_rc = pipe(pipe_stale);
    int fresh_rc = pipe(pipe_fresh);
    CHECK(stale_rc == 0 && fresh_rc == 0, "H: pipes created");
    if (stale_rc == 0 && fresh_rc == 0) {
      pid_t pid;
      (void)fcntl(pipe_stale[0], F_SETFL, O_NONBLOCK);
      (void)fcntl(pipe_fresh[0], F_SETFL, O_NONBLOCK);
      memset(rel, 0, sizeof(rel));
      rel[0].type = EV_KEY;  rel[0].code = K_CTRL;      rel[0].value = 0; /* UP */
      rel[1].type = EV_SYN;  rel[1].code = SYN_REPORT;  rel[1].value = 0;
      CHECK(write(pipe_stale[1], rel, sizeof(rel)) == (ssize_t)sizeof(rel),
        "H: queued the Ctrl release");

      fds[0] = pipe_stale[0]; /* existing device: Ctrl released-but-unread */
      fds[1] = pipe_fresh[0]; /* freshly hotplugged device: Alt held, no queue */
      clear_bitmap(bm0);
      clear_bitmap(bm1);
      bitset_set(bm0, K_CTRL, true); /* stale: the release is still queued */
      bitset_set(bm1, K_ALT, true);  /* fresh EVIOCGKEY seed on the new device */

      event_fd_list_len = 2;
      event_fd_list = fds;
      event_key_state_list = bitmaps;
      event_ignoring_dropped_list = ign;
      panic_keygroup_list_len = 2;
      panic_key_list = groups2;

      pid = fork();
      CHECK(pid >= 0, "H: fork");
      if (pid == 0) {
        /* debug_mode so a kill DECISION is exit(0), never a real reboot. */
        debug_mode = true;
        check_panic_combo();  /* pre-fix: exit(0); post-fix: drains, returns */
        _exit(42);            /* reached only when no false kill fired */
      }
      if (pid > 0) {
        int status = 0;
        (void)waitpid(pid, &status, 0);
        CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 42,
          "H: check_panic_combo drains before kill -- no false shutdown on stale bit");
      }

      close(pipe_stale[0]);
      close(pipe_stale[1]);
      close(pipe_fresh[0]);
      close(pipe_fresh[1]);
    } else {
      if (stale_rc == 0) { close(pipe_stale[0]); close(pipe_stale[1]); }
      if (fresh_rc == 0) { close(pipe_fresh[0]); close(pipe_fresh[1]); }
    }
  }

  if (failures == 0) {
    printf("PASS: test_panic_state (%d checks ok).\n", checks);
    return 0;
  }
  fprintf(stderr, "FAIL: test_panic_state had %d failing checks.\n", failures);
  return 1;
}
