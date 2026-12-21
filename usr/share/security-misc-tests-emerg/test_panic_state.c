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

  /* Test G (full drain clears a stale bit queued past the 64-event cap): the main
   * loop services each device by FULLY draining its O_NONBLOCK fd
   * (service_input_fd), not one capped read. A key RELEASE queued behind more than
   * 64 events would be left unread by a capped read, leaving the key's bit stale
   * "pressed" -- which the cross-device union in panic_combo_satisfied() can read
   * as still held and fire a false shutdown. Full draining applies that release
   * and clears the bit. Deterministic via a pipe holding 64 benign fillers then
   * the release: a single capped read stops at the fillers (bit stays set), the
   * full drain reaches the release (bit clears). Canary: RED on a capped
   * single-read service_input_fd. */
  {
    int pipe_stale[2];
    int stale_rc = pipe(pipe_stale);
    CHECK(stale_rc == 0, "G: pipe created");
    if (stale_rc == 0) {
      struct input_event filler;
      struct input_event rel[2];
      bool ign[1] = { false };
      int fds[1];
      char *paths[1] = { (char *)"test-g-dev" };
      uint64_t *one[1] = { bm0 };
      size_t fill_idx;
      bool wrote_ok = true;
      (void)fcntl(pipe_stale[0], F_SETFL, O_NONBLOCK);
      memset(&filler, 0, sizeof(filler));
      filler.type = EV_SYN;  filler.code = SYN_REPORT;  filler.value = 0;
      /* 64 benign fillers push the release past a single 64-event read. */
      for (fill_idx = 0; fill_idx < 64; fill_idx++) {
        if (write(pipe_stale[1], &filler, sizeof(filler))
            != (ssize_t)sizeof(filler)) {
          wrote_ok = false;
        }
      }
      memset(rel, 0, sizeof(rel));
      rel[0].type = EV_KEY;  rel[0].code = K_CTRL;      rel[0].value = 0; /* UP */
      rel[1].type = EV_SYN;  rel[1].code = SYN_REPORT;  rel[1].value = 0;
      if (write(pipe_stale[1], rel, sizeof(rel)) != (ssize_t)sizeof(rel)) {
        wrote_ok = false;
      }
      CHECK(wrote_ok, "G: queued 64 fillers then the Ctrl release past the cap");

      fds[0] = pipe_stale[0];
      clear_bitmap(bm0);
      bitset_set(bm0, K_CTRL, true); /* stale: the release is still queued */

      event_fd_list_len = 1;
      event_fd_list = fds;
      event_key_state_list = one;
      event_ignoring_dropped_list = ign;
      event_path_list = paths;

      CHECK(!service_input_fd(0, POLLIN),
        "G: a healthy device with queued events is not dropped");
      CHECK(!bitset_get(bm0, K_CTRL),
        "G: full drain applied the release past the 64-event cap, clearing Ctrl");

      close(pipe_stale[0]);
      close(pipe_stale[1]);
    }
  }

  /* Test H (no false shutdown from a stale cross-device bit): model one main-loop
   * wakeup. An existing device holds Ctrl whose RELEASE is queued past the
   * 64-event cap; a freshly hotplugged device holds Alt (EVIOCGKEY-seeded, no
   * queue). The loop FULLY drains each device (service_input_fd) before the
   * post-registration check_panic_combo(), so the drain clears the stale Ctrl and
   * the cross-device check sees Alt alone -- no power-off. Forked with debug_mode
   * so a kill DECISION is exit(0) (never a real reboot) and the suite survives:
   * post-fix the child reaches the sentinel; canary RED on a capped single-read
   * service_input_fd (the release past the cap is missed, Ctrl stays stale, and
   * check_panic_combo falsely fires -> child exits 0). */
  {
    int pipe_stale[2];
    int stale_rc = pipe(pipe_stale);
    CHECK(stale_rc == 0, "H: pipe created");
    if (stale_rc == 0) {
      struct input_event filler;
      struct input_event rel[2];
      int fds[2];
      size_t fill_idx;
      bool wrote_ok = true;
      pid_t pid;
      (void)fcntl(pipe_stale[0], F_SETFL, O_NONBLOCK);
      memset(&filler, 0, sizeof(filler));
      filler.type = EV_SYN;  filler.code = SYN_REPORT;  filler.value = 0;
      for (fill_idx = 0; fill_idx < 64; fill_idx++) {
        if (write(pipe_stale[1], &filler, sizeof(filler))
            != (ssize_t)sizeof(filler)) {
          wrote_ok = false;
        }
      }
      memset(rel, 0, sizeof(rel));
      rel[0].type = EV_KEY;  rel[0].code = K_CTRL;      rel[0].value = 0; /* UP */
      rel[1].type = EV_SYN;  rel[1].code = SYN_REPORT;  rel[1].value = 0;
      if (write(pipe_stale[1], rel, sizeof(rel)) != (ssize_t)sizeof(rel)) {
        wrote_ok = false;
      }
      CHECK(wrote_ok, "H: queued 64 fillers then the Ctrl release past the cap");

      fds[0] = pipe_stale[0]; /* existing device: Ctrl released-but-unread */

      pid = fork();
      CHECK(pid >= 0, "H: fork");
      if (pid == 0) {
        int alt_pipe[2];
        bool ign[2] = { false, false };
        char *paths[2] = { (char *)"test-h-dev0", (char *)"test-h-dev1" };
        /* debug_mode so a kill DECISION is exit(0), never a real reboot. */
        debug_mode = true;
        clear_bitmap(bm0);
        clear_bitmap(bm1);
        bitset_set(bm0, K_CTRL, true); /* stale: the release is still queued */
        bitset_set(bm1, K_ALT, true);  /* fresh EVIOCGKEY seed on the new device */
        /* A drained-empty O_NONBLOCK fd stands in for the just-seeded hotplug. */
        if (pipe(alt_pipe) != 0) { _exit(70); }
        (void)fcntl(alt_pipe[0], F_SETFL, O_NONBLOCK);
        fds[1] = alt_pipe[0];
        event_fd_list_len = 2;
        event_fd_list = fds;
        event_key_state_list = bitmaps;
        event_ignoring_dropped_list = ign;
        event_path_list = paths;
        panic_keygroup_list_len = 2;
        panic_key_list = groups2;
        /* One wakeup: drain each device, then the post-hotplug combo check. */
        (void)service_input_fd(0, POLLIN);
        (void)service_input_fd(1, POLLIN);
        check_panic_combo();  /* stale Ctrl cleared by the drain -> no kill */
        _exit(42);            /* reached only when no false kill fired */
      }
      if (pid > 0) {
        int status = 0;
        (void)waitpid(pid, &status, 0);
        CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 42,
          "H: full drain before the combo check -- no false shutdown on a stale bit");
      }

      close(pipe_stale[0]);
      close(pipe_stale[1]);
    }
  }

  if (failures == 0) {
    printf("PASS: test_panic_state (%d checks ok).\n", checks);
    return 0;
  }
  fprintf(stderr, "FAIL: test_panic_state had %d failing checks.\n", failures);
  return 1;
}
