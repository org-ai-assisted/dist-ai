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

#include <linux/input.h>
#include <stdarg.h>
#include <stdint.h>
#include <string.h>
#include <sys/ioctl.h>

/* What the fake device reports as held when the subject queries it. */
static uint64_t device_state[16];
static int device_queries = 0;

static int fake_ioctl(int fd, unsigned long request, ...) {
  va_list arguments;
  (void)fd;
  va_start(arguments, request);
  memcpy(va_arg(arguments, void *), device_state, _IOC_SIZE(request));
  va_end(arguments);
  device_queries++;
  return 0;
}
#define ioctl fake_ioctl

#define EMERG_SHUTDOWN_NO_MAIN
/* The subject under test, by its clean #include name (a build-dir symlink maps
 * the '#security-misc-shared' install suffix). */
#include "emerg-shutdown.c"

#include <stdio.h>
#include <string.h>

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

  /* Test G (SYN_DROPPED): the kernel documents to query the device only after the
   * SYN_REPORT that ends the damaged part, and that state is newer than all key
   * events read before the query. */
  {
    static const struct input_event part1[] = {
      { .type = EV_SYN, .code = SYN_DROPPED },
      { .type = EV_KEY, .code = K_RCTRL, .value = 1 },
    };
    static const struct input_event part2[] = {
      { .type = EV_SYN, .code = SYN_REPORT },
      { .type = EV_KEY, .code = K_RCTRL, .value = 1 },
      { .type = EV_SYN, .code = SYN_REPORT },
    };
    static const struct input_event later[] = {
      { .type = EV_KEY, .code = K_RCTRL, .value = 1 },
      { .type = EV_SYN, .code = SYN_REPORT },
    };
    static const struct input_event twice[] = {
      { .type = EV_SYN, .code = SYN_DROPPED },
      { .type = EV_SYN, .code = SYN_REPORT },
      { .type = EV_SYN, .code = SYN_DROPPED },
    };
    int fds[1] = { 3 };
    bool ignoring[1] = { false };
    uint64_t *one[1] = { bm0 };
    clear_bitmap(bm0);
    memset(device_state, 0, sizeof(device_state));
    event_ignoring_dropped_list = ignoring;
    CHECK(!run_combo(1, fds, one, 2, groups2), "G: no key is held at the start");
    bitset_set(bm0, K_CTRL, true);

    process_input_events(0, part1, 2);
    CHECK(device_queries == 0, "G: no query before the SYN_REPORT");
    CHECK(!bitset_get(bm0, K_RCTRL), "G: a press in the ignored part is ignored");
    CHECK(!bitset_get(bm0, K_CTRL), "G: no key counts as held before the query");
    /* Pressed between SYN_DROPPED and SYN_REPORT. */
    bitset_set(device_state, K_CTRL, true);
    process_input_events(0, part2, 3);
    CHECK(device_queries == 1, "G: one query after the SYN_REPORT");
    CHECK(bitset_get(bm0, K_CTRL), "G: a key pressed in the ignored part counts");
    CHECK(!bitset_get(bm0, K_RCTRL),
      "G: a press older than the query does not override its result");

    process_input_events(0, later, 2);
    CHECK(bitset_get(bm0, K_RCTRL), "G: later events apply again");

    /* Two overflows in one read. The second one is older than the query, too. */
    process_input_events(0, twice, 3);
    CHECK(device_queries == 2, "G: one query for two overflows in one read");
    CHECK(bitset_get(bm0, K_CTRL),
      "G: an overflow older than the query does not clear its result");
    process_input_events(0, later, 2);
    CHECK(bitset_get(bm0, K_RCTRL), "G: events after two overflows apply");
  }

  if (failures == 0) {
    printf("PASS: test_panic_state (%d checks ok).\n", checks);
    return 0;
  }
  fprintf(stderr, "FAIL: test_panic_state had %d failing checks.\n", failures);
  return 1;
}
