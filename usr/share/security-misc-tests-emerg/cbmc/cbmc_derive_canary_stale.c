/*
 * Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
 * See the file COPYING for copying conditions.
 */

/*
 * AI-Assisted
 *
 * Canary for cbmc_derive_proof.c (canary-test-your-tests): the proof's assertion
 * must be able to CATCH the c1bV bug. This harness runs the SAME single-snapshot
 * spec against a model of the pre-fix behavior -- a combo decision that does NOT
 * exclude dropped (fd -1) devices, so a tombstoned keyboard's stale held keys
 * still count toward the combo.
 *
 * CBMC MUST report VERIFICATION FAILED here (a counterexample: a dropped device
 * holding a group's only key makes the combo fire although the spec says a
 * dropped device contributes nothing). cbmc-run.sh treats FAILED as the expected,
 * passing result for this file. If it ever verified SUCCESSFUL, the proof's
 * assertion would be vacuous.
 *
 * emerg-shutdown.c is compiled in under EMERG_SHUTDOWN_NO_MAIN for bitset_get and
 * KEY_FLAGS_LEN; the buggy decision below is a local MODEL, not the shipped one.
 */

#define EMERG_SHUTDOWN_NO_MAIN
#include "emerg-shutdown.c"

#define canary_max_dev 3
#define canary_num_group 2

int nondet_int(void);
uint64_t nondet_u64(void);
uint32_t nondet_u32(void);

/* Pre-fix model: no fd < 0 exclusion -> a tombstoned device still contributes. */
static bool combo_stale(size_t num_dev, const int *fds,
  uint64_t *const *bitmaps, size_t num_group, uint32_t **groups) {
  (void) fds;
  for (size_t g = 0; g < num_group; g++) {
    bool group_hit = false;
    for (size_t d = 0; d < num_dev; d++) {
      for (size_t k = 0; groups[g][k] != 0; k++) {
        if (bitset_get(bitmaps[d], groups[g][k])) {
          group_hit = true;
        }
      }
    }
    if (!group_hit) {
      return false;
    }
  }
  return true;
}

int main(void) {
  size_t num_dev = (size_t) nondet_int();
  __CPROVER_assume(num_dev <= canary_max_dev);

  int fds[canary_max_dev];
  uint64_t bitmaps[canary_max_dev][KEY_FLAGS_LEN];
  uint64_t *bitmap_ptrs[canary_max_dev];

  for (size_t d = 0; d < num_dev; d++) {
    fds[d] = nondet_int();
    for (size_t w = 0; w < KEY_FLAGS_LEN; w++) {
      bitmaps[d][w] = nondet_u64();
    }
    bitmap_ptrs[d] = bitmaps[d];
  }

  uint32_t key_a = nondet_u32();
  uint32_t key_b = nondet_u32();
  __CPROVER_assume(key_a > 0 && key_a < KEY_FLAGS_LEN * 64);
  __CPROVER_assume(key_b > 0 && key_b < KEY_FLAGS_LEN * 64);

  uint32_t group0[2] = { key_a, 0 };
  uint32_t group1[2] = { key_b, 0 };
  uint32_t *groups[canary_num_group] = { group0, group1 };

  bool result = combo_stale(num_dev, fds, bitmap_ptrs, canary_num_group, groups);

  uint32_t group_key[canary_num_group] = { key_a, key_b };
  bool expect = true;
  for (size_t g = 0; g < canary_num_group; g++) {
    bool group_hit = false;
    for (size_t d = 0; d < num_dev; d++) {
      if (fds[d] >= 0 && bitset_get(bitmap_ptrs[d], group_key[g])) {
        group_hit = true;
      }
    }
    if (!group_hit) {
      expect = false;
    }
  }

  __CPROVER_assert(result == expect,
    "CANARY: stale model (counts dropped devices) must violate the surviving-device spec");
  return 0;
}
