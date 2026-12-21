/*
 * Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
 * See the file COPYING for copying conditions.
 */

/*
 * AI-Assisted
 *
 * CBMC proof for emerg-shutdown's panic-combo decision -- the SHIPPED
 * panic_combo_satisfied() in emerg-shutdown.c, compiled in under
 * EMERG_SHUTDOWN_NO_MAIN (its own guard, which omits main()). No copy: the proof
 * drives the real function and the real bitset_get.
 *
 * Proves, over all inputs, the single-snapshot spec that the per-device
 * key-state design guarantees and that the previous EVIOCGKEY resync could not:
 *
 *   the combo fires IFF EVERY panic group has some SURVIVING device (fd >= 0)
 *   holding one of its keys, read from ONE in-memory snapshot.
 *
 * The "fd >= 0" half is exactly the c1bV fix: a dropped (tombstoned, fd -1)
 * device must contribute nothing, so its held keys cannot complete the combo.
 * The single-snapshot half is the c1bR property: the result reflects one
 * consistent instant, never state OR'd across devices read at different times.
 * See cbmc_derive_canary_stale.c and cbmc_crosstime_canary.c for the matching
 * canaries (CBMC must FIND a counterexample on the pre-fix behaviors).
 */

#define EMERG_SHUTDOWN_NO_MAIN
#include "emerg-shutdown.c"

#define proof_max_dev 3
#define proof_num_group 2

int nondet_int(void);
uint64_t nondet_u64(void);
uint32_t nondet_u32(void);

int main(void) {
  size_t num_dev = (size_t) nondet_int();
  __CPROVER_assume(num_dev <= proof_max_dev);

  int fds[proof_max_dev];
  uint64_t bitmaps[proof_max_dev][KEY_FLAGS_LEN];
  uint64_t *bitmap_ptrs[proof_max_dev];

  for (size_t d = 0; d < num_dev; d++) {
    fds[d] = nondet_int();
    for (size_t w = 0; w < KEY_FLAGS_LEN; w++) {
      bitmaps[d][w] = nondet_u64();
    }
    bitmap_ptrs[d] = bitmaps[d];
  }

  /*
   * Two panic groups, one key each. Keys are nondeterministic but valid: in
   * range of the bitmap and nonzero (0 terminates a key group).
   */
  uint32_t key_a = nondet_u32();
  uint32_t key_b = nondet_u32();
  __CPROVER_assume(key_a > 0 && key_a < KEY_FLAGS_LEN * 64);
  __CPROVER_assume(key_b > 0 && key_b < KEY_FLAGS_LEN * 64);

  uint32_t group0[2] = { key_a, 0 };
  uint32_t group1[2] = { key_b, 0 };
  uint32_t *groups[proof_num_group] = { group0, group1 };

  /* Drive the REAL decision through its globals. */
  event_fd_list_len = num_dev;
  event_fd_list = fds;
  event_key_state_list = bitmap_ptrs;
  panic_keygroup_list_len = proof_num_group;
  panic_key_list = groups;

  bool result = panic_combo_satisfied();

  /* Independent spec: AND over groups of (a surviving device holds the group's key). */
  uint32_t group_key[proof_num_group] = { key_a, key_b };
  bool expect = true;
  for (size_t g = 0; g < proof_num_group; g++) {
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
    "combo fires IFF every group has a surviving-device holder (single snapshot)");
  return 0;
}
