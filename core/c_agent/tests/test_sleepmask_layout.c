/*
 * test_sleepmask_layout.c — pure layout/timer checks for the Windows sleep
 * mask. No Win32 calls are needed; the agent uses the same helpers.
 */

#include "sleepmask_layout.h"

#include "test.h"

#include <stdint.h>
#include <string.h>

static c2_sm_view view(uintptr_t base, size_t size, int committed, int usable,
                       int ended) {
  c2_sm_view v;
  memset(&v, 0, sizeof(v));
  v.base = base;
  v.size = size;
  v.protect = 0x20;
  v.committed = committed;
  v.usable = usable;
  v.allocation_ended = ended;
  return v;
}

static void test_ops_and_timing(void) {
  size_t need = 0;
  CHECK(c2_sm_ops_required(1, 1, &need) == 0);
  CHECK_EQ_LONG(need, 6);
  CHECK(c2_sm_ops_required(C2_SM_MAX_ALLOCS, C2_SM_MAX_REGIONS, &need) == 0);
  CHECK_EQ_LONG(need, C2_SM_MAX_OPS);
  CHECK(c2_sm_ops_required(0, 1, &need) == -1);
  CHECK(c2_sm_ops_required(1, 0, &need) == -1);
  CHECK(c2_sm_ops_required(C2_SM_MAX_ALLOCS + 1, 1, &need) == -1);
  CHECK(c2_sm_ops_required(1, C2_SM_MAX_REGIONS + 1, &need) == -1);
  CHECK(c2_sm_ops_required(1, 1, NULL) == -1);

  CHECK_EQ_LONG(c2_sm_sleep_ms(0), 1000);
  CHECK_EQ_LONG(c2_sm_sleep_ms(1), 1000);
  CHECK_EQ_LONG(c2_sm_sleep_ms(2), 2000);
  CHECK_EQ_LONG(c2_sm_sleep_ms(C2_SM_MAX_SLEEP_MS / 1000u),
                (C2_SM_MAX_SLEEP_MS / 1000u) * 1000u);
  CHECK_EQ_LONG(c2_sm_sleep_ms(C2_SM_MAX_SLEEP_MS / 1000u + 1u),
                C2_SM_MAX_SLEEP_MS);
  CHECK_EQ_LONG(c2_sm_sleep_ms(UINT32_MAX), C2_SM_MAX_SLEEP_MS);

  CHECK_EQ_LONG(c2_sm_due_ms(0), C2_SM_FIRST_ACTION_MS);
  CHECK_EQ_LONG(c2_sm_due_ms(1), C2_SM_FIRST_ACTION_MS + C2_SM_ACTION_STEP_MS);
  CHECK(c2_sm_due_ms(C2_SM_MAX_OPS - 1) <= UINT32_MAX);
  CHECK_EQ_LONG(c2_sm_due_ms(SIZE_MAX), UINT32_MAX);
}

static void test_collect_success_and_duplicate(void) {
  c2_sm_region regions[C2_SM_MAX_REGIONS];
  c2_sm_alloc allocs[C2_SM_MAX_ALLOCS];
  c2_sm_layout layout;
  c2_sm_layout_init(&layout, regions, C2_SM_MAX_REGIONS, allocs,
                    C2_SM_MAX_ALLOCS);
  CHECK(layout.max_regions == C2_SM_MAX_REGIONS);
  CHECK(layout.max_allocs == C2_SM_MAX_ALLOCS);

  c2_sm_collector c;
  CHECK(c2_sm_collect_start(&layout, 0x1000, &c) == 0);
  c2_sm_view v1 = view(0x1000, 0x1000, 1, 1, 0);
  CHECK(c2_sm_collect_region(&c, &v1) == 0);
  c2_sm_view v2 = view(0x2000, 0x2000, 1, 1, 0);
  CHECK(c2_sm_collect_region(&c, &v2) == 0);
  c2_sm_view end = view(0x4000, 0x1000, 0, 0, 1);
  CHECK(c2_sm_collect_region(&c, &end) == 1);
  CHECK(c2_sm_collect_finish(&c) == 0);
  CHECK_EQ_LONG(layout.region_count, 2);
  CHECK_EQ_LONG(layout.alloc_count, 1);
  CHECK_EQ_LONG(layout.allocs[0].alloc_base, 0x1000);
  CHECK_EQ_LONG(layout.allocs[0].base, 0x1000);
  CHECK_EQ_LONG(layout.allocs[0].size, 0x3000);
  CHECK_EQ_LONG(layout.regions[0].base, 0x1000);
  CHECK_EQ_LONG(layout.regions[1].base, 0x2000);
  CHECK_EQ_LONG(layout.regions[1].protect, 0x20);

  /* Selecting the same allocation base again is a no-op, not a second mask. */
  size_t saved_regions = layout.region_count;
  size_t saved_allocs = layout.alloc_count;
  CHECK(c2_sm_collect_start(&layout, 0x1000, &c) == 1);
  CHECK_EQ_LONG(layout.region_count, saved_regions);
  CHECK_EQ_LONG(layout.alloc_count, saved_allocs);

  /* A stack allocation starts at its first committed region while the
   * allocation identity stays the reserved base. */
  CHECK(c2_sm_collect_start_at(&layout, 0x8000, 0x9000, &c) == 0);
  c2_sm_view s1 = view(0x9000, 0x1000, 1, 1, 0);
  c2_sm_view s2 = view(0xa000, 0x2000, 1, 1, 0);
  c2_sm_view send = view(0xc000, 0x1000, 0, 0, 1);
  CHECK(c2_sm_collect_region(&c, &s1) == 0);
  CHECK(c2_sm_collect_region(&c, &s2) == 0);
  CHECK(c2_sm_collect_region(&c, &send) == 1);
  CHECK(c2_sm_collect_finish(&c) == 0);
  CHECK_EQ_LONG(layout.alloc_count, 2);
  CHECK_EQ_LONG(layout.allocs[1].alloc_base, 0x8000);
  CHECK_EQ_LONG(layout.allocs[1].base, 0x9000);
  CHECK_EQ_LONG(layout.allocs[1].size, 0x3000);
  CHECK(c2_sm_collect_start_at(&layout, 0x8000, 0x9000, &c) == 1);
  CHECK(c2_sm_collect_start_at(&layout, 0x8000, 0x7000, &c) == -1);
  CHECK(c2_sm_collect_start_at(&layout, 0x8000, 0, &c) == -1);
  CHECK(c2_sm_collect_start_at(&layout, 0, 0x9000, &c) == -1);
}

static void test_collect_rollback(void) {
  c2_sm_region regions[C2_SM_MAX_REGIONS];
  c2_sm_alloc allocs[C2_SM_MAX_ALLOCS];
  c2_sm_layout layout;
  c2_sm_layout_init(&layout, regions, C2_SM_MAX_REGIONS, allocs,
                    C2_SM_MAX_ALLOCS);

  c2_sm_collector c;
  CHECK(c2_sm_collect_start(&layout, 0x1000, &c) == 0);
  c2_sm_view bad = view(0x1000, 0x1000, 0, 1, 0);
  CHECK(c2_sm_collect_region(&c, &bad) == -1);
  CHECK_EQ_LONG(layout.region_count, 0);

  c2_sm_view v1 = view(0x1000, 0x1000, 1, 1, 0);
  c2_sm_view v2 = view(0x2000, 0x1000, 1, 0, 0);
  CHECK(c2_sm_collect_start(&layout, 0x1000, &c) == 0);
  CHECK(c2_sm_collect_region(&c, &v1) == 0);
  CHECK(c2_sm_collect_region(&c, &v2) == -1);
  CHECK_EQ_LONG(layout.region_count, 0);

  c2_sm_view end = view(0x2000, 0x1000, 0, 0, 1);
  CHECK(c2_sm_collect_start(&layout, 0x1000, &c) == 0);
  CHECK(c2_sm_collect_region(&c, &end) == 1);
  CHECK(c2_sm_collect_finish(&c) == -1);
  CHECK_EQ_LONG(layout.region_count, 0);
  CHECK_EQ_LONG(layout.alloc_count, 0);

  /* A non-ended collection cannot be committed. */
  CHECK(c2_sm_collect_start(&layout, 0x1000, &c) == 0);
  CHECK(c2_sm_collect_region(&c, &v1) == 0);
  CHECK(c2_sm_collect_finish(&c) == -1);
  CHECK_EQ_LONG(layout.region_count, 0);

  /* Pointer wrap-around and the per-allocation size cap are rejected. */
  CHECK(c2_sm_collect_start(&layout, UINTPTR_MAX - 0x1000u, &c) == 0);
  c2_sm_view top = view(UINTPTR_MAX - 0x1000u, 0x1000, 1, 1, 0);
  c2_sm_view wrap = view(UINTPTR_MAX, 1, 1, 1, 0);
  CHECK(c2_sm_collect_region(&c, &top) == 0);
  CHECK(c2_sm_collect_region(&c, &wrap) == -1);
  CHECK_EQ_LONG(layout.region_count, 0);

  CHECK(c2_sm_collect_start(&layout, 0x10000, &c) == 0);
  c2_sm_view full = view(0x10000, C2_SM_MAX_IMAGE_BYTES, 1, 1, 0);
  c2_sm_view over = view(0x10000 + C2_SM_MAX_IMAGE_BYTES, 1, 1, 1, 0);
  CHECK(c2_sm_collect_region(&c, &full) == 0);
  CHECK(c2_sm_collect_region(&c, &over) == -1);
  CHECK_EQ_LONG(layout.region_count, 0);
}

static void test_capacity(void) {
  c2_sm_region regions[2];
  c2_sm_alloc allocs[1];
  c2_sm_layout layout;
  c2_sm_layout_init(&layout, regions, 2, allocs, 1);

  c2_sm_collector c;
  CHECK(c2_sm_collect_start(&layout, 0x1000, &c) == 0);
  c2_sm_view a = view(0x1000, 0x1000, 1, 1, 0);
  c2_sm_view b = view(0x2000, 0x1000, 1, 1, 0);
  c2_sm_view d = view(0x3000, 0x1000, 1, 1, 0);
  CHECK(c2_sm_collect_region(&c, &a) == 0);
  CHECK(c2_sm_collect_region(&c, &b) == 0);
  CHECK(c2_sm_collect_region(&c, &d) == -1);
  CHECK_EQ_LONG(layout.region_count, 0);

  CHECK(c2_sm_collect_start(&layout, 0x1000, &c) == 0);
  CHECK(c2_sm_collect_region(&c, &a) == 0);
  c2_sm_view end = view(0x2000, 0x1000, 0, 0, 1);
  CHECK(c2_sm_collect_region(&c, &end) == 1);
  CHECK(c2_sm_collect_finish(&c) == 0);
  CHECK_EQ_LONG(layout.alloc_count, 1);

  CHECK(c2_sm_collect_start(&layout, 0x4000, &c) == -1);
  CHECK_EQ_LONG(layout.alloc_count, 1);
  CHECK_EQ_LONG(layout.region_count, 1);
}

int main(void) {
  test_ops_and_timing();
  test_collect_success_and_duplicate();
  test_collect_rollback();
  test_capacity();
  TEST_DONE();
}
