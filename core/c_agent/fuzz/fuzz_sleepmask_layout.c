#include "sleepmask_layout.h"

#include "fuzz_common.h"

#include <stdint.h>
#include <string.h>

static uint8_t take(const uint8_t *data, size_t size, size_t *off) {
  if (*off >= size)
    return 0;
  return data[(*off)++];
}

static uintptr_t take_uptr(const uint8_t *data, size_t size, size_t *off) {
  uintptr_t v = 0;
  for (size_t i = 0; i < sizeof(v); i++)
    v = (v << 8) | (uintptr_t)take(data, size, off);
  return v;
}

static uint32_t take_u32(const uint8_t *data, size_t size, size_t *off) {
  uint32_t v = 0;
  for (unsigned i = 0; i < 4; i++)
    v = (v << 8) | take(data, size, off);
  return v;
}

/*
 * Fuzz the Windows sleep-mask layout planner. Arbitrary VirtualQuery views may
 * be malformed, non-contiguous, oversized or wrapped, but every accepted
 * region must stay inside one allocation, the layout must stay within its
 * configured bounds, and a rejected collection must roll back cleanly.
 */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  c2_sm_region regions[C2_SM_MAX_REGIONS];
  c2_sm_alloc allocs[C2_SM_MAX_ALLOCS];
  c2_sm_layout layout;
  c2_sm_layout_init(&layout, regions, C2_SM_MAX_REGIONS, allocs,
                    C2_SM_MAX_ALLOCS);

  size_t off = 0;
  for (int round = 0; round < 8 && off < size; round++) {
    uint8_t control = take(data, size, &off);
    uintptr_t alloc_base = take_uptr(data, size, &off);
    if (alloc_base == 0)
      alloc_base = 1;
    if (control & 1)
      alloc_base &= ~(uintptr_t)0xfff;

    size_t before_regions = layout.region_count;
    size_t before_allocs = layout.alloc_count;
    c2_sm_collector collector;
    uintptr_t start_at = alloc_base;
    if (control & 2) {
      start_at = take_uptr(data, size, &off);
      if (start_at == 0)
        start_at = 1;
    }
    int start =
        (control & 2)
            ? c2_sm_collect_start_at(&layout, alloc_base, start_at, &collector)
            : c2_sm_collect_start(&layout, alloc_base, &collector);
    if (start < 0) {
      if (layout.region_count != before_regions ||
          layout.alloc_count != before_allocs)
        c2_fuzz_fail("rejected collection start mutated layout");
      continue;
    }
    if (start > 0) {
      if (layout.region_count != before_regions ||
          layout.alloc_count != before_allocs)
        c2_fuzz_fail("duplicate collection mutated layout");
      continue;
    }

    uintptr_t cursor = start_at;
    size_t total = 0;
    size_t added = 0;
    int completed = 0;
    size_t max_steps = 1u + (size_t)take(data, size, &off);
    if (max_steps > C2_SM_MAX_REGIONS + 2u)
      max_steps = C2_SM_MAX_REGIONS + 2u;
    for (size_t step = 0; step < max_steps; step++) {
      uint8_t flags = take(data, size, &off);
      c2_sm_view v;
      memset(&v, 0, sizeof(v));
      v.allocation_ended = (flags & 0x01) != 0;
      v.committed = (flags & 0x02) == 0;
      v.usable = (flags & 0x04) == 0;
      v.protect = take_u32(data, size, &off);
      v.base = (flags & 0x08) ? take_uptr(data, size, &off) : cursor;
      if (flags & 0x10) {
        v.size = C2_SM_MAX_IMAGE_BYTES;
      } else {
        v.size = (size_t)take(data, size, &off);
      }
      if (flags & 0x20)
        v.base = (uintptr_t)UINTPTR_MAX -
                 (uintptr_t)(take(data, size, &off) & 0x1fu);

      size_t before_call = layout.region_count;
      int rc = c2_sm_collect_region(&collector, &v);
      if (rc < 0) {
        if (layout.region_count != before_regions)
          c2_fuzz_fail("invalid region did not roll back regions");
        if (layout.alloc_count != before_allocs)
          c2_fuzz_fail("invalid region mutated allocations");
        completed = 2;
        break;
      }
      if (rc > 0) {
        if (!v.allocation_ended)
          c2_fuzz_fail("allocation ended without end flag");
        int finish = c2_sm_collect_finish(&collector);
        if (finish < 0) {
          if (layout.region_count != before_regions ||
              layout.alloc_count != before_allocs)
            c2_fuzz_fail("failed finish did not roll back");
        } else {
          if (layout.region_count != before_regions + added)
            c2_fuzz_fail("accepted regions count mismatch");
          if (layout.alloc_count != before_allocs + 1u)
            c2_fuzz_fail("finish did not add one allocation");
          if (total == 0)
            c2_fuzz_fail("empty allocation was committed");
          c2_sm_alloc *last = &layout.allocs[layout.alloc_count - 1u];
          if (last->alloc_base != alloc_base || last->base != start_at ||
              last->size != total)
            c2_fuzz_fail("committed allocation does not match regions");
        }
        completed = 1;
        break;
      }

      if (layout.region_count != before_call + 1u)
        c2_fuzz_fail("accepted region did not append exactly one entry");
      if (layout.region_count > layout.max_regions)
        c2_fuzz_fail("layout exceeded region capacity");
      if (v.size == 0 || v.base + v.size < v.base)
        c2_fuzz_fail("accepted invalid region");
      if (total > C2_SM_MAX_IMAGE_BYTES - v.size)
        c2_fuzz_fail("layout exceeded byte cap");
      cursor = v.base + v.size;
      total += v.size;
      added++;
    }
    if (!completed) {
      int finish = c2_sm_collect_finish(&collector);
      if (finish == 0)
        c2_fuzz_fail("unterminated collection committed");
      if (layout.region_count != before_regions ||
          layout.alloc_count != before_allocs)
        c2_fuzz_fail("unterminated collection did not roll back");
    }
  }

  if (layout.region_count > layout.max_regions ||
      layout.alloc_count > layout.max_allocs)
    c2_fuzz_fail("final layout exceeded capacity");
  for (size_t i = 0; i < layout.region_count; i++) {
    if (layout.regions[i].size == 0 ||
        layout.regions[i].base + layout.regions[i].size <
            layout.regions[i].base)
      c2_fuzz_fail("final layout contains an invalid region");
  }

  uint32_t seconds = take_u32(data, size, &off);
  uint32_t ms = c2_sm_sleep_ms(seconds);
  if (ms < 1000u || ms > C2_SM_MAX_SLEEP_MS)
    c2_fuzz_fail("sleep duration out of range");
  if (seconds > 0 && seconds <= C2_SM_MAX_SLEEP_MS / 1000u &&
      ms != seconds * 1000u)
    c2_fuzz_fail("sleep duration was not preserved");

  size_t index = (size_t)take_u32(data, size, &off);
  uint32_t due = c2_sm_due_ms(index);
  if (index <= (UINT32_MAX - C2_SM_FIRST_ACTION_MS) / C2_SM_ACTION_STEP_MS) {
    if (due != C2_SM_FIRST_ACTION_MS + index * C2_SM_ACTION_STEP_MS)
      c2_fuzz_fail("timer due calculation mismatch");
  } else if (due != UINT32_MAX) {
    c2_fuzz_fail("timer due did not saturate");
  }

  return 0;
}
