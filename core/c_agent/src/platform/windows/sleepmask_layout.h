#ifndef C2_WINDOWS_SLEEPMASK_LAYOUT_H
#define C2_WINDOWS_SLEEPMASK_LAYOUT_H

/*
 * Pure layout planner for the Windows sleep mask.
 *
 * This file stays free of Win32 headers so the host unit test and fuzzer
 * exercise the same validation and overflow checks the agent uses on
 * VirtualQuery output.
 */

#include <stddef.h>
#include <stdint.h>

#define C2_SM_MAX_ALLOCS 12u
#define C2_SM_MAX_REGIONS 128u
#define C2_SM_MAX_OPS (C2_SM_MAX_REGIONS + C2_SM_MAX_ALLOCS * 3u + 2u)
#define C2_SM_MAX_IMAGE_BYTES (64u << 20)
#define C2_SM_KEY_BYTES 16u
#define C2_SM_CAPTURE_DELAY_MS 50u
#define C2_SM_CAPTURE_TIMEOUT_MS 2000u
#define C2_SM_QUEUE_DRAIN_TIMEOUT_MS 5000u
#define C2_SM_FIRST_ACTION_MS 200u
#define C2_SM_ACTION_STEP_MS 50u
#define C2_SM_MAX_SLEEP_MS (UINT32_MAX - 1u)

_Static_assert(C2_SM_MAX_IMAGE_BYTES <= UINT32_MAX,
               "mask allocation must fit the UString length");

typedef struct {
  uintptr_t base;
  size_t size;
  uint32_t protect;
} c2_sm_region;

typedef struct {
  uintptr_t alloc_base;
  uintptr_t base;
  size_t size;
} c2_sm_alloc;

typedef struct {
  c2_sm_region *regions;
  size_t max_regions;
  size_t region_count;
  c2_sm_alloc *allocs;
  size_t max_allocs;
  size_t alloc_count;
} c2_sm_layout;

typedef struct {
  c2_sm_layout *layout;
  uintptr_t alloc_base;
  uintptr_t start;
  uintptr_t cursor;
  size_t total;
  size_t start_region_count;
  int complete;
} c2_sm_collector;

typedef struct {
  uintptr_t base;
  size_t size;
  uint32_t protect;
  int committed;
  int usable;
  int allocation_ended;
} c2_sm_view;

/* Initialise a layout over caller-owned region and allocation arrays. */
void c2_sm_layout_init(c2_sm_layout *layout, c2_sm_region *regions,
                       size_t max_regions, c2_sm_alloc *allocs,
                       size_t max_allocs);

/*
 * Begin collecting one allocation. Returns 1 when the base is already in the
 * layout (the caller should ignore the duplicate), 0 when collection started,
 * and -1 on invalid input or capacity exhaustion.
 */
int c2_sm_collect_start(c2_sm_layout *layout, uintptr_t alloc_base,
                        c2_sm_collector *collector);

/*
 * Begin collecting one allocation starting at `start`, a region inside the
 * allocation. Used for the thread stack, whose allocation base is the reserved
 * low end while only the committed regions from the current stack page upward
 * are masked. `alloc_base` remains the allocation identity for duplicate
 * detection and the end-of-allocation check.
 */
int c2_sm_collect_start_at(c2_sm_layout *layout, uintptr_t alloc_base,
                           uintptr_t start, c2_sm_collector *collector);

/*
 * Feed one VirtualQuery result. `allocation_ended` marks the first free or
 * foreign page after the allocation. Returns 1 when the allocation ended and
 * is ready for c2_sm_collect_finish(), 0 when a region was appended, and -1
 * when the view is invalid (the layout is rolled back to its starting
 * region_count).
 */
int c2_sm_collect_region(c2_sm_collector *collector, const c2_sm_view *view);

/* Commit the collected allocation. Returns 0 on success, -1 after rollback. */
int c2_sm_collect_finish(c2_sm_collector *collector);

/* Number of timer-chain operations needed for the collected layout. */
int c2_sm_ops_required(size_t alloc_count, size_t region_count, size_t *out);

/* Convert a sleep duration to milliseconds, normalising zero to one second. */
uint32_t c2_sm_sleep_ms(uint32_t seconds);

/* Millisecond offset for the timer-chain operation at `index`. */
uint32_t c2_sm_due_ms(size_t index);

#endif /* C2_WINDOWS_SLEEPMASK_LAYOUT_H */
