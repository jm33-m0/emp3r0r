/*
 * sleepmask_layout.c — bounded allocation/region planner for sleepmask.c.
 */

#include "sleepmask_layout.h"

#include <limits.h>

void c2_sm_layout_init(c2_sm_layout *layout, c2_sm_region *regions,
                       size_t max_regions, c2_sm_alloc *allocs,
                       size_t max_allocs) {
  if (layout == NULL)
    return;
  layout->regions = regions;
  layout->max_regions =
      max_regions > C2_SM_MAX_REGIONS ? C2_SM_MAX_REGIONS : max_regions;
  layout->region_count = 0;
  layout->allocs = allocs;
  layout->max_allocs =
      max_allocs > C2_SM_MAX_ALLOCS ? C2_SM_MAX_ALLOCS : max_allocs;
  layout->alloc_count = 0;
}

int c2_sm_collect_start_at(c2_sm_layout *layout, uintptr_t alloc_base,
                           uintptr_t start, c2_sm_collector *collector) {
  if (layout == NULL || collector == NULL || alloc_base == 0 || start == 0 ||
      start < alloc_base)
    return -1;
  if (layout->regions == NULL || layout->allocs == NULL ||
      layout->region_count > layout->max_regions ||
      layout->alloc_count > layout->max_allocs)
    return -1;
  for (size_t i = 0; i < layout->alloc_count; i++) {
    if (layout->allocs[i].alloc_base == alloc_base)
      return 1;
  }
  if (layout->alloc_count >= layout->max_allocs)
    return -1;

  collector->layout = layout;
  collector->alloc_base = alloc_base;
  collector->start = start;
  collector->cursor = start;
  collector->total = 0;
  collector->start_region_count = layout->region_count;
  collector->complete = 0;
  return 0;
}

int c2_sm_collect_start(c2_sm_layout *layout, uintptr_t alloc_base,
                        c2_sm_collector *collector) {
  return c2_sm_collect_start_at(layout, alloc_base, alloc_base, collector);
}

int c2_sm_collect_region(c2_sm_collector *collector, const c2_sm_view *view) {
  if (collector == NULL || view == NULL || collector->layout == NULL)
    return -1;
  c2_sm_layout *layout = collector->layout;
  if (collector->complete)
    return -1;
  if (view->allocation_ended) {
    collector->complete = 1;
    return 1;
  }
  if (!view->committed || !view->usable || view->base != collector->cursor ||
      view->size == 0)
    goto invalid;
  if (view->size > C2_SM_MAX_IMAGE_BYTES - collector->total)
    goto invalid;
  if (view->size > UINTPTR_MAX - view->base)
    goto invalid;
  if (layout->region_count >= layout->max_regions)
    goto invalid;

  c2_sm_region *region = &layout->regions[layout->region_count++];
  region->base = view->base;
  region->size = view->size;
  region->protect = view->protect;
  collector->cursor = view->base + (uintptr_t)view->size;
  collector->total += view->size;
  return 0;

invalid:
  layout->region_count = collector->start_region_count;
  return -1;
}

int c2_sm_collect_finish(c2_sm_collector *collector) {
  if (collector == NULL || collector->layout == NULL)
    return -1;
  c2_sm_layout *layout = collector->layout;
  if (!collector->complete || collector->total == 0 ||
      layout->alloc_count >= layout->max_allocs) {
    layout->region_count = collector->start_region_count;
    return -1;
  }
  layout->allocs[layout->alloc_count].alloc_base = collector->alloc_base;
  layout->allocs[layout->alloc_count].base = collector->start;
  layout->allocs[layout->alloc_count].size = collector->total;
  layout->alloc_count++;
  return 0;
}

int c2_sm_ops_required(size_t alloc_count, size_t region_count, size_t *out) {
  if (out == NULL || alloc_count == 0 || region_count == 0 ||
      alloc_count > C2_SM_MAX_ALLOCS || region_count > C2_SM_MAX_REGIONS)
    return -1;
  if (alloc_count > (SIZE_MAX - region_count - 2u) / 3u)
    return -1;
  *out = alloc_count * 3u + region_count + 2u;
  return 0;
}

uint32_t c2_sm_sleep_ms(uint32_t seconds) {
  if (seconds == 0)
    seconds = 1;
  if (seconds > C2_SM_MAX_SLEEP_MS / 1000u)
    return C2_SM_MAX_SLEEP_MS;
  return seconds * 1000u;
}

uint32_t c2_sm_due_ms(size_t index) {
  if (index >
      (size_t)((UINT32_MAX - C2_SM_FIRST_ACTION_MS) / C2_SM_ACTION_STEP_MS))
    return UINT32_MAX;
  return (uint32_t)(C2_SM_FIRST_ACTION_MS + index * C2_SM_ACTION_STEP_MS);
}
