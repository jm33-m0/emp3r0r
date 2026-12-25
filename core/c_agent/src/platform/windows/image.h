#ifndef C2_WINDOWS_IMAGE_H
#define C2_WINDOWS_IMAGE_H

/*
 * Windows in-memory PE image registry.
 *
 * The sleep mask needs every executable allocation that can be live when the
 * agent idles. Manually mapped modules are separate VirtualAlloc allocations
 * from the agent image, so they are tracked here from c2_module_map() until
 * c2_module_free().
 */

#include <stddef.h>
#include <stdint.h>

/* Copy the bases of live mapped PE images into out. Returns 0 on success and
 * -1 when out cannot hold every base; *count always receives the live count. */
int c2_win_module_bases(uintptr_t *out, size_t cap, size_t *count);

#endif /* C2_WINDOWS_IMAGE_H */
