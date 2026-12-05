#ifndef C2_PE_EXPORT_H
#define C2_PE_EXPORT_H

#include <stddef.h>
#include <stdint.h>

/*
 * Portable PE export-table walker. It works on any mapped image plus the
 * image's accessible size, never on Windows API definitions, so the host fuzz
 * target exercises the same boundary checks the agent runs in memory.
 */

typedef void *(*c2_pe_forward_fn)(void *ctx, const char *module,
                                  const char *symbol, unsigned ordinal);

uint32_t c2_pe_hash_ascii(const char *name);
uint32_t c2_pe_hash_ascii_n(const char *name, size_t len);

/* SizeOfImage from a mapped image header, or 0 when the header is malformed. */
size_t c2_pe_image_size(const void *base);

/* Resolve hash (or ordinal when hash == 0). A forwarded export is passed to
 * forward() with the target module and either a name or an ordinal; the
 * callback owns module loading and any recursion limit. */
void *c2_pe_export_lookup(const uint8_t *base, size_t size, uint32_t hash,
                          unsigned ordinal, c2_pe_forward_fn forward,
                          void *ctx);

#endif
