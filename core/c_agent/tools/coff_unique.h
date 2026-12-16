#ifndef COFF_UNIQUE_H
#define COFF_UNIQUE_H

#include <stddef.h>

/*
 * Rewrite a COFF object so every file-scope static symbol is prefixed with
 * "prefix_". Returns 0 on success and -1 on malformed input or allocation
 * failure; the caller owns *out.
 */
int coff_unique_rewrite(const unsigned char *image, size_t image_len,
                        const char *prefix, unsigned char **out,
                        size_t *out_len);

#endif /* COFF_UNIQUE_H */
