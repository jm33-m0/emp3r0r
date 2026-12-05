#ifndef C2_OBF_H
#define C2_OBF_H

/*
 * obf.h — decode strings that must not appear as literals in the artifact.
 *
 * Each encoded array is the plaintext XORed with C2_OBF_KEY. Decode into a
 * caller-owned buffer at the point of use; the buffer is wiped by the caller
 * if the value is sensitive. This is the same scheme src/platform/windows/
 * api.c uses for module names, kept compiler-independent so every backend can
 * share it.
 */

#include <stddef.h>
#include <stdint.h>

#define C2_OBF_KEY 0x5a

static inline size_t c2_obf_decode(const uint8_t *enc, size_t len, char *out,
                                   size_t cap) {
  if (enc == NULL || out == NULL || len == 0 || len + 1 > cap)
    return 0;
  /* The volatile read keeps the optimizer from folding the decoder over a
   * constant array and emitting the plaintext into .rodata. */
  const volatile uint8_t *src = enc;
  for (size_t i = 0; i < len; i++)
    out[i] = (char)(src[i] ^ C2_OBF_KEY);
  out[len] = '\0';
  return len;
}

#endif /* C2_OBF_H */
