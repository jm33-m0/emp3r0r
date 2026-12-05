#include <stddef.h>

/* The shared ntsys cache uses strcpy; the c_agent CRT intentionally carries
 * only the primitives its agent needs. Keep the loader's copy local. */
char *strcpy(char *dst, const char *src) {
  char *out = dst;
  while ((*dst++ = *src++) != '\0')
    ;
  return out;
}
