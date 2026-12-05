/*
 * bcrypt_shim.c — forward mbedTLS's BCryptGenRandom call to the entry point
 * resolved at runtime in api.c.
 */

#define WIN32_LEAN_AND_MEAN

#include <windows.h>

typedef long NTSTATUS;

extern NTSTATUS c2_win_bcrypt_gen_random(void *algorithm, unsigned char *buf,
                                         unsigned long len,
                                         unsigned long flags);

NTSTATUS WINAPI BCryptGenRandom(void *algorithm, unsigned char *buf,
                                unsigned long len, unsigned long flags) {
  return c2_win_bcrypt_gen_random(algorithm, buf, len, flags);
}
