/* Cobalt Strike Beacon compatibility API used by Linux BOFs. */
#ifndef BOF_BEACON_COMPAT_H
#define BOF_BEACON_COMPAT_H

#include <stdint.h>

typedef struct {
  char *original;
  char *buffer;
  int length;
  int size;
} datap;

typedef struct {
  char *original;
  char *buffer;
  int length;
  int size;
} formatp;

/* Resolve a Beacon API name to the loader's implementation. */
void *beacon_api_lookup(const char *name);

/* Resolve a host symbol from the loaded libc, libm or libgcc_s. */
void *beacon_host_dlsym(const char *name);

/* Captured BeaconPrintf/BeaconOutput data. take transfers ownership. */
void beacon_output_reset(void);
char *beacon_output_take(void);
size_t beacon_output_length(void);

/* Release the environment snapshot taken by getEnviron. */
void beacon_env_reset(void);

#endif /* BOF_BEACON_COMPAT_H */
