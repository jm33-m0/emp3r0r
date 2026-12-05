/* A real x86_64 COFF BOF used by the Windows guest e2e. */
#include <windows.h>

#include "beacon.h"

void go(char *args, int len) {
  (void)args;
  BeaconPrintf(1, "BOF_RUNTIME_OK len=%d\n", len);
}
