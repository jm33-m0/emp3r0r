/*
 * No-op sleep-mask provider for SLEEPMASK=none and non-amd64 Windows builds.
 *
 * The agent core references c2_win_sleepmask_available() and
 * c2_win_sleepmask_sleep() so it can be linked with any sleep-mask provider
 * without recompiling. Returning unavailable makes stager_iface fall back to a
 * plain idle sleep.
 */

#include "sleepmask.h"

int c2_win_sleepmask_available(void) {
  return 0;
}

int c2_win_sleepmask_sleep(unsigned seconds) {
  (void)seconds;
  return -1;
}
