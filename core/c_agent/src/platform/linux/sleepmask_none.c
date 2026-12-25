/* No-op Linux sleep-mask provider for SLEEPMASK=none. */
#include "platform/linux/sleepmask.h"

int c2_linux_sleepmask_available(void) {
  return 0;
}

int c2_linux_sleepmask_sleep(unsigned seconds) {
  (void)seconds;
  return -1;
}
