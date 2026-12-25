/*
 * stager_iface.c — Windows in-process sleep mask binding.
 *
 * Windows has no same-process stager ABI. The agent's own timer-queue sleep
 * mask fills the same role: it reports support and performs the masked sleep
 * directly once the agent's worker threads are quiescent.
 */

#include "stager_iface.h"
#include "platform.h"

#include "sleepmask.h"

int c2_stager_mask_bind(void) {
  return c2_win_sleepmask_available() ? 0 : -1;
}

int c2_stager_mask_available(void) {
  return c2_win_sleepmask_available();
}

int c2_stager_masked_sleep(unsigned seconds) {
  return c2_win_sleepmask_sleep(seconds) == 0 ? 0 : -1;
}
