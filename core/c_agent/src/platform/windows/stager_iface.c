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
#include "thread.h"

int c2_stager_mask_bind(void) {
  return c2_win_sleepmask_available() ? 0 : -1;
}

int c2_stager_mask_available(void) {
  return c2_win_sleepmask_available();
}

int c2_stager_masked_sleep(unsigned seconds) {
  /* A job worker that just decremented its active counter may still be
   * returning through the image; wait briefly for it before masking. */
  if (c2_win_threads_wait_idle(C2_WIN_WORKER_QUIESCE_MS) != 1)
    return -1;
  return c2_win_sleepmask_sleep(seconds) == 0 ? 0 : -1;
}
