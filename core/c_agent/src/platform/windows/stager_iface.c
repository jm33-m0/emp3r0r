/*
 * stager_iface.c — Windows has no same-process stager mask ABI.
 *
 * The Linux stager publishes a mask entry point through the GS base. A Windows
 * agent delivered by an injector has no equivalent contract, so the calls
 * report "not installed" and the agent uses its normal idle sleep.
 */

#include "stager_iface.h"
#include "platform.h"

int c2_stager_mask_bind(void) {
  return -1;
}

int c2_stager_mask_available(void) {
  return 0;
}

int c2_stager_masked_sleep(unsigned seconds) {
  (void)seconds;
  return -1;
}
