/*
 * No-op stack-spoofing provider for PICO builds with SPOOF=none.
 *
 * The reusable agent core COFF references c2_stackspoof_invoke so it can be
 * linked with any spoofing provider without recompiling; returning 0 tells
 * syscall.c to take the plain indirect syscall path.
 */

#include "stackspoof.h"

int c2_stackspoof_invoke(const c2_spoof_call *call, uint32_t *status) {
  (void)call;
  (void)status;
  return 0;
}
