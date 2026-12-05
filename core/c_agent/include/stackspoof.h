#ifndef C2_STACKSPOOF_H
#define C2_STACKSPOOF_H

#include <stdint.h>

/*
 * Pluggable call-stack spoofing for indirect Windows syscalls.
 *
 * A provider is selected at build time (SPOOF=smw, SPOOF=none, or a new
 * src/platform/windows/spoof_<name>.c) and implements this one entry point.
 * The caller falls back to the plain indirect syscall path when the provider
 * returns 0, so unsupported arities or failed initialization never turn into
 * a status value by accident.
 */
typedef struct {
  uint32_t ssn;
  void *gadget;
  const uint64_t *args;
  uint32_t nargs;
} c2_spoof_call;

/* Returns 1 when the provider handled the call and wrote status; 0 to let the
 * caller use the plain indirect path. */
int c2_stackspoof_invoke(const c2_spoof_call *call, uint32_t *status);

#endif /* C2_STACKSPOOF_H */
