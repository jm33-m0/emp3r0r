/*
 * SilentMoonwalk stack-spoofing provider.
 *
 * The provider is x64-only. It routes calls with at most eight arguments
 * through the desync spoofer; wider native calls stay on the plain indirect
 * path because the spoofer's synthetic frame has an eight-argument ceiling.
 */

#include "stackspoof.h"

#include "smw/smw.h"

int c2_stackspoof_invoke(const c2_spoof_call *call, uint32_t *status) {
  FUNCTION_CALL spoof = {0};
  uint32_t i;

  if (call == NULL || status == NULL || call->nargs > 8 || !smw_ensure_init())
    return 0;

  spoof.ptr = (PVOID)call->gadget;
  spoof.ssn = call->ssn;
  spoof.argc = (int)call->nargs;
  for (i = 0; i < call->nargs; i++)
    spoof.args[i] = (ULONG_PTR)call->args[i];
  *status = (uint32_t)spoof_call(&spoof);
  return 1;
}
