/*
 * agent_identity.c — Windows identity hand-over boundary.
 *
 * The Linux supervisor caches the agent scalar over descriptors 100/101. No
 * Windows supervisor contract exists, so an agent always generates a fresh
 * identity and the export is a no-op.
 */

#include "agent_identity.h"

int c2_agent_identity_supervisor_present(void) {
  return 0;
}

int c2_agent_identity_import(const c2_crypto_backend *be,
                             uint8_t priv[C2_AGENT_KEY_LEN],
                             uint8_t pub[C2_P256_PUB_BYTES]) {
  (void)be;
  (void)priv;
  (void)pub;
  return 0;
}

void c2_agent_identity_export(const uint8_t priv[C2_AGENT_KEY_LEN]) {
  (void)priv;
}
