#include "resolver.h"

#include "fuzz_common.h"

/* The resolver parses attacker-controlled DNS wire data returned by a DoH
 * server. Exercise the SPCDNS decoder and address extraction under
 * ASan/UBSan without any network access. */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  c2_resolver_fuzz_decode(data, size);
  uint8_t reply[4096];
  size_t reply_len = 0;
  (void)c2_resolver_query(NULL, data, size, reply, sizeof(reply), &reply_len);
  return 0;
}
