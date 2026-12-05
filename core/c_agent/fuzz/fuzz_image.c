#include "platform.h"
#include <string.h>

#include "fuzz_common.h"

/*
 * c2_module_map is the platform-neutral image entry point used by every BOF
 * and dependency load. The Makefile builds this target with
 * -DELFLOAD_NO_EXEC, so constructors and IFUNC resolvers are recorded instead
 * of executed; header parsing, mapping, relocation writes and export lookup
 * still run for real.
 */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  char err[160] = {0};
  c2_module *m = c2_module_map(data, size, err, sizeof(err));
  if (m == NULL)
    return 0;

  static const char *const names[] = {"go", "Run", "Free", "LastError", "x"};
  (void)c2_module_sym(m, names[size % (sizeof(names) / sizeof(names[0]))]);

  char name[32];
  size_t n = size < sizeof(name) - 1 ? size : sizeof(name) - 1;
  if (n != 0) {
    memcpy(name, data, n);
    name[n] = '\0';
    (void)c2_module_sym(m, name);
  }

  c2_module_free(m);
  return 0;
}
