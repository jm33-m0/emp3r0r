#ifndef C2_RVVM_ABI_H
#define C2_RVVM_ABI_H

/*
 * rvvm_abi.h — argument block shared by the RV32 interpreter, the guest entry
 * shim, the tests and the rvvmrun debugger.
 *
 * The C agent compiles the interpreter into its own image; this header is the
 * only structure the RV32 guest image and its host runner pass across the
 * boundary. The guest entry shim reads .rvhdr, which the interpreter fills
 * from this block.
 */

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

struct rv_bof_args {
  const uint8_t *buf; /* packed BOF argument buffer */
  size_t len;
  const uint8_t *env; /* NUL-separated KEY=VALUE block, ... NUL */
  size_t env_len;
};

#ifdef __cplusplus
}
#endif

#endif /* C2_RVVM_ABI_H */
