/*
 * rvvm.c — RV32IMA guest execution through the rvvm_linux dependency.
 *
 * The interpreter is an ELF shared object mapped from memory by
 * c2_module_map. RV32 guests forward Linux syscalls through the interpreter's
 * gate, so this backend is Linux-only and is not compiled for Windows.
 */

#include "rvvm.h"

#include "platform.h"
#include "rvvm_abi.h"

extern char **environ;

#include <stdlib.h>
#include <string.h>

typedef char *(*c2_rv_run_fn)(const uint8_t *image, size_t image_len,
                              const struct rv_bof_args *args);
typedef const char *(*c2_rv_err_fn)(void);
typedef void (*c2_rv_free_fn)(char *);

c2_status c2_rv_run(const uint8_t *loader_so, size_t loader_len,
                    const uint8_t *image, size_t image_len,
                    const uint8_t *bof_args, size_t bof_len,
                    const c2_bof_host *host, char **out) {
  if (loader_so == NULL || loader_len == 0 || image == NULL || image_len == 0 ||
      out == NULL)
    return C2_ERR_ARG;
  *out = NULL;
  if (bof_len > 0 && bof_args == NULL)
    return C2_ERR_ARG;

  char err[160];
  c2_module *mod = c2_module_map(loader_so, loader_len, err, sizeof(err));
  if (mod == NULL) {
    *out = c2_strdup(err[0] != '\0' ? err : "interpreter image rejected");
    return C2_ERR_IO;
  }

  if (host != NULL) {
    typedef void (*set_host_fn)(void *, c2_bof_read_fn, c2_bof_write_fn,
                                c2_bof_upload_fn, c2_bof_sha256_fn,
                                c2_bof_relay_fn);
    set_host_fn set_host = (set_host_fn)c2_module_sym(mod, "SetHostBridge");
    if (set_host != NULL)
      set_host(host->ctx, host->read, host->write, host->upload, host->sha256,
               host->relay);
  }

  c2_rv_run_fn run = (c2_rv_run_fn)c2_module_sym(mod, "Run");
  c2_rv_err_fn last_err = (c2_rv_err_fn)c2_module_sym(mod, "LastError");
  c2_rv_free_fn release = (c2_rv_free_fn)c2_module_sym(mod, "Free");
  if (run == NULL || last_err == NULL || release == NULL) {
    c2_module_free(mod);
    return C2_ERR_UNSUPPORTED;
  }

  c2_module_hide(mod);

  /* Hand the guest the agent environment, like a native BOF sees. */
  size_t env_len = 0;
  if (environ != NULL) {
    for (char **e = environ; *e != NULL; e++)
      env_len += strlen(*e) + 1;
  }
  uint8_t *env = NULL;
  if (env_len > 0) {
    env = (uint8_t *)malloc(env_len);
    if (env != NULL) {
      size_t off = 0;
      for (char **e = environ; *e != NULL; e++) {
        size_t l = strlen(*e);
        memcpy(env + off, *e, l + 1);
        off += l + 1;
      }
    } else {
      env_len = 0;
    }
  }

  struct rv_bof_args args;
  args.buf = bof_args;
  args.len = bof_len;
  args.env = env;
  args.env_len = env_len;
  char *o = run(image, image_len, &args);
  free(env);
  if (o == NULL) {
    const char *e = last_err();
    if (e != NULL && e[0] != '\0')
      *out = c2_strdup(e);
    c2_module_free(mod);
    return C2_ERR_PROTO;
  }

  /* The interpreter owns the buffer; copy it out before unmapping the image. */
  char *copy = c2_strdup(o);
  release(o);
  c2_module_free(mod);
  if (copy == NULL)
    return C2_ERR_NOMEM;
  *out = copy;
  return C2_OK;
}
