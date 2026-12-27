/*
 * rvvm_api.c — agent-facing wrapper around the built-in RV32 interpreter.
 *
 * Copies the agent environment into the guest, installs the BOF host bridge,
 * runs the image and returns a caller-owned copy of the output. The
 * interpreter keeps no state across calls; agents serialize runs through the
 * module dispatch lock.
 */

#include "rvvm.h"

#include "platform.h"
#include "rvvm_abi.h"
#include "rvvm_internal.h"

#include <stdlib.h>
#include <string.h>

extern char **environ;

c2_status c2_rv_run(const uint8_t *image, size_t image_len,
                    const uint8_t *bof_args, size_t bof_len,
                    const c2_bof_host *host, char **out) {
  if (image == NULL || image_len == 0 || out == NULL)
    return C2_ERR_ARG;
  *out = NULL;
  if (bof_len > 0 && bof_args == NULL)
    return C2_ERR_ARG;

  /* Hand the guest the agent environment, like a native BOF sees. */
  size_t env_len = 0;
  if (environ != NULL) {
    for (char **e = environ; *e != NULL; e++) {
      size_t l = strlen(*e) + 1;
      if (l > RVVM_ENV_MAX - env_len)
        return C2_ERR_OVERFLOW;
      env_len += l;
    }
  }
  uint8_t *env = NULL;
  if (env_len > 0) {
    env = (uint8_t *)malloc(env_len);
    if (env == NULL)
      return C2_ERR_NOMEM;
    size_t off = 0;
    for (char **e = environ; *e != NULL; e++) {
      size_t l = strlen(*e);
      memcpy(env + off, *e, l + 1);
      off += l + 1;
    }
  }

  rvvm_set_host_bridge(
      host != NULL ? host->ctx : NULL, host != NULL ? host->read : NULL,
      host != NULL ? host->write : NULL, host != NULL ? host->upload : NULL,
      host != NULL ? host->sha256 : NULL, host != NULL ? host->relay : NULL,
      host != NULL ? host->list : NULL);
  struct rv_bof_args args;
  args.buf = bof_args;
  args.len = bof_len;
  args.env = env;
  args.env_len = env_len;
  char *o = rvvm_run(image, image_len, &args);
  rvvm_set_host_bridge(NULL, NULL, NULL, NULL, NULL, NULL, NULL);
  free(env);
  if (o == NULL) {
    const char *e = rvvm_last_error();
    if (e != NULL && e[0] != '\0')
      *out = c2_strdup(e);
    return C2_ERR_PROTO;
  }

  char *copy = c2_strdup(o);
  rvvm_free(o);
  if (copy == NULL)
    return C2_ERR_NOMEM;
  *out = copy;
  return C2_OK;
}
