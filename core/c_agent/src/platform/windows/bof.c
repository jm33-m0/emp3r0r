/*
 * bof.c — Windows BOF execution through the COFFLoader DLL.
 *
 * The loader is a dependency image mapped by image.c, not a build-time import.
 * Its LoadAndRun export takes a single Beacon-style buffer:
 *
 *   uint32(skip) | CString(entry, padded to 4) | blob(coff) | blob(args)
 *
 * Argument packing itself is shared core code (src/core/bof_args.c), so a BOF
 * receives the same token format on both platforms.
 */

#define WIN32_LEAN_AND_MEAN

#include "bof.h"

#include "platform.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define C2_BOF_OUTPUT_MAX (64u * 1024u * 1024u)

typedef int(__cdecl *load_and_run_fn)(char *buffer, uint32_t size,
                                      int(__cdecl *callback)(char *, int));
typedef const char *(__cdecl *last_error_fn)(void);

/* LoadAndRun's callback has no user data, and a BOF runs synchronously on the
 * agent's main thread. One accumulator is therefore enough. */
static uint8_t *g_output;
static size_t g_output_len;
static size_t g_output_cap;
static int g_output_overflow;

static int __cdecl collect_output(char *data, int size) {
  if (data == NULL || size <= 0)
    return 0;
  size_t n = (size_t)size;
  if (n > C2_BOF_OUTPUT_MAX - g_output_len) {
    g_output_overflow = 1;
    return 0;
  }
  if (g_output_len + n + 1 > g_output_cap) {
    size_t cap = g_output_cap != 0 ? g_output_cap : 4096;
    while (cap < g_output_len + n + 1)
      cap *= 2;
    uint8_t *p = (uint8_t *)realloc(g_output, cap);
    if (p == NULL)
      return 0;
    g_output = p;
    g_output_cap = cap;
  }
  memcpy(g_output + g_output_len, data, n);
  g_output_len += n;
  g_output[g_output_len] = '\0';
  return 0;
}

static void put_u32(uint8_t **p, uint32_t v) {
  (*p)[0] = (uint8_t)v;
  (*p)[1] = (uint8_t)(v >> 8);
  (*p)[2] = (uint8_t)(v >> 16);
  (*p)[3] = (uint8_t)(v >> 24);
  *p += 4;
}

static void put_blob(uint8_t **p, const uint8_t *data, size_t len) {
  put_u32(p, (uint32_t)len);
  if (len != 0) {
    memcpy(*p, data, len);
    *p += len;
  }
}

/* Every failure returns the text to the caller with its length, so the agent
 * can show the loader error instead of an empty "bof: " banner. */
static c2_status bof_fail(c2_status status, char **out, size_t *out_len,
                          const char *message) {
  *out =
      c2_strdup(message != NULL && message[0] != '\0' ? message : "BOF failed");
  if (out_len != NULL)
    *out_len = *out != NULL ? strlen(*out) : 0;
  return status;
}

c2_status c2_bof_run_len(const uint8_t *loader_dll, size_t loader_len,
                         const uint8_t *bof, size_t bof_len,
                         const char *export_name, const uint8_t *args,
                         size_t args_len, const c2_bof_host *host, char **out,
                         size_t *out_len) {
  (void)host;
  if (loader_dll == NULL || loader_len == 0 || bof == NULL || bof_len == 0 ||
      out == NULL)
    return C2_ERR_ARG;
  *out = NULL;
  if (out_len != NULL)
    *out_len = 0;
  if (args_len > 0 && args == NULL)
    return C2_ERR_ARG;
  if (bof_len > UINT32_MAX || args_len > UINT32_MAX)
    return C2_ERR_OVERFLOW;

  const char *entry =
      (export_name != NULL && export_name[0] != '\0') ? export_name : "go";
  size_t entry_raw = strlen(entry) + 1;
  size_t entry_len = (entry_raw + 3u) & ~3u;

  /* An empty argument list still travels as a length-prefixed empty blob. */
  static const uint8_t empty_args[4] = {0, 0, 0, 0};
  if (args_len == 0) {
    args = empty_args;
    args_len = sizeof(empty_args);
  }

  size_t total = 4 + (4 + entry_len) + (4 + bof_len) + (4 + args_len);
  uint8_t *buf = (uint8_t *)calloc(1, total);
  if (buf == NULL)
    return C2_ERR_NOMEM;
  uint8_t *p = buf;
  put_u32(&p, 0);
  put_u32(&p, (uint32_t)entry_len);
  memcpy(p, entry, entry_raw);
  p += entry_len;
  put_blob(&p, bof, bof_len);
  put_blob(&p, args, args_len);

  char err[160];
  c2_module *mod = c2_module_map(loader_dll, loader_len, err, sizeof(err));
  if (mod == NULL) {
    free(buf);
    return bof_fail(C2_ERR_IO, out, out_len,
                    err[0] != '\0' ? err : "loader image rejected");
  }
  load_and_run_fn run = (load_and_run_fn)c2_module_sym(mod, "LoadAndRun");
  last_error_fn last_err = (last_error_fn)c2_module_sym(mod, "LastErrorSymbol");
  if (run == NULL) {
    c2_module_free(mod);
    free(buf);
    return C2_ERR_UNSUPPORTED;
  }

  /* Both exports are resolved; hide the on-disk image metadata before the
   * loader runs. Its code and data are unaffected. */
  c2_module_hide(mod);

  g_output_len = 0;
  g_output_overflow = 0;
  int rc = run((char *)buf, (uint32_t)total, collect_output);
  /* LastErrorSymbol points into the loader image: copy it before unmapping. */
  char error[256];
  error[0] = '\0';
  if (rc != 0 && last_err != NULL) {
    const char *message = last_err();
    if (message != NULL && message[0] != '\0')
      snprintf(error, sizeof(error), "%s", message);
  }
  c2_module_free(mod);
  free(buf);

  char *copy;
  if (g_output != NULL) {
    copy = (char *)malloc(g_output_len + 1);
    if (copy != NULL) {
      memcpy(copy, g_output, g_output_len);
      copy[g_output_len] = '\0';
    }
    free(g_output);
    g_output = NULL;
    g_output_cap = 0;
  } else {
    copy = c2_strdup("");
  }

  if (rc != 0) {
    free(copy);
    char msg[160];
    snprintf(msg, sizeof(msg), "BOF loader rc=%d: %s", rc,
             error[0] != '\0' ? error : "no error text");
    g_output_len = 0;
    return bof_fail(C2_ERR_PROTO, out, out_len, msg);
  }
  if (copy == NULL) {
    g_output_len = 0;
    return C2_ERR_NOMEM;
  }
  if (g_output_overflow) {
    free(copy);
    g_output_len = 0;
    return bof_fail(C2_ERR_OVERFLOW, out, out_len, "BOF output limit exceeded");
  }
  if (out_len != NULL)
    *out_len = g_output_len;
  g_output_len = 0;
  *out = copy;
  return C2_OK;
}

c2_status c2_bof_run(const uint8_t *loader_dll, size_t loader_len,
                     const uint8_t *bof, size_t bof_len,
                     const char *export_name, const uint8_t *args,
                     size_t args_len, const c2_bof_host *host, char **out) {
  return c2_bof_run_len(loader_dll, loader_len, bof, bof_len, export_name, args,
                        args_len, host, out, NULL);
}
