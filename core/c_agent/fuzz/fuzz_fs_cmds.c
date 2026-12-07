#include "fs_cmds.h"
#include "platform.h"

#include "cbor.h"

#include "fuzz_common.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/*
 * The native `!ls_dir` / `!stat` encoders build CBOR from attacker-influenced
 * names, modes and timestamps. Fuzz builds replace the filesystem so the
 * encoder sees arbitrary stat results and directory names, which is where the
 * permission-string, size and date formatting bugs live. The property is
 * memory safety plus the encoder's own contract: the output must be one
 * well-formed CBOR item with no trailing bytes.
 */

static c2_fs_stat g_stat;
static const uint8_t *g_name_data;
static size_t g_name_len;

c2_status c2_fs_stat_path(const char *path, c2_fs_stat *out) {
  (void)path;
  if (out == NULL)
    return C2_ERR_ARG;
  *out = g_stat;
  return C2_OK;
}

static unsigned long long take_u64(const uint8_t *data, size_t size,
                                   size_t *off) {
  unsigned long long v = 0;
  for (int i = 0; i < 8 && *off < size; i++)
    v = (v << 8) | data[(*off)++];
  return v;
}

c2_status c2_fs_list_dir(const char *path, c2_dir_cb cb, void *ctx) {
  (void)path;
  if (cb == NULL)
    return C2_ERR_ARG;
  /* The name is arbitrary bytes with no interior NUL, matching a dirent. */
  char *name = (char *)malloc(g_name_len + 1);
  if (name == NULL)
    return C2_ERR_NOMEM;
  for (size_t i = 0; i < g_name_len; i++)
    name[i] = (char)(g_name_data[i] | 1u); /* never NUL inside the name */
  name[g_name_len] = '\0';
  int rc = cb(ctx, name, &g_stat);
  free(name);
  return rc == 0 ? C2_OK : C2_OK;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  size_t off = 0;

  memset(&g_stat, 0, sizeof(g_stat));
  g_stat.size = take_u64(data, size, &off);
  g_stat.mtime = (int64_t)take_u64(data, size, &off);
  /* Full 32-bit mode, including every C2_S_IF* and setuid/setgid/sticky bit. */
  uint32_t mode = 0;
  for (int i = 0; i < 4 && off < size; i++)
    mode = (mode << 8) | data[off++];
  g_stat.mode = mode;
  g_stat.is_dir = (int)(off < size ? (data[off++] & 1u) : 1u);
  g_stat.is_symlink = (int)(off < size ? (data[off++] & 1u) : 0u);
  g_stat.is_regular = !g_stat.is_dir;

  g_name_data = data + (off < size ? off : size);
  g_name_len = size - (off < size ? off : size);
  if (g_name_len > 255)
    g_name_len = 255;

  uint8_t *buf = NULL;
  size_t len = 0;
  c2_status st = c2_fs_ls_dir_cbor("/fuzz", &buf, &len);
  if (st == C2_OK && buf != NULL) {
    /* One CBOR item, no trailing bytes, fully valid. */
    CborParser parser;
    CborValue root;
    if (cbor_parser_init(buf, len, 0, &parser, &root) != CborNoError)
      c2_fuzz_fail("ls_dir produced unparseable CBOR");
    if (!cbor_value_is_array(&root))
      c2_fuzz_fail("ls_dir did not produce an array");
    if (cbor_value_validate_basic(&root) != CborNoError)
      c2_fuzz_fail("ls_dir produced invalid CBOR");
    if (cbor_value_advance(&root) != CborNoError ||
        cbor_value_get_next_byte(&root) != buf + len)
      c2_fuzz_fail("ls_dir left trailing bytes");
    free(buf);
  }

  /* The single-entry stat encoder runs the same formatters. */
  buf = NULL;
  len = 0;
  st = c2_fs_stat_cbor("/fuzz/file", &buf, &len);
  if (st == C2_OK && buf != NULL) {
    CborParser parser;
    CborValue root;
    if (cbor_parser_init(buf, len, 0, &parser, &root) != CborNoError)
      c2_fuzz_fail("stat produced unparseable CBOR");
    if (!cbor_value_is_map(&root))
      c2_fuzz_fail("stat did not produce a map");
    if (cbor_value_validate_basic(&root) != CborNoError)
      c2_fuzz_fail("stat produced invalid CBOR");
    if (cbor_value_advance(&root) != CborNoError ||
        cbor_value_get_next_byte(&root) != buf + len)
      c2_fuzz_fail("stat left trailing bytes");
    free(buf);
  }

  return 0;
}
