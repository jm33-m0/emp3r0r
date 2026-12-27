/*
 * cat.c — read a file as a BOF.
 *
 * The rendering matches util.DumpFile: text is printed up to the truncation
 * limit, anything else becomes a hex dump. Memfs keys are read through the
 * agent bridge on both Linux and Windows.
 */

#include "fs_bof.h"

#define CAT_TRUNCATE_LIMIT 4096
#define CAT_TEXT_CHECK 512
#define CAT_HEX_LINE 16

/* Byte classification matching Go's unicode.IsPrint/IsSpace on rune(b), so the
 * C agent and the Go agent agree on what is text. */
static int byte_is_nonprint(unsigned char b) {
  if (b <= 8 || (b >= 14 && b <= 31))
    return 1;
  if (b == 127 || (b >= 128 && b <= 132) || (b >= 134 && b <= 159) || b == 173)
    return 1;
  return 0;
}

static int looks_text(const unsigned char *data, size_t len) {
  size_t limit = len < CAT_TEXT_CHECK ? len : CAT_TEXT_CHECK;
  if (limit == 0)
    return 1;
  if (data == NULL)
    return 0;
  size_t non_print = 0;
  for (size_t i = 0; i < limit; i++) {
    if (byte_is_nonprint(data[i]))
      non_print++;
  }
  return non_print * 10 <= limit;
}

static void dump_hex(const unsigned char *data, size_t len) {
  if (data == NULL)
    return;
  char line[128];
  for (size_t off = 0; off < len; off += CAT_HEX_LINE) {
    if (off >= CAT_TRUNCATE_LIMIT) {
      fs_out("Output truncated.\n", 18);
      break;
    }
    size_t n = len - off;
    if (n > CAT_HEX_LINE)
      n = CAT_HEX_LINE;
    size_t pos = 0;
    int wrote = snprintf(line, sizeof(line), "%08zx: ", off);
    if (wrote < 0 || (size_t)wrote >= sizeof(line))
      continue;
    pos = (size_t)wrote;
    for (size_t i = 0; i < CAT_HEX_LINE && pos < sizeof(line) - 4; i++) {
      if (i < n) {
        wrote =
            snprintf(line + pos, sizeof(line) - pos, "%02x ", data[off + i]);
      } else {
        wrote = snprintf(line + pos, sizeof(line) - pos, "   ");
      }
      if (wrote < 0 || pos + (size_t)wrote >= sizeof(line) - 2)
        break;
      pos += (size_t)wrote;
      if (i == 7)
        line[pos++] = ' ';
    }
    if (pos + 1 + n + 1 > sizeof(line))
      continue;
    line[pos++] = ' ';
    for (size_t i = 0; i < n; i++) {
      unsigned char c = data[off + i];
      line[pos++] = (c >= 32 && c <= 126) ? (char)c : '.';
    }
    line[pos++] = '\n';
    fs_out(line, pos);
  }
}

void go(char *args, int len) {
  fs_datap parser;
  fs_data_parse(&parser, args, len);
  int path_len = 0;
  char *path = fs_data_extract(&parser, &path_len);
  if (path == NULL || path_len == 0) {
    fs_error("cat: missing path\n");
    return;
  }
  char name[FS_PATH_MAX];
  if (path_len >= (int)sizeof(name)) {
    fs_error("cat: path too long\n");
    return;
  }
  memcpy(name, path, (size_t)path_len);
  name[path_len] = '\0';

  unsigned char *data = NULL;
  size_t size = 0;
  if (fs_read_file(name, &data, &size) != 0 || data == NULL) {
    if (data != NULL)
      fs_release_file(name, data);
    fs_error("read failed\n");
    return;
  }

  if (looks_text(data, size)) {
    size_t n = size > CAT_TRUNCATE_LIMIT ? CAT_TRUNCATE_LIMIT : size;
    fs_out(data, n);
    if (size > CAT_TRUNCATE_LIMIT)
      fs_out("\n(Output truncated)", 19);
  } else {
    dump_hex(data, size);
  }
  fs_release_file(name, data);
}
