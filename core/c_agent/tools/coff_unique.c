/*
 * coff_unique.c — give every file-scope COFF static symbol a unique name.
 *
 * Crystal Palace merges all COFF objects for a PICO into one symbol namespace,
 * so two translation units with the same static identifier (for example
 * sha256.c and sha512.c both defining a static K table) overwrite each other's
 * relocation target. clang's -funique-internal-linkage-names covers functions
 * but not static data. This host helper prefixes every local non-section symbol
 * with a per-object prefix and appends the name to the COFF string table; the
 * symbol index and relocations stay untouched.
 */
#include "coff_unique.h"

#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define COFF_HEADER_SIZE 20u
#define COFF_SYMBOL_SIZE 18u
#define COFF_STATIC 3u

static int16_t rd16s(const unsigned char *p) {
  return (int16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t rd32(const unsigned char *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
         ((uint32_t)p[3] << 24);
}

static void wr32(unsigned char *p, uint32_t v) {
  p[0] = (unsigned char)(v & 0xffu);
  p[1] = (unsigned char)((v >> 8) & 0xffu);
  p[2] = (unsigned char)((v >> 16) & 0xffu);
  p[3] = (unsigned char)((v >> 24) & 0xffu);
}

static int symbol_name(const unsigned char *image, size_t symtab_end,
                       uint32_t strtab_size, const unsigned char *sym,
                       char shortbuf[9], const char **name_out,
                       size_t *name_len) {
  if (rd32(sym) != 0) {
    size_t n = 0;
    while (n < 8 && sym[n] != 0) {
      shortbuf[n] = (char)sym[n];
      n++;
    }
    shortbuf[n] = '\0';
    *name_out = shortbuf;
    *name_len = n;
    return 1;
  }

  uint32_t off = rd32(sym + 4);
  if (off < 4 || (size_t)off >= (size_t)strtab_size)
    return 0;
  const unsigned char *p = image + symtab_end + (size_t)off;
  size_t avail = (size_t)strtab_size - (size_t)off;
  const unsigned char *nul = (const unsigned char *)memchr(p, 0, avail);
  if (nul == NULL)
    return 0;
  *name_out = (const char *)p;
  *name_len = (size_t)(nul - p);
  return 1;
}

int coff_unique_rewrite(const unsigned char *image, size_t image_len,
                        const char *prefix, unsigned char **out,
                        size_t *out_len) {
  if (image == NULL || prefix == NULL || out == NULL || out_len == NULL)
    return -1;
  *out = NULL;
  *out_len = 0;
  if (image_len < COFF_HEADER_SIZE)
    return -1;

  uint32_t symtab_off = rd32(image + 8);
  uint32_t nsyms = rd32(image + 12);
  if (nsyms == 0) {
    unsigned char *copy = (unsigned char *)malloc(image_len);
    if (copy == NULL)
      return -1;
    memcpy(copy, image, image_len);
    *out = copy;
    *out_len = image_len;
    return 0;
  }

  if (symtab_off < COFF_HEADER_SIZE || (size_t)symtab_off > image_len)
    return -1;
  size_t symtab_pos = (size_t)symtab_off;
  if ((size_t)nsyms > (image_len - symtab_pos) / COFF_SYMBOL_SIZE)
    return -1;
  size_t symtab_end = symtab_pos + (size_t)nsyms * COFF_SYMBOL_SIZE;
  if (image_len - symtab_end < 4)
    return -1;
  uint32_t strtab_size = rd32(image + symtab_end);
  if (strtab_size < 4 || (size_t)strtab_size > image_len - symtab_end)
    return -1;

  unsigned char *result = (unsigned char *)malloc(symtab_end);
  if (result == NULL)
    return -1;
  memcpy(result, image, symtab_end);

  unsigned char *strings = (unsigned char *)malloc(strtab_size);
  if (strings == NULL) {
    free(result);
    return -1;
  }
  memcpy(strings, image + symtab_end, strtab_size);
  size_t strings_len = strtab_size;
  size_t strings_cap = strtab_size;

  size_t prefix_len = strlen(prefix);
  for (uint32_t i = 0; i < nsyms;) {
    const unsigned char *old_sym =
        image + symtab_pos + (size_t)i * COFF_SYMBOL_SIZE;
    unsigned char *new_sym = result + symtab_pos + (size_t)i * COFF_SYMBOL_SIZE;
    unsigned char scl = old_sym[16];
    unsigned char naux = old_sym[17];
    if ((uint64_t)i + 1u + naux > (uint64_t)nsyms) {
      free(strings);
      free(result);
      return -1;
    }

    char shortbuf[9];
    const char *name = NULL;
    size_t name_len = 0;
    if (!symbol_name(image, symtab_end, strtab_size, old_sym, shortbuf, &name,
                     &name_len)) {
      free(strings);
      free(result);
      return -1;
    }

    uint32_t value = rd32(old_sym + 8);
    int16_t secnum = rd16s(old_sym + 12);
    /* Skip undefined, absolute, and debug symbols (secnum <= 0) as well as
     * section definition records (aux_count > 0 && value == 0). */
    int skip = (name_len == 0 || secnum <= 0 || (naux > 0 && value == 0));
    if (scl == COFF_STATIC && !skip) {
      if (name_len > SIZE_MAX - 2 || prefix_len > SIZE_MAX - name_len - 2) {
        free(strings);
        free(result);
        return -1;
      }
      size_t need = prefix_len + 1 + name_len + 1;
      if (need > SIZE_MAX - strings_len) {
        free(strings);
        free(result);
        return -1;
      }
      size_t new_len = strings_len + need;
      if (new_len > UINT32_MAX) {
        free(strings);
        free(result);
        return -1;
      }
      if (new_len > strings_cap) {
        size_t cap = strings_cap;
        while (cap < new_len) {
          if (cap > SIZE_MAX / 2) {
            cap = new_len;
            break;
          }
          cap *= 2;
        }
        unsigned char *grown = (unsigned char *)realloc(strings, cap);
        if (grown == NULL) {
          free(strings);
          free(result);
          return -1;
        }
        strings = grown;
        strings_cap = cap;
      }
      size_t off = strings_len;
      memcpy(strings + off, prefix, prefix_len);
      strings[off + prefix_len] = '_';
      memcpy(strings + off + prefix_len + 1, name, name_len);
      strings[off + prefix_len + 1 + name_len] = '\0';
      strings_len = new_len;

      new_sym[0] = new_sym[1] = new_sym[2] = new_sym[3] = 0;
      wr32(new_sym + 4, (uint32_t)off);
    }
    i += 1u + naux;
  }

  wr32(strings, (uint32_t)strings_len);
  if (strings_len > SIZE_MAX - symtab_end) {
    free(strings);
    free(result);
    return -1;
  }
  size_t final_len = symtab_end + strings_len;
  unsigned char *final = (unsigned char *)malloc(final_len);
  if (final == NULL) {
    free(strings);
    free(result);
    return -1;
  }
  memcpy(final, result, symtab_end);
  memcpy(final + symtab_end, strings, strings_len);
  free(strings);
  free(result);
  *out = final;
  *out_len = final_len;
  return 0;
}

#ifndef COFF_UNIQUE_NO_MAIN
static int read_file(const char *path, unsigned char **out, size_t *out_len) {
  FILE *f = fopen(path, "rb");
  if (f == NULL)
    return -1;
  if (fseek(f, 0, SEEK_END) != 0) {
    fclose(f);
    return -1;
  }
  long n = ftell(f);
  if (n < 0 || fseek(f, 0, SEEK_SET) != 0) {
    fclose(f);
    return -1;
  }
  size_t len = (size_t)n;
  unsigned char *buf = (unsigned char *)malloc(len == 0 ? 1 : len);
  if (buf == NULL) {
    fclose(f);
    return -1;
  }
  if (len > 0 && fread(buf, 1, len, f) != len) {
    free(buf);
    fclose(f);
    return -1;
  }
  fclose(f);
  *out = buf;
  *out_len = len;
  return 0;
}

static int write_file(const char *path, const unsigned char *data, size_t len) {
  FILE *f = fopen(path, "wb");
  if (f == NULL)
    return -1;
  if (len > 0 && fwrite(data, 1, len, f) != len) {
    fclose(f);
    return -1;
  }
  return fclose(f) == 0 ? 0 : -1;
}

int main(int argc, char **argv) {
  if (argc != 4) {
    fprintf(stderr, "usage: %s <input.o> <output.o> <symbol-prefix>\n",
            argv[0]);
    return 2;
  }
  unsigned char *image = NULL;
  size_t image_len = 0;
  if (read_file(argv[1], &image, &image_len) != 0) {
    fprintf(stderr, "%s: cannot read COFF file\n", argv[1]);
    return 1;
  }
  unsigned char *out = NULL;
  size_t out_len = 0;
  if (coff_unique_rewrite(image, image_len, argv[3], &out, &out_len) != 0) {
    fprintf(stderr, "%s: invalid COFF object\n", argv[1]);
    free(image);
    return 1;
  }
  free(image);
  if (write_file(argv[2], out, out_len) != 0) {
    fprintf(stderr, "%s: cannot write output\n", argv[2]);
    free(out);
    return 1;
  }
  free(out);
  return 0;
}
#endif
