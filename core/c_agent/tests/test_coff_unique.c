/*
 * Semantic unit tests for tools/coff_unique.c.
 *
 * Verifies local static symbol renaming (including dot-prefixed compiler
 * labels/constants and offset-0 static variables), preservation of section
 * definition symbols (including custom non-dot section names), preservation of
 * undefined/absolute/debug and external symbols, and rejection of malformed
 * COFF inputs.
 */

#include "coff_unique.h"
#include "test.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define COFF_HDR_SZ 20u
#define COFF_SYM_SZ 18u
#define COFF_SCL_EXTERNAL 2u
#define COFF_SCL_STATIC 3u

typedef struct {
  unsigned char *syms;
  size_t nsyms;
  size_t sym_cap;
  unsigned char *strs;
  size_t str_len;
  size_t str_cap;
} coff_builder;

static void wr16(unsigned char *p, uint16_t v) {
  p[0] = (unsigned char)(v & 0xffu);
  p[1] = (unsigned char)((v >> 8) & 0xffu);
}

static void wr32(unsigned char *p, uint32_t v) {
  p[0] = (unsigned char)(v & 0xffu);
  p[1] = (unsigned char)((v >> 8) & 0xffu);
  p[2] = (unsigned char)((v >> 16) & 0xffu);
  p[3] = (unsigned char)((v >> 24) & 0xffu);
}

static uint32_t rd32(const unsigned char *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
         ((uint32_t)p[3] << 24);
}

static void cb_init(coff_builder *b) {
  memset(b, 0, sizeof(*b));
  b->str_cap = 64;
  b->strs = (unsigned char *)calloc(1, b->str_cap);
  b->str_len = 4;
}

static void cb_free(coff_builder *b) {
  free(b->syms);
  free(b->strs);
}

static uint32_t cb_add_str(coff_builder *b, const char *s) {
  size_t n = strlen(s) + 1;
  while (b->str_len + n > b->str_cap) {
    b->str_cap *= 2;
    b->strs = (unsigned char *)realloc(b->strs, b->str_cap);
  }
  uint32_t off = (uint32_t)b->str_len;
  memcpy(b->strs + off, s, n);
  b->str_len += n;
  return off;
}

static void cb_add_sym(coff_builder *b, const char *name, uint32_t value,
                       int16_t secnum, uint8_t scl, uint8_t naux) {
  if (b->nsyms + 1 > b->sym_cap) {
    b->sym_cap = b->sym_cap ? b->sym_cap * 2 : 16;
    b->syms = (unsigned char *)realloc(b->syms, b->sym_cap * COFF_SYM_SZ);
  }
  unsigned char *sym = b->syms + b->nsyms * COFF_SYM_SZ;
  memset(sym, 0, COFF_SYM_SZ);
  size_t len = strlen(name);
  if (len <= 8) {
    memcpy(sym, name, len);
  } else {
    wr32(sym, 0);
    wr32(sym + 4, cb_add_str(b, name));
  }
  wr32(sym + 8, value);
  wr16(sym + 12, (uint16_t)secnum);
  wr16(sym + 14, 0);
  sym[16] = scl;
  sym[17] = naux;
  b->nsyms++;
}

static void cb_add_aux(coff_builder *b, const unsigned char aux[COFF_SYM_SZ]) {
  if (b->nsyms + 1 > b->sym_cap) {
    b->sym_cap = b->sym_cap ? b->sym_cap * 2 : 16;
    b->syms = (unsigned char *)realloc(b->syms, b->sym_cap * COFF_SYM_SZ);
  }
  memcpy(b->syms + b->nsyms * COFF_SYM_SZ, aux, COFF_SYM_SZ);
  b->nsyms++;
}

static unsigned char *cb_finish(coff_builder *b, size_t *len_out) {
  size_t total = COFF_HDR_SZ + b->nsyms * COFF_SYM_SZ + b->str_len;
  unsigned char *img = (unsigned char *)calloc(1, total);
  wr16(img, 0x8664u); /* AMD64 */
  wr32(img + 8, COFF_HDR_SZ);
  wr32(img + 12, (uint32_t)b->nsyms);
  if (b->nsyms > 0)
    memcpy(img + COFF_HDR_SZ, b->syms, b->nsyms * COFF_SYM_SZ);
  wr32(b->strs, (uint32_t)b->str_len);
  memcpy(img + COFF_HDR_SZ + b->nsyms * COFF_SYM_SZ, b->strs, b->str_len);
  *len_out = total;
  return img;
}

static int read_sym_name(const unsigned char *img, size_t img_len, uint32_t idx,
                         char *buf, size_t cap) {
  uint32_t symtab_off = rd32(img + 8);
  uint32_t nsyms = rd32(img + 12);
  if (idx >= nsyms)
    return 0;
  size_t symtab_end = (size_t)symtab_off + (size_t)nsyms * COFF_SYM_SZ;
  uint32_t strtab_size = rd32(img + symtab_end);
  if (symtab_end + strtab_size > img_len)
    return 0;
  const unsigned char *sym = img + symtab_off + (size_t)idx * COFF_SYM_SZ;
  if (rd32(sym) != 0) {
    size_t n = 0;
    while (n < 8 && sym[n] != 0)
      n++;
    if (n + 1 > cap)
      return 0;
    memcpy(buf, sym, n);
    buf[n] = '\0';
    return 1;
  }
  uint32_t off = rd32(sym + 4);
  if (off < 4 || off >= strtab_size)
    return 0;
  const char *s = (const char *)(img + symtab_end + off);
  size_t n = strlen(s);
  if (n + 1 > cap)
    return 0;
  memcpy(buf, s, n + 1);
  return 1;
}

static void test_renames_and_preserves_symbols(void) {
  coff_builder b;
  cb_init(&b);

  /* 0: short local static variable at offset 0 (naux=0 -> MUST rename) */
  cb_add_sym(&b, "K", 0, 1, COFF_SCL_STATIC, 0);
  /* 1: long local static variable (MUST rename) */
  cb_add_sym(&b, "very_long_static_table", 32, 1, COFF_SCL_STATIC, 0);
  /* 2: dot-prefixed short compiler constant (naux=0 -> MUST rename) */
  cb_add_sym(&b, ".LC0", 0, 2, COFF_SCL_STATIC, 0);
  /* 3: dot-prefixed long local symbol (naux=0 -> MUST rename) */
  cb_add_sym(&b, ".L.str.1234", 16, 2, COFF_SCL_STATIC, 0);
  /* 4: dot-prefixed refptr symbol (naux=0 -> MUST rename) */
  cb_add_sym(&b, ".refptr.foo", 24, 2, COFF_SCL_STATIC, 0);
  /* 5+6: standard section definition symbol (.text, naux=1, val=0 -> SKIP) */
  cb_add_sym(&b, ".text", 0, 1, COFF_SCL_STATIC, 1);
  unsigned char aux_text[COFF_SYM_SZ];
  memset(aux_text, 0xaa, sizeof(aux_text));
  cb_add_aux(&b, aux_text);
  /* 7+8: custom non-dot section symbol (mysec, naux=1, val=0 -> SKIP) */
  cb_add_sym(&b, "mysec", 0, 3, COFF_SCL_STATIC, 1);
  unsigned char aux_custom[COFF_SYM_SZ];
  memset(aux_custom, 0x55, sizeof(aux_custom));
  cb_add_aux(&b, aux_custom);
  /* 9: absolute @feat.00 (secnum=-1 -> SKIP) */
  cb_add_sym(&b, "@feat.00", 1, -1, COFF_SCL_STATIC, 0);
  /* 10: arbitrary absolute symbol (secnum=-1 -> SKIP) */
  cb_add_sym(&b, "ABS_MARK", 0x100, -1, COFF_SCL_STATIC, 0);
  /* 11: debug symbol (secnum=-2 -> SKIP) */
  cb_add_sym(&b, "dbg_sym", 0, -2, COFF_SCL_STATIC, 0);
  /* 12: undefined static symbol (secnum=0 -> SKIP) */
  cb_add_sym(&b, "undef_s", 0, 0, COFF_SCL_STATIC, 0);
  /* 13: external global symbol (scl=2 -> SKIP) */
  cb_add_sym(&b, "global_fn", 0, 1, COFF_SCL_EXTERNAL, 0);

  size_t img_len = 0;
  unsigned char *img = cb_finish(&b, &img_len);
  cb_free(&b);

  unsigned char *out = NULL;
  size_t out_len = 0;
  CHECK_EQ_LONG(coff_unique_rewrite(img, img_len, "u42", &out, &out_len), 0);
  CHECK(out != NULL);
  CHECK(out_len > img_len);

  char name[128];
  CHECK(read_sym_name(out, out_len, 0, name, sizeof(name)));
  CHECK(strcmp(name, "u42_K") == 0);
  CHECK(read_sym_name(out, out_len, 1, name, sizeof(name)));
  CHECK(strcmp(name, "u42_very_long_static_table") == 0);
  CHECK(read_sym_name(out, out_len, 2, name, sizeof(name)));
  CHECK(strcmp(name, "u42_.LC0") == 0);
  CHECK(read_sym_name(out, out_len, 3, name, sizeof(name)));
  CHECK(strcmp(name, "u42_.L.str.1234") == 0);
  CHECK(read_sym_name(out, out_len, 4, name, sizeof(name)));
  CHECK(strcmp(name, "u42_.refptr.foo") == 0);

  CHECK(read_sym_name(out, out_len, 5, name, sizeof(name)));
  CHECK(strcmp(name, ".text") == 0);
  CHECK_BYTES(out + COFF_HDR_SZ + 6 * COFF_SYM_SZ, aux_text, COFF_SYM_SZ);

  CHECK(read_sym_name(out, out_len, 7, name, sizeof(name)));
  CHECK(strcmp(name, "mysec") == 0);
  CHECK_BYTES(out + COFF_HDR_SZ + 8 * COFF_SYM_SZ, aux_custom, COFF_SYM_SZ);

  CHECK(read_sym_name(out, out_len, 9, name, sizeof(name)));
  CHECK(strcmp(name, "@feat.00") == 0);
  CHECK(read_sym_name(out, out_len, 10, name, sizeof(name)));
  CHECK(strcmp(name, "ABS_MARK") == 0);
  CHECK(read_sym_name(out, out_len, 11, name, sizeof(name)));
  CHECK(strcmp(name, "dbg_sym") == 0);
  CHECK(read_sym_name(out, out_len, 12, name, sizeof(name)));
  CHECK(strcmp(name, "undef_s") == 0);
  CHECK(read_sym_name(out, out_len, 13, name, sizeof(name)));
  CHECK(strcmp(name, "global_fn") == 0);

  /* String table header must match the actual remaining byte count. */
  size_t symtab_end = COFF_HDR_SZ + 14 * COFF_SYM_SZ;
  CHECK_EQ_LONG(rd32(out + symtab_end), (long)(out_len - symtab_end));

  free(out);
  free(img);
}

static void test_empty_and_malformed_inputs(void) {
  unsigned char empty_hdr[COFF_HDR_SZ];
  memset(empty_hdr, 0, sizeof(empty_hdr));
  unsigned char *out = NULL;
  size_t out_len = 0;

  CHECK_EQ_LONG(
      coff_unique_rewrite(empty_hdr, sizeof(empty_hdr), "p", &out, &out_len),
      0);
  CHECK_EQ_LONG(out_len, COFF_HDR_SZ);
  CHECK_BYTES(out, empty_hdr, COFF_HDR_SZ);
  free(out);

  /* Truncated header */
  CHECK_EQ_LONG(coff_unique_rewrite(empty_hdr, 10, "p", &out, &out_len), -1);
  CHECK(out == NULL);

  /* Auxiliary symbol count overflowing nsyms */
  coff_builder b;
  cb_init(&b);
  cb_add_sym(&b, ".text", 0, 1, COFF_SCL_STATIC, 2);
  size_t len = 0;
  unsigned char *bad = cb_finish(&b, &len);
  cb_free(&b);
  CHECK_EQ_LONG(coff_unique_rewrite(bad, len, "p", &out, &out_len), -1);
  free(bad);

  /* Unterminated string table entry */
  cb_init(&b);
  cb_add_sym(&b, "long_unterminated_name", 0, 1, COFF_SCL_STATIC, 0);
  bad = cb_finish(&b, &len);
  cb_free(&b);
  bad[len - 1] = 'X';
  CHECK_EQ_LONG(coff_unique_rewrite(bad, len, "p", &out, &out_len), -1);
  free(bad);
}

int main(void) {
  test_renames_and_preserves_symbols();
  test_empty_and_malformed_inputs();
  TEST_DONE();
}
