/*
 * Semantic unit tests for Crystal-Kit's pico_container.c.
 *
 * Verifies container parsing, directive application (copy, pointer patches,
 * code/data delta patches, library/symbol imports, function pointer patches,
 * exports), import failure and ordering checks, and lookalike heuristic
 * rejection of raw x86-64 prologue bytes.
 */

#include "pico_container.h"
#include "test.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define INST_COMPLETE 0
#define INST_PATCH 1
#define INST_COPY 2
#define INST_LL 3
#define INST_GPA 4
#define INST_PATCH_DIFF 5
#define INST_PATCH_FUNC 6
#define INST_EXPORT 7

#define PATCH_TEXT_TEXT 0
#define PATCH_TEXT_BASE 1
#define PATCH_BASE_TEXT 2
#define PATCH_BASE_BASE 3

#define CTX_CODE 5
#define CTX_DATA 6

typedef struct {
  uint8_t *buf;
  size_t len;
  size_t cap;
} pbuf;

static void pbuf_reserve(pbuf *b, size_t extra) {
  if (b->len + extra <= b->cap)
    return;
  size_t cap = b->cap ? b->cap : 128;
  while (cap < b->len + extra)
    cap *= 2;
  b->buf = (uint8_t *)realloc(b->buf, cap);
  b->cap = cap;
}

static void pbuf_u8(pbuf *b, uint8_t v) {
  pbuf_reserve(b, 1);
  b->buf[b->len++] = v;
}

static void pbuf_u16(pbuf *b, uint16_t v) {
  pbuf_reserve(b, 2);
  b->buf[b->len++] = (uint8_t)(v & 0xffu);
  b->buf[b->len++] = (uint8_t)((v >> 8) & 0xffu);
}

static void pbuf_i32(pbuf *b, int32_t v) {
  uint32_t u = (uint32_t)v;
  pbuf_reserve(b, 4);
  b->buf[b->len++] = (uint8_t)(u & 0xffu);
  b->buf[b->len++] = (uint8_t)((u >> 8) & 0xffu);
  b->buf[b->len++] = (uint8_t)((u >> 16) & 0xffu);
  b->buf[b->len++] = (uint8_t)((u >> 24) & 0xffu);
}

static void pbuf_bytes(pbuf *b, const void *src, size_t n) {
  pbuf_reserve(b, n);
  memcpy(b->buf + b->len, src, n);
  b->len += n;
}

static void pbuf_header(pbuf *b, int32_t code_len, int32_t data_len,
                        int32_t entry) {
  pbuf_i32(b, code_len);
  pbuf_i32(b, data_len);
  pbuf_i32(b, 0); /* patched when resource section begins */
  pbuf_i32(b, entry);
}

static void pbuf_set_rsrc_offset(pbuf *b) {
  uint32_t off = (uint32_t)b->len;
  b->buf[8] = (uint8_t)(off & 0xffu);
  b->buf[9] = (uint8_t)((off >> 8) & 0xffu);
  b->buf[10] = (uint8_t)((off >> 16) & 0xffu);
  b->buf[11] = (uint8_t)((off >> 24) & 0xffu);
}

static void pbuf_copy(pbuf *b, uint8_t ctx, int32_t src_off, int32_t dst_off,
                      int32_t total) {
  pbuf_u8(b, INST_COPY);
  pbuf_u8(b, ctx);
  pbuf_u16(b, 16);
  pbuf_i32(b, src_off);
  pbuf_i32(b, dst_off);
  pbuf_i32(b, total);
}

static void pbuf_patch(pbuf *b, uint8_t option, int32_t off) {
  pbuf_u8(b, INST_PATCH);
  pbuf_u8(b, option);
  pbuf_u16(b, 8);
  pbuf_i32(b, off);
}

static void pbuf_patch_diff(pbuf *b, int32_t off) {
  pbuf_u8(b, INST_PATCH_DIFF);
  pbuf_u8(b, 0);
  pbuf_u16(b, 8);
  pbuf_i32(b, off);
}

static void pbuf_patch_func(pbuf *b, uint8_t option, int32_t off) {
  pbuf_u8(b, INST_PATCH_FUNC);
  pbuf_u8(b, option);
  pbuf_u16(b, 8);
  pbuf_i32(b, off);
}

static void pbuf_str_inst(pbuf *b, uint8_t type, const char *s) {
  size_t n = strlen(s) + 1;
  pbuf_u8(b, type);
  pbuf_u8(b, 0);
  pbuf_u16(b, (uint16_t)(4 + n));
  pbuf_bytes(b, s, n);
}

static void pbuf_export(pbuf *b, uint32_t tag, int32_t off) {
  pbuf_u8(b, INST_EXPORT);
  pbuf_u8(b, 0);
  pbuf_u16(b, 12);
  pbuf_i32(b, (int32_t)tag);
  pbuf_i32(b, off);
}

static void pbuf_complete(pbuf *b) {
  pbuf_u8(b, INST_COMPLETE);
  pbuf_u8(b, 0);
  pbuf_u16(b, 4);
}

typedef struct {
  int ll_calls;
  int gpa_calls;
  int fail_ll;
  int fail_gpa;
  char last_lib[64];
  char last_sym[64];
  uintptr_t last_mod;
} mock_imports;

static uintptr_t mock_ll(const char *name, void *ctx) {
  mock_imports *m = (mock_imports *)ctx;
  m->ll_calls++;
  strncpy(m->last_lib, name, sizeof(m->last_lib) - 1);
  m->last_lib[sizeof(m->last_lib) - 1] = '\0';
  return m->fail_ll ? 0 : (uintptr_t)0x10000u + (uintptr_t)m->ll_calls;
}

static uintptr_t mock_gpa(uintptr_t mod, const char *name, void *ctx) {
  mock_imports *m = (mock_imports *)ctx;
  m->gpa_calls++;
  m->last_mod = mod;
  strncpy(m->last_sym, name, sizeof(m->last_sym) - 1);
  m->last_sym[sizeof(m->last_sym) - 1] = '\0';
  return m->fail_gpa ? 0 : (uintptr_t)0x20000u + mod;
}

static void test_copy_relocations_and_imports(void) {
  /* Build code (32 bytes) and data (48 bytes) with known addends. */
  uint8_t rsrc[80];
  memset(rsrc, 0, sizeof(rsrc));
  uint64_t add_tt = 0x10, add_tb = 0x20, add_bt = 0x30, add_bb = 0x40;
  uint32_t add_diff = 0x100;
  memcpy(rsrc + 0, &add_tt, 8);
  memcpy(rsrc + 8, &add_tb, 8);
  memcpy(rsrc + 16, &add_diff, 4);
  memcpy(rsrc + 32, &add_bt, 8);
  memcpy(rsrc + 40, &add_bb, 8);

  pbuf b = {0};
  pbuf_header(&b, 32, 48, 0);
  pbuf_copy(&b, CTX_CODE, 0, 0, 32);
  pbuf_copy(&b, CTX_DATA, 32, 0, 48);
  pbuf_patch(&b, PATCH_TEXT_TEXT, 0);
  pbuf_patch(&b, PATCH_TEXT_BASE, 8);
  pbuf_patch_diff(&b, 16);
  pbuf_patch(&b, PATCH_BASE_TEXT, 0);
  pbuf_patch(&b, PATCH_BASE_BASE, 8);
  pbuf_str_inst(&b, INST_LL, "kernel32.dll");
  pbuf_str_inst(&b, INST_GPA, "Sleep");
  pbuf_patch_func(&b, 0, 16);
  pbuf_patch_func(&b, 1, 24);
  pbuf_patch_func(&b, 2, 32);
  pbuf_export(&b, 0x12345678u, 0);
  pbuf_export(&b, 0x87654321u, 31);
  pbuf_complete(&b);
  pbuf_set_rsrc_offset(&b);
  pbuf_bytes(&b, rsrc, sizeof(rsrc));

  pico_header hdr;
  CHECK_EQ_LONG(pico_container_parse(b.buf, b.len, &hdr), 1);
  CHECK_EQ_LONG(pico_container_looks_like(b.buf, b.len), 1);
  CHECK_EQ_LONG(hdr.code_length, 32);
  CHECK_EQ_LONG(hdr.data_length, 48);
  CHECK_EQ_LONG(hdr.entry_address, 0);

  /* Place code before data (positive delta). */
  uint8_t arena[128];
  memset(arena, 0, sizeof(arena));
  uint8_t *code = arena;
  uint8_t *data = arena + 64;

  mock_imports m;
  memset(&m, 0, sizeof(m));
  pico_import_ops ops = {mock_ll, mock_gpa, (uintptr_t)0x30000u,
                         (uintptr_t)0x40000u, &m};
  CHECK_EQ_LONG(pico_container_apply(b.buf, b.len, code, 32, data, 48, &ops),
                0);

  uintptr_t got = 0;
  memcpy(&got, code + 0, sizeof(got));
  CHECK(got == (uintptr_t)code + 0x10u);
  memcpy(&got, code + 8, sizeof(got));
  CHECK(got == (uintptr_t)data + 0x20u);
  uint32_t got_diff = 0;
  memcpy(&got_diff, code + 16, sizeof(got_diff));
  CHECK_EQ_LONG(got_diff, 0x100 + 64);

  memcpy(&got, data + 0, sizeof(got));
  CHECK(got == (uintptr_t)code + 0x30u);
  memcpy(&got, data + 8, sizeof(got));
  CHECK(got == (uintptr_t)data + 0x40u);
  memcpy(&got, data + 16, sizeof(got));
  CHECK(got == (uintptr_t)0x30001u);
  memcpy(&got, data + 24, sizeof(got));
  CHECK(got == (uintptr_t)0x30000u);
  memcpy(&got, data + 32, sizeof(got));
  CHECK(got == (uintptr_t)0x40000u);

  CHECK_EQ_LONG(m.ll_calls, 1);
  CHECK_EQ_LONG(m.gpa_calls, 1);
  CHECK(strcmp(m.last_lib, "kernel32.dll") == 0);
  CHECK(strcmp(m.last_sym, "Sleep") == 0);
  CHECK(m.last_mod == (uintptr_t)0x10001u);

  /* Place data before code (negative delta). */
  uint8_t *data2 = arena;
  uint8_t *code2 = arena + 64;
  memset(&m, 0, sizeof(m));
  CHECK_EQ_LONG(pico_container_apply(b.buf, b.len, code2, 32, data2, 48, &ops),
                0);
  memcpy(&got_diff, code2 + 16, sizeof(got_diff));
  CHECK_EQ_LONG(got_diff, 0x100 - 64);

  free(b.buf);
}

static void test_apply_at_uses_remote_bases(void) {
  uint8_t rsrc[80];
  memset(rsrc, 0, sizeof(rsrc));
  uint64_t add_tt = 0x10, add_bt = 0x30, add_bb = 0x40;
  uint32_t add_diff = 0x100;
  memcpy(rsrc + 0, &add_tt, 8);
  memcpy(rsrc + 16, &add_diff, 4);
  memcpy(rsrc + 32, &add_bt, 8);
  memcpy(rsrc + 40, &add_bb, 8);

  pbuf b = {0};
  pbuf_header(&b, 32, 48, 0);
  pbuf_copy(&b, CTX_CODE, 0, 0, 32);
  pbuf_copy(&b, CTX_DATA, 32, 0, 48);
  pbuf_patch(&b, PATCH_TEXT_TEXT, 0);
  pbuf_patch_diff(&b, 16);
  pbuf_patch(&b, PATCH_BASE_TEXT, 0);
  pbuf_patch(&b, PATCH_BASE_BASE, 8);
  pbuf_complete(&b);
  pbuf_set_rsrc_offset(&b);
  pbuf_bytes(&b, rsrc, sizeof(rsrc));
  CHECK_EQ_LONG(pico_container_has_imports(b.buf, b.len), 0);

  uint8_t code[32] = {0};
  uint8_t data[48] = {0};
  const uintptr_t code_base = (uintptr_t)0x10000000u;
  const uintptr_t data_base = (uintptr_t)0x20000000u;
  pico_import_ops ops = {0};
  CHECK_EQ_LONG(pico_container_apply_at(b.buf, b.len, code, sizeof(code), data,
                                        sizeof(data), code_base, data_base,
                                        &ops),
                0);

  uintptr_t got = 0;
  memcpy(&got, code + 0, sizeof(got));
  CHECK(got == code_base + 0x10u);
  uint32_t got_diff = 0;
  memcpy(&got_diff, code + 16, sizeof(got_diff));
  CHECK_EQ_LONG(got_diff, 0x100u + (uint32_t)(data_base - code_base));
  memcpy(&got, data + 0, sizeof(got));
  CHECK(got == code_base + 0x30u);
  memcpy(&got, data + 8, sizeof(got));
  CHECK(got == data_base + 0x40u);
  free(b.buf);
}

static void test_import_ordering_and_failures(void) {
  uint8_t code[16] = {0};
  uint8_t data[16] = {0};
  mock_imports m;
  pico_import_ops ops = {mock_ll, mock_gpa, (uintptr_t)0x30000u,
                         (uintptr_t)0x40000u, &m};

  /* GPA before any LL must fail without calling get_proc. */
  pbuf b = {0};
  pbuf_header(&b, 16, 16, 0);
  pbuf_str_inst(&b, INST_GPA, "Sleep");
  pbuf_complete(&b);
  pbuf_set_rsrc_offset(&b);
  memset(&m, 0, sizeof(m));
  CHECK_EQ_LONG(pico_container_apply(b.buf, b.len, code, sizeof(code), data,
                                     sizeof(data), &ops),
                -1);
  CHECK_EQ_LONG(m.gpa_calls, 0);
  free(b.buf);

  /* LoadLibrary returning 0 must fail without calling get_proc. */
  memset(&b, 0, sizeof(b));
  pbuf_header(&b, 16, 16, 0);
  pbuf_str_inst(&b, INST_LL, "missing.dll");
  pbuf_str_inst(&b, INST_GPA, "Foo");
  pbuf_complete(&b);
  pbuf_set_rsrc_offset(&b);
  CHECK_EQ_LONG(pico_container_has_imports(b.buf, b.len), 1);
  memset(&m, 0, sizeof(m));
  m.fail_ll = 1;
  CHECK_EQ_LONG(pico_container_apply(b.buf, b.len, code, sizeof(code), data,
                                     sizeof(data), &ops),
                -1);
  CHECK_EQ_LONG(m.ll_calls, 1);
  CHECK_EQ_LONG(m.gpa_calls, 0);
  free(b.buf);

  /* GetProcAddress returning 0 must fail. */
  memset(&b, 0, sizeof(b));
  pbuf_header(&b, 16, 16, 0);
  pbuf_str_inst(&b, INST_LL, "kernel32.dll");
  pbuf_str_inst(&b, INST_GPA, "NoSuchExport");
  pbuf_complete(&b);
  pbuf_set_rsrc_offset(&b);
  memset(&m, 0, sizeof(m));
  m.fail_gpa = 1;
  CHECK_EQ_LONG(pico_container_apply(b.buf, b.len, code, sizeof(code), data,
                                     sizeof(data), &ops),
                -1);
  CHECK_EQ_LONG(m.gpa_calls, 1);
  free(b.buf);

  /* Second LL clears resolved address so PATCH_FUNC(0) before GPA fails. */
  memset(&b, 0, sizeof(b));
  pbuf_header(&b, 16, 16, 0);
  pbuf_str_inst(&b, INST_LL, "kernel32.dll");
  pbuf_str_inst(&b, INST_GPA, "Sleep");
  pbuf_str_inst(&b, INST_LL, "ntdll.dll");
  pbuf_patch_func(&b, 0, 0);
  pbuf_complete(&b);
  pbuf_set_rsrc_offset(&b);
  memset(&m, 0, sizeof(m));
  CHECK_EQ_LONG(pico_container_apply(b.buf, b.len, code, sizeof(code), data,
                                     sizeof(data), &ops),
                -1);
  free(b.buf);
}

static void test_parser_rejects_invalid_values(void) {
  pico_header hdr;
  pbuf b = {0};

  /* Empty library name in LL */
  pbuf_header(&b, 16, 16, 0);
  pbuf_str_inst(&b, INST_LL, "");
  pbuf_complete(&b);
  pbuf_set_rsrc_offset(&b);
  CHECK_EQ_LONG(pico_container_parse(b.buf, b.len, &hdr), 0);
  free(b.buf);

  /* Empty symbol name in GPA */
  memset(&b, 0, sizeof(b));
  pbuf_header(&b, 16, 16, 0);
  pbuf_str_inst(&b, INST_LL, "kernel32.dll");
  pbuf_str_inst(&b, INST_GPA, "");
  pbuf_complete(&b);
  pbuf_set_rsrc_offset(&b);
  CHECK_EQ_LONG(pico_container_parse(b.buf, b.len, &hdr), 0);
  free(b.buf);

  /* Export offset == code_length must be rejected */
  memset(&b, 0, sizeof(b));
  pbuf_header(&b, 16, 16, 0);
  pbuf_export(&b, 0x1u, 16);
  pbuf_complete(&b);
  pbuf_set_rsrc_offset(&b);
  CHECK_EQ_LONG(pico_container_parse(b.buf, b.len, &hdr), 0);
  free(b.buf);

  /* Export offset < 0 must be rejected */
  memset(&b, 0, sizeof(b));
  pbuf_header(&b, 16, 16, 0);
  pbuf_export(&b, 0x1u, -1);
  pbuf_complete(&b);
  pbuf_set_rsrc_offset(&b);
  CHECK_EQ_LONG(pico_container_parse(b.buf, b.len, &hdr), 0);
  free(b.buf);
}

static void test_looks_like_heuristic(void) {
  pico_header hdr;

  /* Common x86-64 prologue: sub rsp, 0x28; mov rax, ...; lea/call with byte 11
   * in 0x00..0x07. Must NOT be mistaken for a PICO container. */
  const uint8_t x64_prologue[] = {
      0x48, 0x83, 0xec, 0x28, /* sub rsp, 0x28 (code_length = 0x28ec8348) */
      0x48, 0x8b, 0x05, 0x10, /* mov rax, ... (positive data_length) */
      0x20, 0x00, 0x00, 0x01, /* rsrc_offset = 0x01000020 */
      0x48, 0x89, 0x5c, 0x24, /* entry_address < code_length */
      0x48, 0x89, 0x74, 0x24, /* mov [rsp+...], rsi */
      0xc3, 0x90, 0x90, 0x90,
  };
  CHECK_EQ_LONG(pico_container_parse(x64_prologue, sizeof(x64_prologue), &hdr),
                0);
  CHECK_EQ_LONG(pico_container_looks_like(x64_prologue, sizeof(x64_prologue)),
                0);

  /* Raw x86-64 code starting with a short jmp rel32 whose first 16 bytes
   * happen to satisfy header bounds, but bytes 16..19 are x64 instructions
   * rather than a valid PICO directive. */
  uint8_t x64_jmp[64];
  memset(x64_jmp, 0x90, sizeof(x64_jmp));
  x64_jmp[0] = 0xe9;
  x64_jmp[1] = 0x10;
  x64_jmp[2] = 0x00;
  x64_jmp[3] = 0x00; /* code_length = 0x000010e9 */
  x64_jmp[4] = 0x00;
  x64_jmp[5] = 0x00;
  x64_jmp[6] = 0x00;
  x64_jmp[7] = 0x00; /* data_length = 0 */
  x64_jmp[8] = 0x20;
  x64_jmp[9] = 0x00;
  x64_jmp[10] = 0x00;
  x64_jmp[11] = 0x00; /* rsrc_offset = 32 <= 64 */
  x64_jmp[12] = 0x00;
  x64_jmp[13] = 0x00;
  x64_jmp[14] = 0x00;
  x64_jmp[15] = 0x00; /* entry_address = 0 */
  x64_jmp[16] = 0x48; /* REX.W prefix (opcode 0x48 > 7) */
  x64_jmp[17] = 0x89;
  x64_jmp[18] = 0x5c;
  x64_jmp[19] = 0x24;
  CHECK_EQ_LONG(pico_container_parse(x64_jmp, sizeof(x64_jmp), &hdr), 0);
  CHECK_EQ_LONG(pico_container_looks_like(x64_jmp, sizeof(x64_jmp)), 0);

  /* Malformed PICO container: valid header + valid first directive (COPY) +
   * rsrc_offset within input size, but missing COMPLETE terminator. Must be
   * recognized by looks_like so the loader refuses it rather than jumping to
   * header bytes. */
  pbuf bad = {0};
  pbuf_header(&bad, 16, 0, 0);
  pbuf_copy(&bad, CTX_CODE, 0, 0, 16);
  pbuf_set_rsrc_offset(&bad);
  uint8_t payload[16] = {0};
  pbuf_bytes(&bad, payload, sizeof(payload));
  CHECK_EQ_LONG(pico_container_parse(bad.buf, bad.len, &hdr), 0);
  CHECK_EQ_LONG(pico_container_looks_like(bad.buf, bad.len), 1);
  free(bad.buf);
}

int main(void) {
  test_copy_relocations_and_imports();
  test_apply_at_uses_remote_bases();
  test_import_ordering_and_failures();
  test_parser_rejects_invalid_values();
  test_looks_like_heuristic();
  TEST_DONE();
}
