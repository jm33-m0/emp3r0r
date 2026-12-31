/*
 * Unit tests for core/c_agent/src/pe_identity/pe_identity.c.
 *
 * Builds a minimal valid PE64 image, applies pe_identity_apply(), and checks
 * COFF timestamp stamping, .rsrc section insertion (RT_VERSION + RT_MANIFEST),
 * PE checksum recomputation, and clean rejection of malformed/truncated images.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "pe_identity.h"
#include "test.h"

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

static uint16_t rd16(const unsigned char *p) {
  return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

/* Build a minimal structurally valid PE32+ (amd64) image with one .text section
 * and room in the 0x200-byte header for pe_add_rsrc() to append .rsrc. */
static void make_minimal_pe64(unsigned char *buf, size_t *out_len) {
  memset(buf, 0, 0x400);
  /* DOS header */
  buf[0] = 'M';
  buf[1] = 'Z';
  wr32(buf + 0x3c, 0x80); /* e_lfanew = 0x80 */

  /* PE signature + COFF header (24 bytes at 0x80..0x97) */
  memcpy(buf + 0x80, "PE\0\0", 4);
  wr16(buf + 0x84, 0x8664); /* Machine = AMD64 */
  wr16(buf + 0x86, 1);      /* NumberOfSections = 1 */
  wr32(buf + 0x88, 0);      /* TimeDateStamp = 0 (must be stamped) */
  wr16(buf + 0x94, 0x00f0); /* SizeOfOptionalHeader = 240 (PE32+) */
  wr16(buf + 0x96, 0x0022); /* Characteristics */

  /* Optional header (PE32+ at 0x98..0x187) */
  unsigned char *opt = buf + 0x98;
  wr16(opt + 0, 0x020b);   /* Magic = PE32+ */
  wr32(opt + 16, 0x1000);  /* AddressOfEntryPoint */
  wr32(opt + 32, 0x1000);  /* SectionAlignment */
  wr32(opt + 36, 0x0200);  /* FileAlignment */
  wr32(opt + 56, 0x2000);  /* SizeOfImage */
  wr32(opt + 60, 0x0200);  /* SizeOfHeaders */
  wr32(opt + 64, 0);       /* CheckSum = 0 (must be stamped) */
  wr16(opt + 68, 3);       /* Subsystem = CUI */
  wr32(opt + 108, 16);     /* NumberOfRvaAndSizes = 16 */

  /* Section header #0 (.text at 0x188..0x1af; header ends at 0x200) */
  unsigned char *sec = buf + 0x188;
  memcpy(sec, ".text", 5);
  wr32(sec + 8, 0x100);       /* VirtualSize */
  wr32(sec + 12, 0x1000);     /* VirtualAddress */
  wr32(sec + 16, 0x0200);     /* SizeOfRawData */
  wr32(sec + 20, 0x0200);     /* PointerToRawData */
  wr32(sec + 36, 0x60000020); /* CNT_CODE | MEM_EXECUTE | MEM_READ */

  /* Code bytes in .text */
  buf[0x200] = 0xc3; /* ret */
  *out_len = 0x400;
}

static uint32_t compute_pe_checksum(const unsigned char *data, size_t len,
                                    size_t csum_off) {
  uint64_t sum = 0;
  for (size_t i = 0; i < len; i += 2) {
    if (i == csum_off || i == csum_off + 2) {
      continue;
    }
    uint16_t word = data[i];
    if (i + 1 < len) {
      word |= (uint16_t)((uint16_t)data[i + 1] << 8);
    }
    sum += word;
    sum = (sum & 0xffffu) + (sum >> 16);
  }
  sum = (sum & 0xffffu) + (sum >> 16);
  return (uint32_t)(sum + len);
}

static int write_temp(const char *path, const unsigned char *buf, size_t len) {
  FILE *f = fopen(path, "wb");
  if (!f) {
    return -1;
  }
  int ok = (fwrite(buf, 1, len, f) == len) ? 0 : -1;
  fclose(f);
  return ok;
}

int main(void) {
  char path[128];
  snprintf(path, sizeof(path), "/tmp/test_pe_identity_%d.exe", (int)getpid());

  /* 1. Valid minimal PE64 gets timestamp, .rsrc section, and valid checksum. */
  unsigned char pe[0x400];
  size_t pe_len = 0;
  make_minimal_pe64(pe, &pe_len);
  CHECK(write_temp(path, pe, pe_len) == 0);
  CHECK(pe_identity_apply(path) == 0);

  FILE *f = fopen(path, "rb");
  CHECK(f != NULL);
  if (f != NULL) {
    CHECK(fseek(f, 0, SEEK_END) == 0);
    long sz = ftell(f);
    CHECK(sz > (long)pe_len);
    CHECK(fseek(f, 0, SEEK_SET) == 0);
    unsigned char *out = (unsigned char *)malloc((size_t)sz);
    CHECK(out != NULL);
    if (out != NULL) {
      CHECK(fread(out, 1, (size_t)sz, f) == (size_t)sz);
      /* Non-zero COFF timestamp */
      CHECK(rd32(out + 0x88) != 0);
      /* Section count incremented to 2 and second section is .rsrc */
      CHECK_EQ_LONG(rd16(out + 0x86), 2);
      CHECK(memcmp(out + 0x188 + 40, ".rsrc\0\0\0", 8) == 0);
      /* IMAGE_DIRECTORY_ENTRY_RESOURCE (index 2 -> opt+112+16) populated */
      uint32_t rsrc_rva = rd32(out + 0x98 + 112 + 16);
      uint32_t rsrc_sz = rd32(out + 0x98 + 112 + 20);
      CHECK(rsrc_rva == 0x2000);
      CHECK(rsrc_sz > 0);
      /* Valid PE checksum */
      uint32_t stored_csum = rd32(out + 0x98 + 64);
      uint32_t want_csum = compute_pe_checksum(out, (size_t)sz, 0x98 + 64);
      CHECK_EQ_LONG(stored_csum, want_csum);
      free(out);
    }
    fclose(f);
  }

  /* 2. Reject non-MZ, truncated, and bad e_lfanew files cleanly. */
  const unsigned char bad1[] = "NOT_A_PE_FILE";
  CHECK(write_temp(path, bad1, sizeof(bad1)) == 0);
  CHECK(pe_identity_apply(path) != 0);

  unsigned char bad_lfanew[0x80];
  memset(bad_lfanew, 0, sizeof(bad_lfanew));
  bad_lfanew[0] = 'M';
  bad_lfanew[1] = 'Z';
  wr32(bad_lfanew + 0x3c, 0x7fffffffu);
  CHECK(write_temp(path, bad_lfanew, sizeof(bad_lfanew)) == 0);
  CHECK(pe_identity_apply(path) != 0);

  unlink(path);
  TEST_DONE();
}
