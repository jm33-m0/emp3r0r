/*
 * test_fs_cat.c — cat text/binary classification must match the Go agent.
 *
 * The C fs BOF decides between printing text and dumping hex; a random binary
 * file with fewer than 10% C0 control bytes must not be printed as text.
 */

#define _GNU_SOURCE

#include "../../modules/fs/cat.c"

#include "test.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

void BeaconOutput(int type, const char *data, int len) {
  (void)type;
  (void)data;
  (void)len;
}

int ReadFile(const char *path, unsigned char **out, unsigned long *len,
             char *err, int err_cap) {
  (void)path;
  (void)out;
  (void)len;
  (void)err;
  (void)err_cap;
  return -1;
}

int main(void) {
  CHECK_EQ_LONG(looks_text(NULL, 0), 1);
  CHECK_EQ_LONG(looks_text((const unsigned char *)"hello world\n", 12), 1);
  CHECK_EQ_LONG(looks_text((const unsigned char *)"h\xc3\xa9llo\n", 7), 1);

  /* A deterministic pseudo-random byte stream: most bytes are printable
   * Latin-1, but more than 10% are DEL/C1/soft-hyphen controls that the old
   * C check ignored while Go classifies them as non-printable. */
  unsigned char bin[512];
  for (size_t i = 0; i < sizeof(bin); i++)
    bin[i] = (unsigned char)(0xA1 + (i % 32));
  for (size_t i = 0; i < 64; i++)
    bin[i * 8] = (unsigned char)(0x80 + (i % 32)); /* 12.5% C1 controls */
  bin[1] = 0x7F;
  bin[2] = 0xAD;
  CHECK_EQ_LONG(looks_text(bin, sizeof(bin)), 0);

  /* Exactly at the 10% threshold stays text (Go: nonPrintable/limit <= 0.1). */
  unsigned char edge[100];
  memset(edge, 'a', sizeof(edge));
  for (size_t i = 0; i < 10; i++)
    edge[i] = 0x00;
  CHECK_EQ_LONG(looks_text(edge, sizeof(edge)), 1);
  edge[10] = 0x00;
  CHECK_EQ_LONG(looks_text(edge, sizeof(edge)), 0);

  TEST_DONE();
}
