/*
 * test_exec_bof.c — the exec BOF owns process creation.
 *
 * The agent no longer exposes ExecCmd. This test runs the real exec BOF
 * through coffloader_linux and checks that the BOF itself forks, captures the
 * child's output and returns it.
 */

#include "bof.h"

#include "test.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef BOF_LOADER_PATH
#define BOF_LOADER_PATH ""
#endif
#ifndef EXEC_BOF_PATH
#define EXEC_BOF_PATH ""
#endif

static uint8_t *slurp(const char *path, size_t *len) {
  FILE *f = fopen(path, "rb");
  if (f == NULL)
    return NULL;
  if (fseek(f, 0, SEEK_END) != 0) {
    fclose(f);
    return NULL;
  }
  long n = ftell(f);
  if (n <= 0 || fseek(f, 0, SEEK_SET) != 0) {
    fclose(f);
    return NULL;
  }
  uint8_t *b = (uint8_t *)malloc((size_t)n);
  if (b == NULL) {
    fclose(f);
    return NULL;
  }
  if (fread(b, 1, (size_t)n, f) != (size_t)n) {
    free(b);
    fclose(f);
    return NULL;
  }
  fclose(f);
  *len = (size_t)n;
  return b;
}

int main(void) {
  if (BOF_LOADER_PATH[0] == '\0' || EXEC_BOF_PATH[0] == '\0') {
    printf("%s: loader/object not provided, skipped\n", __FILE__);
    TEST_DONE();
    return 0;
  }
  size_t loader_len = 0, bof_len = 0;
  uint8_t *loader = slurp(BOF_LOADER_PATH, &loader_len);
  uint8_t *bof = slurp(EXEC_BOF_PATH, &bof_len);
  CHECK(loader != NULL && loader_len > 0);
  CHECK(bof != NULL && bof_len > 0);
  if (loader == NULL || bof == NULL)
    return 1;

  c2_str args[1] = {c2_str_lit("zprintf exec-bof-ok")};
  uint8_t packed[128];
  size_t packed_len = 0;
  CHECK_EQ_LONG(c2_bof_pack_args(args, 1, packed, sizeof(packed), &packed_len),
                C2_OK);

  char *out = NULL;
  CHECK_EQ_LONG(c2_bof_run(loader, loader_len, bof, bof_len, "go", packed,
                           packed_len, NULL, &out),
                C2_OK);
  CHECK(out != NULL && strstr(out, "exec-bof-ok") != NULL);
  if (out != NULL)
    free(out);

  free(loader);
  free(bof);
  TEST_DONE();
}
