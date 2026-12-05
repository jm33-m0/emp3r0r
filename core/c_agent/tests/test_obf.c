#include "obf.h"

#include "test.h"

#include <string.h>

/* "foo\0bar\0baz\0" XORed with C2_OBF_KEY. */
static const uint8_t list_enc[] = {
    0x3c, 0x35, 0x35, 0x5a, 0x38, 0x3b, 0x28, 0x5a, 0x38, 0x3b, 0x20, 0x5a,
};

int main(void) {
  char out[32];
  CHECK(c2_obf_decode(NULL, 1, out, sizeof(out)) == 0);
  CHECK(c2_obf_decode(list_enc, 0, out, sizeof(out)) == 0);
  CHECK(c2_obf_decode(list_enc, sizeof(list_enc), out, 4) == 0);

  CHECK(c2_obf_decode(list_enc, sizeof(list_enc), out, sizeof(out)) ==
        sizeof(list_enc));
  CHECK(strcmp(out, "foo") == 0);
  CHECK(strcmp(out + 4, "bar") == 0);
  CHECK(strcmp(out + 8, "baz") == 0);

  const char *entries[4] = {0};
  size_t count =
      c2_obf_list(list_enc, sizeof(list_enc), out, sizeof(out), entries, 4);
  CHECK_EQ_LONG(count, 3);
  CHECK(strcmp(entries[0], "foo") == 0);
  CHECK(strcmp(entries[1], "bar") == 0);
  CHECK(strcmp(entries[2], "baz") == 0);

  /* A caller that provides fewer slots still gets a bounded count. */
  const char *two[2] = {0};
  count = c2_obf_list(list_enc, sizeof(list_enc), out, sizeof(out), two, 2);
  CHECK_EQ_LONG(count, 2);
  CHECK(strcmp(two[0], "foo") == 0);
  CHECK(strcmp(two[1], "bar") == 0);

  /* A blob without a trailing NUL ends at the last complete entry. */
  CHECK_EQ_LONG(
      c2_obf_list(list_enc, sizeof(list_enc) - 4, out, sizeof(out), entries, 4),
      2);
  CHECK_EQ_LONG(
      c2_obf_list(list_enc, sizeof(list_enc), out, sizeof(out), NULL, 4), 0);

  TEST_DONE();
}
