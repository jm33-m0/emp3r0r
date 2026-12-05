#include "crt_format.h"

#include "test.h"

#include <limits.h>
#include <stdint.h>
#include <string.h>

static void test_parse(void) {
  char *end = NULL;
  CHECK_EQ_LONG(c2_crt_strtoll("-9223372036854775808", &end, 10),
                (long)LLONG_MIN);
  CHECK(end != NULL && *end == '\0');
  CHECK_EQ_LONG(c2_crt_strtoll("9223372036854775808", &end, 10),
                (long)LLONG_MAX);
  CHECK_EQ_LONG(c2_crt_strtoll("-9223372036854775809", &end, 10),
                (long)LLONG_MIN);
  CHECK(c2_crt_strtoull("18446744073709551616", &end, 10) == ULLONG_MAX);
  CHECK(c2_crt_strtoull("ff", &end, 16) == 255);
  CHECK(c2_crt_strtoull("0x10", &end, 0) == 16);
  CHECK(c2_crt_strtoull("077", &end, 0) == 63);
  CHECK(end != NULL && *end == '\0');

  CHECK(c2_crt_strtoull("xyz", &end, 10) == 0);
  CHECK(end != NULL && *end == 'x');
  CHECK(c2_crt_strtoull("-1", &end, 10) == ULLONG_MAX);
  CHECK(c2_crt_strtoull("", &end, 10) == 0);
}

static void test_format(void) {
  char out[32];
  CHECK(c2_crt_snprintf(out, sizeof(out), "%s", "hello") == 5);
  CHECK(strcmp(out, "hello") == 0);
  CHECK(c2_crt_snprintf(out, sizeof(out), "%08d", -42) == 8);
  CHECK(strcmp(out, "-0000042") == 0);
  CHECK(c2_crt_snprintf(out, sizeof(out), "%#x", 0x2a) == 4);
  CHECK(strcmp(out, "0x2a") == 0);
  CHECK(c2_crt_snprintf(out, sizeof(out), "%.0d", 0) == 0);
  CHECK(out[0] == '\0');
  CHECK(c2_crt_snprintf(out, sizeof(out), "%lld", LLONG_MIN) > 0);
  CHECK(strcmp(out, "-9223372036854775808") == 0);
  CHECK(c2_crt_snprintf(out, sizeof(out), "%llu", ULLONG_MAX) > 0);
  CHECK(strcmp(out, "18446744073709551615") == 0);
  CHECK(c2_crt_snprintf(out, sizeof(out), "%.3s", "abcdef") == 3);
  CHECK(strcmp(out, "abc") == 0);
  CHECK(c2_crt_snprintf(out, 1, "%s", "hello") == 5);
  CHECK(out[0] == '\0');
  CHECK(c2_crt_snprintf(out, 0, "%s", "hello") == 5);
  CHECK(c2_crt_snprintf(out, sizeof(out), "%2147483647d", 1) == INT_MAX);
  CHECK(c2_crt_snprintf(out, sizeof(out), "%", 1) == 1);
  CHECK(strcmp(out, "%") == 0);
}

static void test_strftime(void) {
  struct tm tm;
  memset(&tm, 0, sizeof(tm));
  tm.tm_year = 124;
  tm.tm_mon = 0;
  tm.tm_mday = 2;
  tm.tm_hour = 3;
  tm.tm_min = 4;
  tm.tm_sec = 5;
  char out[32];
  CHECK(c2_crt_strftime(out, sizeof(out), "%Y-%m-%d %H:%M:%S", &tm, 0) == 19);
  CHECK(strcmp(out, "2024-01-02 03:04:05") == 0);
  CHECK(c2_crt_strftime(out, 10, "%Y-%m-%d", &tm, -3600) == 10);
  CHECK(out[9] == '\0');
  CHECK(strcmp(out, "2024-01-0") == 0);
  CHECK(c2_crt_strftime(out, sizeof(out), "%z", &tm, 7200) == 5);
  CHECK(strcmp(out, "+0200") == 0);
  CHECK(c2_crt_strftime(out, sizeof(out), "%", &tm, 0) == 1);
  CHECK(strcmp(out, "%") == 0);
}

int main(void) {
  test_parse();
  test_format();
  test_strftime();
  TEST_DONE();
}
