#include "beacon_timing.h"

#include "test.h"

int main(void) {
  /* Interval: default, clamp, and maximum. */
  CHECK_EQ_LONG(c2_bt_interval(0), 60);
  CHECK_EQ_LONG(c2_bt_interval(-5), 60);
  CHECK_EQ_LONG(c2_bt_interval(5), 5);
  CHECK_EQ_LONG(c2_bt_interval(100000), C2_BT_MAX_INTERVAL);

  /* Jitter: default, clamp, and percentage. */
  CHECK_EQ_LONG(c2_bt_jitter(0), 50);
  CHECK_EQ_LONG(c2_bt_jitter(-1), 50);
  CHECK_EQ_LONG(c2_bt_jitter(150), 100);
  CHECK_EQ_LONG(c2_bt_span(60, 50), 30);
  CHECK_EQ_LONG(c2_bt_span(60, 100), 60);
  CHECK_EQ_LONG(c2_bt_span(0, 50), 0);

  /* Jittered sleep stays within [interval-span, interval]. */
  for (uint32_t r = 0; r < 200; r++) {
    unsigned s = c2_bt_jittered(60, 50, r);
    CHECK(s >= 30 && s <= 60);
  }
  CHECK_EQ_LONG(c2_bt_jittered(60, 50, 0), 60);
  CHECK_EQ_LONG(c2_bt_jittered(60, 50, 30), 30);
  CHECK_EQ_LONG(c2_bt_jittered(60, 0, 7), 60);
  CHECK_EQ_LONG(c2_bt_jittered(1, 100, 1), 1);

  /* Initial delay is within one jitter window. */
  for (uint32_t r = 0; r < 200; r++) {
    unsigned s = c2_bt_initial(60, 50, r);
    CHECK(s <= 30);
  }
  CHECK_EQ_LONG(c2_bt_initial(60, 50, 0), 0);
  CHECK_EQ_LONG(c2_bt_initial(60, 50, 30), 30);
  CHECK_EQ_LONG(c2_bt_initial(60, 0, 30), 0);

  /* Backoff doubles per failure and stays under the cap. */
  CHECK(c2_bt_backoff(60, 0, 50, 0) == 60);
  CHECK(c2_bt_backoff(60, 1, 50, 0) == 120);
  CHECK(c2_bt_backoff(60, 2, 50, 0) == 240);
  CHECK(c2_bt_backoff(60, 6, 50, 0) == 3840);
  CHECK(c2_bt_backoff(60, 7, 50, 0) == 7680);
  CHECK_EQ_LONG(c2_bt_backoff(60, 100, 50, 0), C2_BT_MAX_INTERVAL);
  CHECK_EQ_LONG(c2_bt_backoff(C2_BT_MAX_INTERVAL, 100, 50, 0),
                C2_BT_MAX_INTERVAL);
  for (uint32_t r = 0; r < 200; r++) {
    unsigned s = c2_bt_backoff(60, 1, 50, r);
    CHECK(s >= 60 && s <= 120);
  }

  /* Kill date expiry and sleep capping. */
  CHECK(!c2_bt_kill_date_reached(0, 1000));
  CHECK(!c2_bt_kill_date_reached(1001, 1000));
  CHECK(c2_bt_kill_date_reached(1000, 1000));
  CHECK(c2_bt_kill_date_reached(999, 1000));
  CHECK_EQ_LONG(c2_bt_kill_date_cap(60, 0, 1000), 60);
  CHECK_EQ_LONG(c2_bt_kill_date_cap(60, 1000, 1000), 0);
  CHECK_EQ_LONG(c2_bt_kill_date_cap(60, 999, 1000), 0);
  CHECK_EQ_LONG(c2_bt_kill_date_cap(60, 1030, 1000), 30);
  CHECK_EQ_LONG(c2_bt_kill_date_cap(60, 2000, 1000), 60);

  TEST_DONE();
}
