#ifndef C2_BEACON_TIMING_H
#define C2_BEACON_TIMING_H

/*
 * beacon_timing.h — pure interval/jitter/backoff arithmetic.
 *
 * Kept free of agent state so the beacon schedule can be unit-tested without
 * a tunnel. agent.c supplies the configured values and the random word.
 */

#include <stdint.h>

#define C2_BT_DEFAULT_INTERVAL 60u
#define C2_BT_DEFAULT_JITTER 50
#define C2_BT_MAX_INTERVAL 86400u

static inline unsigned c2_bt_interval(int32_t configured) {
  if (configured <= 0)
    return C2_BT_DEFAULT_INTERVAL;
  if ((uint32_t)configured > C2_BT_MAX_INTERVAL)
    return C2_BT_MAX_INTERVAL;
  return (unsigned)configured;
}

static inline int32_t c2_bt_jitter(int32_t configured) {
  if (configured <= 0)
    return C2_BT_DEFAULT_JITTER;
  if (configured > 100)
    return 100;
  return configured;
}

static inline uint32_t c2_bt_span(unsigned interval, int32_t jitter) {
  return (uint32_t)(((uint64_t)interval * (uint32_t)jitter) / 100u);
}

/* Sleep in [interval*(1-jitter%), interval]. */
static inline unsigned c2_bt_jittered(unsigned interval, int32_t jitter,
                                      uint32_t r) {
  uint32_t span = c2_bt_span(interval, jitter);
  if (span == 0)
    return interval;
  unsigned secs = interval - (r % (span + 1));
  return secs == 0 ? 1 : secs;
}

/* First contact has no prior tunnel to spread the fleet: wait inside one
 * jitter window. */
static inline unsigned c2_bt_initial(unsigned interval, int32_t jitter,
                                     uint32_t r) {
  uint32_t span = c2_bt_span(interval, jitter);
  return span == 0 ? 0 : r % (span + 1);
}

/* A positive kill date expires at or after its Unix second. */
static inline int c2_bt_kill_date_reached(int64_t kill_date, int64_t now) {
  return kill_date > 0 && now >= kill_date;
}

/* Cap a sleep so the agent wakes at the kill date and can exit on time. */
static inline unsigned c2_bt_kill_date_cap(unsigned secs, int64_t kill_date,
                                           int64_t now) {
  if (kill_date <= 0 || now >= kill_date)
    return kill_date <= 0 ? secs : 0;
  uint64_t remaining = (uint64_t)(kill_date - now);
  if (remaining < secs)
    return (unsigned)remaining;
  return secs;
}

/* Consecutive failures double the wait, capped at the maximum interval. */
static inline unsigned c2_bt_backoff(unsigned interval, unsigned failures,
                                     int32_t jitter, uint32_t r) {
  unsigned shift = failures > 16 ? 16 : failures;
  uint64_t scaled = (uint64_t)interval << shift;
  if (scaled > C2_BT_MAX_INTERVAL)
    scaled = C2_BT_MAX_INTERVAL;
  return c2_bt_jittered((unsigned)scaled, jitter, r);
}

#endif /* C2_BEACON_TIMING_H */
