/* Test BOF: the guest clock and sleep calls must reach the host through the
 * syscall gate. Scanning BOFs throttle with usleep, which musl routes to
 * clock_nanosleep_time64, so a missing case turns into a busy loop. */
#include <time.h>
#include <unistd.h>

int go(char *args, int len) {
  (void)args;
  (void)len;
  if (time(0) <= 0)
    return 7;

  struct timespec t0, t1;
  struct timespec req = {0, 20000000}; /* 20 ms */
  if (clock_gettime(CLOCK_MONOTONIC, &t0) != 0)
    return 8;

  /* A zero-length request must succeed without blocking. */
  struct timespec zero = {0, 0};
  if (clock_nanosleep(CLOCK_MONOTONIC, 0, &zero, NULL) != 0)
    return 9;

  /* A real request must actually sleep; an -ENOSYS gate returns at once. */
  if (clock_nanosleep(CLOCK_MONOTONIC, 0, &req, NULL) != 0)
    return 10;
  if (clock_gettime(CLOCK_MONOTONIC, &t1) != 0)
    return 11;
  long long elapsed = (long long)(t1.tv_sec - t0.tv_sec) * 1000000000LL +
                      (t1.tv_nsec - t0.tv_nsec);
  if (elapsed < 10000000LL) /* at least half the requested 20 ms */
    return 12;
  return 0;
}
