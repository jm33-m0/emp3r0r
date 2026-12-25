#ifndef C2_WINDOWS_THREAD_H
#define C2_WINDOWS_THREAD_H

#include <stdint.h>

/* 1 when every worker started by c2_platform_thread_start() has exited. */
int c2_win_threads_idle(void);

/* Wait up to timeout_ms for tracked workers to exit. */
int c2_win_threads_wait_idle(uint32_t timeout_ms);

#endif /* C2_WINDOWS_THREAD_H */
