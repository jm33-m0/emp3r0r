#ifndef C2_CORE_AGENT_INTERNAL_H
#define C2_CORE_AGENT_INTERNAL_H

/*
 * agent_internal.h — private interface shared by agent.c, agent_cmds.c,
 * and agent_jobs.c.
 */

#include "agent_args.h"
#include "agent_identity.h"
#include "beacon_timing.h"
#include "embedded_config.h"
#include "fetch.h"
#include "fs_cmds.h"
#include "gzip.h"
#include "memfile.h"
#include "obf.h"
#include "platform.h"
#include "protocol.h"
#include "resolver.h"
#include "stager_iface.h"
#include "sysinfo.h"

#ifndef C2_AGENT_ENABLE_BOF
#if C2_PLATFORM_WINDOWS
#define C2_AGENT_ENABLE_BOF 1
#else
#define C2_AGENT_ENABLE_BOF 0
#endif
#endif
#ifndef C2_AGENT_ENABLE_RVVM
#if C2_PLATFORM_WINDOWS
#define C2_AGENT_ENABLE_RVVM 0
#else
#define C2_AGENT_ENABLE_RVVM 1
#endif
#endif

#if C2_AGENT_ENABLE_BOF
#include "bof.h"
#endif
#if C2_AGENT_ENABLE_BOF || C2_AGENT_ENABLE_RVVM
#include "bof_host.h"
#include "module.h"
#include "module_cache.h"
#endif
#if C2_AGENT_ENABLE_RVVM
#include "rvvm.h"
#endif

#if C2_PLATFORM_WINDOWS
#include "../platform/windows/crt_format.h"
#endif

#include "cbor.h"

#include <limits.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef C2_AGENT_TRACE
#define TRACE(...)                                                             \
  do {                                                                         \
    fprintf(stderr, __VA_ARGS__);                                              \
    fflush(stderr);                                                            \
  } while (0)
#else
#define TRACE(...)                                                             \
  do {                                                                         \
  } while (0)
#endif

/* Command output is relayed in one tunnel frame. Keep it below the C2's
 * 8 MiB result cache and the 10 MiB frame cap; a larger builtin result must
 * not grow the agent heap without limit. */
#define AGENT_OUTPUT_MAX (8u << 20)
#define AGENT_OUTPUT_ALLOC (AGENT_OUTPUT_MAX + 1u)

typedef struct {
  char *p;
  size_t len;
  size_t cap;
} obuf;

#define obuf_append_lit(b, s) obuf_append((b), (s), sizeof(s) - 1)

typedef struct {
  c2_agent_session *s;
  c2_memfile *mem;
  c2_secureconn *msg;
  char *job_id;
  size_t job_id_len;
  c2_str *words;
  size_t word_count;
  c2_str_list cmd_slice;
} c2_job_ctx;

/* Shared runtime state (defined in agent_cmds.c / agent_jobs.c). */
extern atomic_int *g_need_checkin;
extern c2_agent_config *g_runtime_cfg;
extern atomic_flag g_dispatch_lock;
extern atomic_int g_active_jobs;

/* agent_jobs.c */
void obuf_append(obuf *b, const char *s, size_t n);
void obuf_printf(obuf *b, const char *fmt, ...)
    __attribute__((format(printf, 2, 3)));
void job_free(c2_job_ctx *job);
c2_job_ctx *job_copy(const c2_msgtun *m, c2_agent_session *s, c2_memfile *mem,
                     c2_secureconn *msg);
void *job_worker(void *arg);

/* agent_cmds.c */
int cmd_eq(c2_str a, const char *b);
void run_dns_query(const c2_str_list *cmd, obuf *out);
void dispatch(const c2_msgtun *m, c2_agent_session *s, c2_memfile *mem,
              obuf *out);

#endif /* C2_CORE_AGENT_INTERNAL_H */
