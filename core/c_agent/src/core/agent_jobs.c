/*
 * agent_jobs.c — bounded command output buffer and worker-thread job dispatch
 * for the hosted C agent.
 */

#define _POSIX_C_SOURCE 200809L

#include "agent_internal.h"

void obuf_append(obuf *b, const char *s, size_t n) {
  if (b == NULL || s == NULL || n == 0 || b->len >= AGENT_OUTPUT_MAX)
    return;
  if (n > AGENT_OUTPUT_MAX - b->len)
    n = AGENT_OUTPUT_MAX - b->len;
  size_t need = b->len + n + 1;
  if (need > b->cap) {
    size_t cap = b->cap ? b->cap : 256;
    while (cap < need) {
      if (cap > AGENT_OUTPUT_ALLOC / 2) {
        cap = AGENT_OUTPUT_ALLOC;
        break;
      }
      cap *= 2;
    }
    if (cap < need)
      return;
    char *np = (char *)realloc(b->p, cap);
    if (np == NULL)
      return;
    b->p = np;
    b->cap = cap;
  }
  memcpy(b->p + b->len, s, n);
  b->len += n;
  b->p[b->len] = '\0';
}

/* Append a bounded format result. snprintf returns the length it wanted, so
 * passing that value straight to obuf_append reads past the buffer when the
 * value did not fit; clamp it to what was written.
 *
 * The Windows build links its own CRT, where stdio's vsnprintf resolves to the
 * mingw __mingw_vsnprintf that nothing provides; use the agent's formatter
 * there so the keyed output helper keeps working without an ANSI stdio. */
void obuf_printf(obuf *b, const char *fmt, ...)
    __attribute__((format(printf, 2, 3)));

void obuf_printf(obuf *b, const char *fmt, ...) {
  char msg[320];
  va_list ap;
  va_start(ap, fmt);
#if C2_PLATFORM_WINDOWS
  int n = c2_crt_vsnprintf(msg, sizeof(msg), fmt, ap);
#else
  int n = vsnprintf(msg, sizeof(msg), fmt, ap);
#endif
  va_end(ap);
  if (n > 0)
    obuf_append(b, msg, (size_t)n < sizeof(msg) ? (size_t)n : sizeof(msg) - 1);
}

#define C2_JOB_MAX_ID 4096u
#define C2_JOB_MAX_WORDS 4096u
#define C2_JOB_MAX_WORD (1024u * 1024u)

atomic_flag g_dispatch_lock = ATOMIC_FLAG_INIT;
atomic_int g_active_jobs;

void job_free(c2_job_ctx *job) {
  if (job == NULL)
    return;
  for (size_t i = 0; i < job->word_count; i++)
    free((void *)job->words[i].ptr);
  free(job->words);
  free(job->job_id);
  free(job);
}

c2_job_ctx *job_copy(const c2_msgtun *m, c2_agent_session *s, c2_memfile *mem,
                     c2_secureconn *msg) {
  if (m == NULL || s == NULL || mem == NULL || msg == NULL)
    return NULL;
  c2_job_ctx *job = (c2_job_ctx *)calloc(1, sizeof(*job));
  if (job == NULL)
    return NULL;
  if (m->job_id.len > C2_JOB_MAX_ID || m->cmd_slice.count > C2_JOB_MAX_WORDS)
    goto fail;
  if (m->cmd_slice.count > 0 && m->cmd_slice.items == NULL)
    goto fail;
  job->s = s;
  job->mem = mem;
  job->msg = msg;
  job->job_id_len = m->job_id.len;
  job->job_id = (char *)malloc(m->job_id.len + 1);
  if (job->job_id == NULL)
    goto fail;
  if (m->job_id.len > 0)
    memcpy(job->job_id, m->job_id.ptr, m->job_id.len);
  job->job_id[m->job_id.len] = '\0';

  job->word_count = m->cmd_slice.count;
  if (job->word_count > 0) {
    job->words = (c2_str *)calloc(job->word_count, sizeof(c2_str));
    if (job->words == NULL)
      goto fail;
    for (size_t i = 0; i < job->word_count; i++) {
      c2_str w = m->cmd_slice.items[i];
      if (w.len > C2_JOB_MAX_WORD || (w.len > 0 && w.ptr == NULL))
        goto fail;
      char *copy = (char *)malloc(w.len + 1);
      if (copy == NULL)
        goto fail;
      if (w.len > 0)
        memcpy(copy, w.ptr, w.len);
      copy[w.len] = '\0';
      job->words[i] = c2_str_of(copy, w.len);
    }
  }
  job->cmd_slice.items = job->words;
  job->cmd_slice.count = job->word_count;
  job->cmd_slice.cap = job->word_count;
  return job;

fail:
  job_free(job);
  return NULL;
}

static int is_dns_query_cmd(const c2_str_list *cmd) {
  if (cmd == NULL || cmd->count == 0)
    return 0;
  c2_str name = cmd->items[0];
  if (name.ptr != NULL && name.len > 0 && name.ptr[0] == '!') {
    name.ptr++;
    name.len--;
  }
  return cmd_eq(name, "dns_query");
}

void *job_worker(void *arg) {
  c2_job_ctx *job = (c2_job_ctx *)arg;
  if (job == NULL)
    return NULL;
  c2_msgtun m;
  memset(&m, 0, sizeof(m));
  m.job_id = c2_str_of(job->job_id, job->job_id_len);
  m.cmd_slice = job->cmd_slice;

  obuf out = {0};
  if (is_dns_query_cmd(&m.cmd_slice)) {
    /* Network-only DNS lookups must not hold the dispatch spinlock across
     * blocking UDP/DoH I/O while parallel SOCKS5 queries arrive. */
    run_dns_query(&m.cmd_slice, &out);
    while (atomic_flag_test_and_set_explicit(&g_dispatch_lock,
                                             memory_order_acquire))
      ;
    (void)c2_session_send_result(job->s, job->msg, m.job_id, &m.cmd_slice,
                                 (const uint8_t *)out.p, out.len);
    atomic_flag_clear_explicit(&g_dispatch_lock, memory_order_release);
  } else {
    while (atomic_flag_test_and_set_explicit(&g_dispatch_lock,
                                             memory_order_acquire))
      ;
    dispatch(&m, job->s, job->mem, &out);
    (void)c2_session_send_result(job->s, job->msg, m.job_id, &m.cmd_slice,
                                 (const uint8_t *)out.p, out.len);
    atomic_flag_clear_explicit(&g_dispatch_lock, memory_order_release);
  }

  free(out.p);
  job_free(job);
  atomic_fetch_sub_explicit(&g_active_jobs, 1, memory_order_release);
  return NULL;
}
