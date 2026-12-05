#ifndef C2_SYSINFO_H
#define C2_SYSINFO_H

/*
 * sysinfo.h — host facts for the Emp3r0rAgent check-in body.
 *
 * The beacon reports identity, cwd, version, its own process facts, one local
 * interface address and elevation. It does not walk the process table,
 * enumerate users or groups, query packages, resolve names, or write host
 * files. Only PublicKey is required by the server, and c2_session_checkin fills
 * it from the session identity.
 */

#include "common.h"
#include "memfile.h"
#include "messages.h"
#include "transport.h"

/* Backing storage for every string and list the info borrows. One instance is
 * used per check-in and must outlive the c2_agent_info. */
#define C2_SYSINFO_STRBUF 16384u
#define C2_SYSINFO_ITEMS_MAX 192u

typedef struct {
  char buf[C2_SYSINFO_STRBUF];
  size_t buf_len;
  c2_str items[C2_SYSINFO_ITEMS_MAX];
  size_t items_len;
} c2_sysinfo_store;

/*
 * Fill `info` with host facts. `version` is the build version to report (may be
 * NULL). `mem` may be NULL to report an empty file list. `store` backs every
 * string/list and must outlive `info`. Returns C2_OK.
 */
c2_status c2_gather_agent_info(c2_agent_info *info, const c2_agent_config *cfg,
                               const c2_memfile *mem, const char *version,
                               c2_sysinfo_store *store);

/*
 * Helpers shared by the OS backends. They borrow from `store`, exactly like
 * c2_gather_agent_info; the platform file only supplies the host facts.
 */
c2_str c2_sysinfo_put(c2_sysinfo_store *st, const char *s, size_t n);
c2_str c2_sysinfo_cstr(c2_sysinfo_store *st, const char *s);
c2_str c2_sysinfo_fmt(c2_sysinfo_store *st, const char *fmt, ...);
void c2_sysinfo_list_push(c2_sysinfo_store *st, const char *s);
c2_str_list c2_sysinfo_list_since(c2_sysinfo_store *st, size_t start);
void c2_sysinfo_str_to_c(c2_str s, char *out, size_t cap);
void c2_sysinfo_transport_label(const c2_agent_config *cfg, char *out,
                                size_t cap);

#endif /* C2_SYSINFO_H */
