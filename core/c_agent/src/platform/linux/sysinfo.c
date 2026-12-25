/*
 * sysinfo.c — Linux check-in facts.
 *
 * The beacon reads only its own process metadata and local release files. It
 * does not walk the process table, enumerate users or groups, query packages,
 * resolve names, or write any host file.
 */

#define _POSIX_C_SOURCE 200112L

#include "sysinfo.h"

#include "platform.h"

#include <stdio.h>
#include <string.h>
#include <unistd.h>

c2_status c2_gather_agent_info(c2_agent_info *info, const c2_agent_config *cfg,
                               const c2_memfile *mem, const char *version,
                               c2_sysinfo_store *st) {
  (void)mem;
  if (info == NULL || cfg == NULL || st == NULL)
    return C2_ERR_ARG;
  memset(info, 0, sizeof(*info));
  memset(st, 0, sizeof(*st));

  const char *arch = c2_platform_goarch();
  info->goos = c2_str_lit("linux");
  info->goarch = c2_str_lit(arch);
  info->arch = c2_str_lit(arch);
  info->impl = c2_str_lit("c");
  info->version = c2_sysinfo_cstr(st, version != NULL ? version : "N/A");

  char os_version[256] = "Linux";
  if (c2_platform_os_version(os_version, sizeof(os_version)) == 0)
    info->os = c2_sysinfo_cstr(st, os_version);
  else
    info->os = c2_str_lit("Linux");

  char kernel[256] = "";
  if (c2_platform_kernel(kernel, sizeof(kernel)) == 0)
    info->kernel = c2_sysinfo_cstr(st, kernel);

  char host[256] = "unknown";
  if (gethostname(host, sizeof(host)) != 0)
    snprintf(host, sizeof(host), "unknown");
  host[sizeof(host) - 1] = '\0';

  char user[256] = "unknown";
  (void)c2_platform_username(user, sizeof(user));
  info->hostname = c2_sysinfo_cstr(st, host);
  info->name = c2_sysinfo_fmt(st, "%s/%s", host, user);
  info->user = c2_sysinfo_cstr(st, user);

  char cwd[512] = "";
  if (c2_fs_cwd(cwd, sizeof(cwd)) == C2_OK)
    info->cwd = c2_sysinfo_cstr(st, cwd);

  c2_process_facts process;
  c2_platform_process_facts(&process);
  info->process.has_pid = process.has_pid;
  info->process.pid = process.pid;
  info->process.has_ppid = process.has_ppid;
  info->process.ppid = process.ppid;
  if (process.cmdline[0] != '\0')
    info->process.cmdline = c2_sysinfo_cstr(st, process.cmdline);

  char ip[64] = "";
  if (c2_platform_primary_ip(ip, sizeof(ip)) == 0) {
    size_t first_ip = st->items_len;
    c2_sysinfo_list_push(st, ip);
    info->ips = c2_sysinfo_list_since(st, first_ip);
  }

  info->has_root = 1;
  info->root = c2_platform_is_elevated();

  char cc[256];
  c2_sysinfo_str_to_c(cfg->cc_address, cc, sizeof(cc));
  char label[64];
  c2_sysinfo_transport_label(cfg, label, sizeof(label));
  info->transport = c2_sysinfo_fmt(st, "%s (%s)", label, cc);
  return C2_OK;
}
