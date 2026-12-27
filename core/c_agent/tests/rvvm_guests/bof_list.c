/* Test BOF: HostListDir over the RVVM host bridge. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef int (*host_list_cb)(void *cbctx, const char *name, uint64_t size,
                            int is_dir);
extern int HostListDir(const char *path, host_list_cb cb, void *cbctx,
                       char *err, int err_cap);

static int print_entry(void *cbctx, const char *name, uint64_t size,
                       int is_dir) {
  (void)cbctx;
  printf("%s|%llu|%d\n", name, (unsigned long long)size, is_dir);
  return 0;
}

int go(char *args, int len) {
  (void)args;
  (void)len;
  char err[128] = {0};
  if (HostListDir("memfs:///", print_entry, NULL, err, (int)sizeof(err)) != 0)
    return 1;
  return 0;
}
