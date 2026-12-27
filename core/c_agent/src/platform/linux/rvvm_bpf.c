/*
 * rvvm_bpf.c — Linux eBPF and perf_event syscall gate for the RV32 interpreter.
 *
 * Translates guest file descriptors, guest pointers, and eBPF LD_IMM64 map-FD
 * references into host kernel arguments before invoking bpf(2),
 * perf_event_open(2), and PERF_EVENT_IOC_* ioctls via direct syscalls.
 *
 * Uses a self-contained UAPI union rv_bpf_attr so newer kernel fields compile
 * identically across both host test headers and Zig cross-target headers.
 */

#define _GNU_SOURCE
#define _FILE_OFFSET_BITS 64

#include "platform/linux/syscall.h"
#include "rvvm_linux.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/bpf.h>
#include <linux/perf_event.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/ioctl.h>
#include <sys/mman.h>

#define RV_BPF_MAX_INSNS (1u << 20)
#define RV_BPF_MAX_FD_ARRAY 4096u
#define RV_BPF_MAX_INFO_LEN 4096u
#define RV_BPF_MAX_BATCH_BYTES (16u << 20)
#define RV_BPF_LIC_MAX 64u
#define RV_BPF_STACK_INSNS 512u
#define RV_BPF_LD_IMM64 0x18u
#define RV_PERF_ATTR_MAX 256u

/* Stable UAPI enum/flag values that may be absent from older host headers. */
#define RV_BPF_CMD_TOKEN_CREATE 36
#define RV_BPF_F_PATH_FD (1u << 14)
#define RV_BPF_F_VTYPE_BTF_OBJ_FD (1u << 15)
#define RV_BPF_F_TOKEN_FD (1u << 16)
#define RV_BPF_F_BEFORE (1u << 3)
#define RV_BPF_F_AFTER (1u << 4)
#define RV_BPF_F_ID (1u << 5)
#define RV_BPF_ATTACH_XDP 37u
#define RV_BPF_ATTACH_TRACE_KPROBE_MULTI 42u
#define RV_BPF_ATTACH_NETFILTER 45u
#define RV_BPF_ATTACH_TCX_INGRESS 46u
#define RV_BPF_ATTACH_TCX_EGRESS 47u
#define RV_BPF_ATTACH_TRACE_UPROBE_MULTI 48u
#define RV_BPF_ATTACH_NETKIT_PRIMARY 53u
#define RV_BPF_ATTACH_NETKIT_PEER 54u
#define RV_BPF_ATTACH_TRACE_KPROBE_SESSION 55u
#define RV_BPF_ATTACH_TRACE_UPROBE_SESSION 56u

/* RV32 PERF_EVENT_IOC_ID encodes sizeof(uint32_t) (4) instead of 64-bit
 * pointer size (8) in _IOR('$', 7, __u64 *). */
#define RV_PERF_EVENT_IOC_ID _IOR('$', 7, uint32_t)

typedef uint64_t __attribute__((aligned(8))) rv_u64;

/* Self-contained Linux UAPI union bpf_attr (fixed-width ABI across all Linux
 * architectures and kernel versions). */
union rv_bpf_attr {
  struct { /* BPF_MAP_CREATE */
    uint32_t map_type;
    uint32_t key_size;
    uint32_t value_size;
    uint32_t max_entries;
    uint32_t map_flags;
    uint32_t inner_map_fd;
    uint32_t numa_node;
    char map_name[BPF_OBJ_NAME_LEN];
    uint32_t map_ifindex;
    uint32_t btf_fd;
    uint32_t btf_key_type_id;
    uint32_t btf_value_type_id;
    uint32_t btf_vmlinux_value_type_id;
    uint64_t map_extra;
    int32_t value_type_btf_obj_fd;
    int32_t map_token_fd;
    rv_u64 excl_prog_hash;
    uint32_t excl_prog_hash_size;
  };
  struct { /* BPF_MAP_*_ELEM, BPF_MAP_FREEZE */
    uint32_t map_fd;
    rv_u64 key;
    union {
      rv_u64 value;
      rv_u64 next_key;
    };
    uint64_t flags;
  };
  struct { /* BPF_MAP_*_BATCH */
    rv_u64 in_batch;
    rv_u64 out_batch;
    rv_u64 keys;
    rv_u64 values;
    uint32_t count;
    uint32_t map_fd;
    uint64_t elem_flags;
    uint64_t flags;
  } batch;
  struct { /* BPF_PROG_LOAD */
    uint32_t prog_type;
    uint32_t insn_cnt;
    rv_u64 insns;
    rv_u64 license;
    uint32_t log_level;
    uint32_t log_size;
    rv_u64 log_buf;
    uint32_t kern_version;
    uint32_t prog_flags;
    char prog_name[BPF_OBJ_NAME_LEN];
    uint32_t prog_ifindex;
    uint32_t expected_attach_type;
    uint32_t prog_btf_fd;
    uint32_t func_info_rec_size;
    rv_u64 func_info;
    uint32_t func_info_cnt;
    uint32_t line_info_rec_size;
    rv_u64 line_info;
    uint32_t line_info_cnt;
    uint32_t attach_btf_id;
    uint32_t attach_prog_fd;
    uint32_t core_relo_cnt;
    rv_u64 fd_array;
    rv_u64 core_relos;
    uint32_t core_relo_rec_size;
    uint32_t log_true_size;
    int32_t prog_token_fd;
    uint32_t fd_array_cnt;
    rv_u64 signature;
    uint32_t signature_size;
    int32_t keyring_id;
  };
  struct { /* BPF_OBJ_PIN, BPF_OBJ_GET */
    rv_u64 pathname;
    uint32_t bpf_fd;
    uint32_t file_flags;
    int32_t path_fd;
  };
  struct { /* BPF_PROG_ATTACH, BPF_PROG_DETACH */
    uint32_t target_fd;
    uint32_t attach_bpf_fd;
    uint32_t attach_type;
    uint32_t attach_flags;
    uint32_t replace_bpf_fd;
    uint32_t relative_fd;
    uint64_t expected_revision;
  };
  struct { /* BPF_PROG_TEST_RUN */
    uint32_t prog_fd;
    uint32_t retval;
    uint32_t data_size_in;
    uint32_t data_size_out;
    rv_u64 data_in;
    rv_u64 data_out;
    uint32_t repeat;
    uint32_t duration;
    uint32_t ctx_size_in;
    uint32_t ctx_size_out;
    rv_u64 ctx_in;
    rv_u64 ctx_out;
    uint32_t flags;
    uint32_t cpu;
    uint32_t batch_size;
  } test;
  struct { /* BPF_*_GET_*_ID */
    uint32_t start_id;
    uint32_t next_id;
    uint32_t open_flags;
    int32_t fd_by_id_token_fd;
  };
  struct { /* BPF_OBJ_GET_INFO_BY_FD */
    uint32_t bpf_fd;
    uint32_t info_len;
    rv_u64 info;
  } info;
  struct { /* BPF_PROG_QUERY */
    uint32_t target_fd;
    uint32_t attach_type;
    uint32_t query_flags;
    uint32_t attach_flags;
    rv_u64 prog_ids;
    uint32_t prog_cnt;
    uint32_t pad0;
    rv_u64 prog_attach_flags;
    rv_u64 link_ids;
    rv_u64 link_attach_flags;
    uint64_t revision;
  } query;
  struct { /* BPF_RAW_TRACEPOINT_OPEN */
    uint64_t name;
    uint32_t prog_fd;
    uint32_t pad0;
    rv_u64 cookie;
  } raw_tracepoint;
  struct { /* BPF_BTF_LOAD */
    rv_u64 btf;
    rv_u64 btf_log_buf;
    uint32_t btf_size;
    uint32_t btf_log_size;
    uint32_t btf_log_level;
    uint32_t btf_log_true_size;
    uint32_t btf_flags;
    int32_t btf_token_fd;
  };
  struct { /* BPF_TASK_FD_QUERY */
    uint32_t pid;
    uint32_t fd;
    uint32_t flags;
    uint32_t buf_len;
    rv_u64 buf;
    uint32_t prog_id;
    uint32_t fd_type;
    uint64_t probe_offset;
    uint64_t probe_addr;
  } task_fd_query;
  struct { /* BPF_LINK_CREATE */
    uint32_t prog_fd;
    uint32_t target_fd;
    uint32_t attach_type;
    uint32_t flags;
    union {
      uint32_t target_btf_id;
      struct {
        rv_u64 iter_info;
        uint32_t iter_info_len;
      };
      struct {
        uint64_t bpf_cookie;
      } perf_event;
      struct {
        uint32_t flags;
        uint32_t cnt;
        rv_u64 syms;
        rv_u64 addrs;
        rv_u64 cookies;
      } kprobe_multi;
      struct {
        uint32_t relative_fd;
        uint64_t expected_revision;
      } tcx;
      struct {
        rv_u64 path;
        rv_u64 offsets;
        rv_u64 ref_ctr_offsets;
        rv_u64 cookies;
        uint32_t cnt;
        uint32_t flags;
        uint32_t pid;
      } uprobe_multi;
    };
  } link_create;
  struct { /* BPF_LINK_UPDATE */
    uint32_t link_fd;
    uint32_t new_prog_fd;
    uint32_t flags;
    uint32_t old_prog_fd;
  } link_update;
  struct { /* BPF_LINK_DETACH */
    uint32_t link_fd;
  } link_detach;
  struct { /* BPF_ENABLE_STATS */
    uint32_t type;
  } enable_stats;
  struct { /* BPF_ITER_CREATE */
    uint32_t link_fd;
    uint32_t flags;
  } iter_create;
  struct { /* BPF_PROG_BIND_MAP */
    uint32_t prog_fd;
    uint32_t map_fd;
    uint32_t flags;
  } prog_bind_map;
  struct { /* BPF_TOKEN_CREATE */
    uint32_t flags;
    uint32_t bpffs_fd;
  } token_create;
} __attribute__((aligned(8)));

_Static_assert(sizeof(union rv_bpf_attr) >= sizeof(union bpf_attr),
               "rv_bpf_attr smaller than host union bpf_attr");
_Static_assert(offsetof(union rv_bpf_attr, fd_array) ==
                   offsetof(union bpf_attr, fd_array),
               "rv_bpf_attr fd_array offset mismatch");
_Static_assert(offsetof(union rv_bpf_attr, link_create.kprobe_multi.addrs) ==
                   offsetof(union bpf_attr, link_create.kprobe_multi.addrs),
               "rv_bpf_attr link_create offset mismatch");

/* ---- Helpers ------------------------------------------------------------- */

static int rv_bpf_guest_u64_ptr(uint64_t gaddr, uint32_t len, void **out) {
  if (gaddr == 0) {
    *out = NULL;
    return len == 0 ? 0 : -EFAULT;
  }
  if (gaddr > UINT32_MAX)
    return -EFAULT;
  if (len == 0) {
    *out = NULL;
    return 0;
  }
  void *p = rvvm_guest_ptr((uint32_t)gaddr, len);
  if (p == NULL)
    return -EFAULT;
  *out = p;
  return 0;
}

static int rv_bpf_guest_str(uint64_t gaddr, char *dst, size_t cap) {
  if (gaddr == 0 || gaddr > UINT32_MAX)
    return -EFAULT;
  return rvvm_guest_path((uint32_t)gaddr, dst, cap) == 0 ? 0 : -EINVAL;
}

static int rv_bpf_fd_from_guest(uint32_t gfd, uint32_t *out_hfd) {
  int hfd = rv_guest_fd_host_of((int)gfd);
  if (hfd < 0)
    return -EBADF;
  *out_hfd = (uint32_t)hfd;
  return 0;
}

static int rv_bpf_wrap_fd(long r) {
  if (c2_linux_is_err(r))
    return (int)r;
  int gfd = rv_guest_fd_alloc((int)r);
  if (gfd < 0) {
    (void)c2_linux_close((int)r);
    return -EMFILE;
  }
  return gfd;
}

static int rv_bpf_mul_u32(uint32_t a, uint32_t b, uint32_t *out) {
  uint64_t prod = (uint64_t)a * (uint64_t)b;
  if (prod > UINT32_MAX)
    return -EINVAL;
  *out = (uint32_t)prod;
  return 0;
}

static void *rv_tmp_alloc(size_t len, size_t *mapped_len) {
  size_t aligned = (len + 4095u) & ~(size_t)4095u;
  if (aligned == 0)
    aligned = 4096u;
  long r = c2_linux_mmap(NULL, aligned, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (c2_linux_is_err(r))
    return NULL;
  *mapped_len = aligned;
  return (void *)(uintptr_t)r;
}

static void rv_tmp_free(void *p, size_t mapped_len) {
  if (p != NULL && mapped_len > 0)
    (void)c2_linux_munmap(p, mapped_len);
}

/* Parse /sys/devices/system/cpu/possible (e.g. "0-7\n" or "0,2-3\n") to compute
 * the per-CPU element stride without pulling libc helpers. */
static uint32_t rv_bpf_num_possible_cpus(void) {
  long fd = c2_linux_openat(AT_FDCWD, "/sys/devices/system/cpu/possible",
                            O_RDONLY | O_CLOEXEC, 0);
  if (c2_linux_is_err(fd))
    return 1;
  char buf[256];
  long n = c2_linux_read((int)fd, buf, sizeof(buf) - 1);
  (void)c2_linux_close((int)fd);
  if (n <= 0)
    return 1;
  buf[n] = '\0';
  uint32_t max_cpu = 0;
  int found = 0;
  const char *p = buf;
  while (*p != '\0') {
    while (*p == ' ' || *p == '\t' || *p == ',' || *p == '\n' || *p == '\r')
      p++;
    if (*p < '0' || *p > '9')
      break;
    uint32_t v = 0;
    while (*p >= '0' && *p <= '9') {
      v = v * 10u + (uint32_t)(*p - '0');
      p++;
    }
    if (!found || v > max_cpu) {
      max_cpu = v;
      found = 1;
    }
    if (*p == '-') {
      p++;
      uint32_t hi = 0;
      while (*p >= '0' && *p <= '9') {
        hi = hi * 10u + (uint32_t)(*p - '0');
        p++;
      }
      if (hi > max_cpu)
        max_cpu = hi;
    }
  }
  return found ? (max_cpu + 1u) : 1u;
}

static int rv_bpf_map_is_percpu(uint32_t map_type) {
  return map_type == BPF_MAP_TYPE_PERCPU_HASH ||
         map_type == BPF_MAP_TYPE_PERCPU_ARRAY ||
         map_type == BPF_MAP_TYPE_LRU_PERCPU_HASH ||
         map_type == BPF_MAP_TYPE_PERCPU_CGROUP_STORAGE;
}

static int rv_bpf_map_value_is_fd(uint32_t map_type) {
  return map_type == BPF_MAP_TYPE_PROG_ARRAY ||
         map_type == BPF_MAP_TYPE_PERF_EVENT_ARRAY ||
         map_type == BPF_MAP_TYPE_CGROUP_ARRAY ||
         map_type == BPF_MAP_TYPE_ARRAY_OF_MAPS ||
         map_type == BPF_MAP_TYPE_HASH_OF_MAPS ||
         map_type == BPF_MAP_TYPE_SOCKMAP || map_type == BPF_MAP_TYPE_SOCKHASH;
}

static int rv_bpf_attach_uses_ifindex(uint32_t attach_type) {
  return attach_type == RV_BPF_ATTACH_XDP ||
         attach_type == RV_BPF_ATTACH_TCX_INGRESS ||
         attach_type == RV_BPF_ATTACH_TCX_EGRESS ||
         attach_type == RV_BPF_ATTACH_NETKIT_PRIMARY ||
         attach_type == RV_BPF_ATTACH_NETKIT_PEER;
}

/* Populate map metadata either from the guest FD slot or lazily via
 * BPF_OBJ_GET_INFO_BY_FD (for maps opened via BPF_OBJ_GET / GET_FD_BY_ID). */
static int rv_bpf_resolve_map_meta(int guest_fd, int host_fd,
                                   uint32_t *map_type, uint32_t *key_size,
                                   uint32_t *val_size) {
  if (rv_guest_fd_get_bpf_map(guest_fd, map_type, key_size, val_size) == 0)
    return 0;
  struct bpf_map_info info;
  rvvm_memzero(&info, sizeof(info));
  union rv_bpf_attr q;
  rvvm_memzero(&q, sizeof(q));
  q.info.bpf_fd = (uint32_t)host_fd;
  q.info.info_len = (uint32_t)sizeof(info);
  q.info.info = (uint64_t)(uintptr_t)&info;
  long r = C2_LX3(__NR_bpf, BPF_OBJ_GET_INFO_BY_FD, &q, sizeof(q.info));
  if (c2_linux_is_err(r))
    return (int)r;
  rv_guest_fd_set_bpf_map(guest_fd, info.type, info.key_size, info.value_size);
  *map_type = info.type;
  *key_size = info.key_size;
  *val_size = info.value_size;
  return 0;
}

static int rv_bpf_map_val_stride(uint32_t map_type, uint32_t value_size,
                                 uint32_t *stride) {
  if (!rv_bpf_map_is_percpu(map_type)) {
    *stride = value_size;
    return 0;
  }
  uint32_t rounded = (value_size + 7u) & ~7u;
  if (rounded < value_size)
    return -EINVAL;
  return rv_bpf_mul_u32(rounded, rv_bpf_num_possible_cpus(), stride);
}

static void rv_bpf_wb_u32(uint32_t gattr, uint32_t gsz, size_t off,
                          uint32_t val) {
  if (off + 4u <= gsz)
    rvvm_guest_wr32(gattr + (uint32_t)off, val);
}

static void rv_bpf_wb_u64(uint32_t gattr, uint32_t gsz, size_t off,
                          uint64_t val) {
  if (off + 8u <= gsz)
    rvvm_guest_wr64(gattr + (uint32_t)off, val);
}

/* ---- Per-command handlers ------------------------------------------------ */

static int64_t bpf_map_create(union rv_bpf_attr *a, uint32_t sz) {
  if (a->inner_map_fd != 0) {
    int rc = rv_bpf_fd_from_guest(a->inner_map_fd, &a->inner_map_fd);
    if (rc != 0)
      return rc;
  }
  if (a->btf_fd != 0) {
    int rc = rv_bpf_fd_from_guest(a->btf_fd, &a->btf_fd);
    if (rc != 0)
      return rc;
  }
  if ((a->map_flags & RV_BPF_F_VTYPE_BTF_OBJ_FD) != 0 &&
      a->value_type_btf_obj_fd > 0) {
    uint32_t hfd = 0;
    int rc = rv_bpf_fd_from_guest((uint32_t)a->value_type_btf_obj_fd, &hfd);
    if (rc != 0)
      return rc;
    a->value_type_btf_obj_fd = (int32_t)hfd;
  }
  if ((a->map_flags & RV_BPF_F_TOKEN_FD) != 0 && a->map_token_fd > 0) {
    uint32_t hfd = 0;
    int rc = rv_bpf_fd_from_guest((uint32_t)a->map_token_fd, &hfd);
    if (rc != 0)
      return rc;
    a->map_token_fd = (int32_t)hfd;
  }
  if (a->excl_prog_hash != 0 || a->excl_prog_hash_size != 0) {
    void *p = NULL;
    int rc =
        rv_bpf_guest_u64_ptr(a->excl_prog_hash, a->excl_prog_hash_size, &p);
    if (rc != 0)
      return rc;
    a->excl_prog_hash = (uint64_t)(uintptr_t)p;
  }
  uint32_t mtype = a->map_type;
  uint32_t ksz = a->key_size;
  uint32_t vsz = a->value_size;
  long r = C2_LX3(__NR_bpf, BPF_MAP_CREATE, a, sz);
  int gfd = rv_bpf_wrap_fd(r);
  if (gfd >= 0)
    rv_guest_fd_set_bpf_map(gfd, mtype, ksz, vsz);
  return gfd;
}

static int64_t bpf_map_elem(int cmd, union rv_bpf_attr *a, uint32_t sz) {
  int guest_fd = (int)a->map_fd;
  int host_fd = rv_guest_fd_host_of(guest_fd);
  if (host_fd < 0)
    return -EBADF;
  uint32_t map_type = 0, key_size = 0, value_size = 0;
  int rc = rv_bpf_resolve_map_meta(guest_fd, host_fd, &map_type, &key_size,
                                   &value_size);
  if (rc != 0)
    return rc;
  uint32_t val_stride = 0;
  rc = rv_bpf_map_val_stride(map_type, value_size, &val_stride);
  if (rc != 0)
    return rc;

  void *keyp = NULL;
  if (a->key != 0) {
    uint32_t klen = key_size > 0 ? key_size : 4u;
    rc = rv_bpf_guest_u64_ptr(a->key, klen, &keyp);
    if (rc != 0)
      return rc;
  } else if (cmd != BPF_MAP_GET_NEXT_KEY && key_size != 0) {
    return -EFAULT;
  }

  void *valp = NULL;
  uint64_t fd_val64 = 0;
  uint32_t fd_val32 = 0;
  if (cmd == BPF_MAP_GET_NEXT_KEY) {
    rc = rv_bpf_guest_u64_ptr(a->next_key, key_size, &valp);
    if (rc != 0)
      return rc;
  } else if (cmd != BPF_MAP_DELETE_ELEM) {
    rc = rv_bpf_guest_u64_ptr(a->value, val_stride, &valp);
    if (rc != 0)
      return rc;
    if (cmd == BPF_MAP_UPDATE_ELEM && rv_bpf_map_value_is_fd(map_type)) {
      if (value_size == 4u) {
        uint32_t gval = rvvm_le32(valp);
        rc = rv_bpf_fd_from_guest(gval, &fd_val32);
        if (rc != 0)
          return rc;
        valp = &fd_val32;
      } else if (value_size == 8u) {
        uint64_t gval = (uint64_t)rvvm_le64(valp);
        if (gval > UINT32_MAX)
          return -EBADF;
        uint32_t hval = 0;
        rc = rv_bpf_fd_from_guest((uint32_t)gval, &hval);
        if (rc != 0)
          return rc;
        fd_val64 = hval;
        valp = &fd_val64;
      }
    }
  }

  a->map_fd = (uint32_t)host_fd;
  a->key = (uint64_t)(uintptr_t)keyp;
  if (cmd == BPF_MAP_GET_NEXT_KEY)
    a->next_key = (uint64_t)(uintptr_t)valp;
  else if (cmd != BPF_MAP_DELETE_ELEM)
    a->value = (uint64_t)(uintptr_t)valp;
  return C2_LX3(__NR_bpf, cmd, a, sz);
}

static int64_t bpf_map_batch(int cmd, union rv_bpf_attr *a, uint32_t gattr,
                             uint32_t sz) {
  int guest_fd = (int)a->batch.map_fd;
  int host_fd = rv_guest_fd_host_of(guest_fd);
  if (host_fd < 0)
    return -EBADF;
  uint32_t map_type = 0, key_size = 0, value_size = 0;
  int rc = rv_bpf_resolve_map_meta(guest_fd, host_fd, &map_type, &key_size,
                                   &value_size);
  if (rc != 0)
    return rc;
  uint32_t val_stride = 0;
  rc = rv_bpf_map_val_stride(map_type, value_size, &val_stride);
  if (rc != 0)
    return rc;

  uint32_t cnt = a->batch.count;
  uint32_t keys_bytes = 0, vals_bytes = 0;
  if (rv_bpf_mul_u32(cnt, key_size, &keys_bytes) != 0 ||
      rv_bpf_mul_u32(cnt, val_stride, &vals_bytes) != 0 ||
      keys_bytes > RV_BPF_MAX_BATCH_BYTES ||
      vals_bytes > RV_BPF_MAX_BATCH_BYTES)
    return -EINVAL;

  void *in_b = NULL, *out_b = NULL, *keys_p = NULL, *vals_p = NULL;
  uint32_t tok_sz = key_size > 4u ? key_size : 4u;
  if (a->batch.in_batch != 0) {
    rc = rv_bpf_guest_u64_ptr(a->batch.in_batch, tok_sz, &in_b);
    if (rc != 0)
      return rc;
  }
  if (a->batch.out_batch != 0) {
    rc = rv_bpf_guest_u64_ptr(a->batch.out_batch, tok_sz, &out_b);
    if (rc != 0)
      return rc;
  }
  if (cnt > 0 && key_size > 0) {
    rc = rv_bpf_guest_u64_ptr(a->batch.keys, keys_bytes, &keys_p);
    if (rc != 0)
      return rc;
  }
  void *tmp_vals = NULL;
  size_t tmp_vals_len = 0;
  if (cmd != BPF_MAP_DELETE_BATCH && cnt > 0 && val_stride > 0) {
    rc = rv_bpf_guest_u64_ptr(a->batch.values, vals_bytes, &vals_p);
    if (rc != 0)
      return rc;
    if (cmd == BPF_MAP_UPDATE_BATCH && rv_bpf_map_value_is_fd(map_type) &&
        (value_size == 4u || value_size == 8u)) {
      tmp_vals = rv_tmp_alloc(vals_bytes, &tmp_vals_len);
      if (tmp_vals == NULL)
        return -ENOMEM;
      const uint8_t *src = vals_p;
      uint8_t *dst = tmp_vals;
      for (uint32_t i = 0; i < cnt; i++) {
        uint64_t gval = value_size == 4u ? (uint64_t)rvvm_le32(src + i * 4u)
                                         : (uint64_t)rvvm_le64(src + i * 8u);
        uint32_t hval = 0;
        if (gval > UINT32_MAX ||
            rv_bpf_fd_from_guest((uint32_t)gval, &hval) != 0) {
          rv_tmp_free(tmp_vals, tmp_vals_len);
          return -EBADF;
        }
        if (value_size == 4u)
          rvvm_memcpy(dst + i * 4u, &hval, 4);
        else {
          uint64_t h64 = hval;
          rvvm_memcpy(dst + i * 8u, &h64, 8);
        }
      }
      vals_p = tmp_vals;
    }
  }

  a->batch.map_fd = (uint32_t)host_fd;
  a->batch.in_batch = (uint64_t)(uintptr_t)in_b;
  a->batch.out_batch = (uint64_t)(uintptr_t)out_b;
  a->batch.keys = (uint64_t)(uintptr_t)keys_p;
  a->batch.values = (uint64_t)(uintptr_t)vals_p;
  long r = C2_LX3(__NR_bpf, cmd, a, sz);
  rv_tmp_free(tmp_vals, tmp_vals_len);
  rv_bpf_wb_u32(gattr, sz, offsetof(union rv_bpf_attr, batch.count),
                a->batch.count);
  return r;
}

static int64_t bpf_prog_load(union rv_bpf_attr *a, uint32_t gattr,
                             uint32_t sz) {
  uint32_t cnt = a->insn_cnt;
  if (cnt == 0 || cnt > RV_BPF_MAX_INSNS)
    return -EINVAL;
  uint32_t insn_bytes = 0;
  if (rv_bpf_mul_u32(cnt, (uint32_t)sizeof(struct bpf_insn), &insn_bytes) != 0)
    return -EINVAL;
  void *ginsns = NULL;
  int rc = rv_bpf_guest_u64_ptr(a->insns, insn_bytes, &ginsns);
  if (rc != 0)
    return rc;

  char lic[RV_BPF_LIC_MAX];
  rc = rv_bpf_guest_str(a->license, lic, sizeof(lic));
  if (rc != 0)
    return rc;

  void *logp = NULL;
  if (a->log_buf != 0 || a->log_size != 0) {
    rc = rv_bpf_guest_u64_ptr(a->log_buf, a->log_size, &logp);
    if (rc != 0)
      return rc;
  }
  void *finfo = NULL;
  if (a->func_info != 0 || a->func_info_cnt != 0) {
    uint32_t flen = 0;
    if (rv_bpf_mul_u32(a->func_info_cnt, a->func_info_rec_size, &flen) != 0)
      return -EINVAL;
    rc = rv_bpf_guest_u64_ptr(a->func_info, flen, &finfo);
    if (rc != 0)
      return rc;
  }
  void *linfo = NULL;
  if (a->line_info != 0 || a->line_info_cnt != 0) {
    uint32_t llen = 0;
    if (rv_bpf_mul_u32(a->line_info_cnt, a->line_info_rec_size, &llen) != 0)
      return -EINVAL;
    rc = rv_bpf_guest_u64_ptr(a->line_info, llen, &linfo);
    if (rc != 0)
      return rc;
  }
  void *crelos = NULL;
  if (a->core_relos != 0 || a->core_relo_cnt != 0) {
    uint32_t clen = 0;
    if (rv_bpf_mul_u32(a->core_relo_cnt, a->core_relo_rec_size, &clen) != 0)
      return -EINVAL;
    rc = rv_bpf_guest_u64_ptr(a->core_relos, clen, &crelos);
    if (rc != 0)
      return rc;
  }
  void *sigp = NULL;
  if (a->signature != 0 || a->signature_size != 0) {
    rc = rv_bpf_guest_u64_ptr(a->signature, a->signature_size, &sigp);
    if (rc != 0)
      return rc;
  }
  if (a->prog_btf_fd != 0) {
    rc = rv_bpf_fd_from_guest(a->prog_btf_fd, &a->prog_btf_fd);
    if (rc != 0)
      return rc;
  }
  if (a->attach_prog_fd != 0) {
    rc = rv_bpf_fd_from_guest(a->attach_prog_fd, &a->attach_prog_fd);
    if (rc != 0)
      return rc;
  }
  if ((a->prog_flags & RV_BPF_F_TOKEN_FD) != 0 && a->prog_token_fd > 0) {
    uint32_t hfd = 0;
    rc = rv_bpf_fd_from_guest((uint32_t)a->prog_token_fd, &hfd);
    if (rc != 0)
      return rc;
    a->prog_token_fd = (int32_t)hfd;
  }

  /* Copy BPF bytecode so LD_IMM64 pseudo map-FD immediates can be relocated
   * from guest FDs to host FDs without mutating guest RAM. */
  struct bpf_insn stack_insns[RV_BPF_STACK_INSNS];
  struct bpf_insn *insns = stack_insns;
  size_t insns_map_len = 0;
  if (cnt > RV_BPF_STACK_INSNS) {
    insns = rv_tmp_alloc(insn_bytes, &insns_map_len);
    if (insns == NULL)
      return -ENOMEM;
  }
  rvvm_memcpy(insns, ginsns, insn_bytes);

  uint32_t needed_fd_array = a->fd_array_cnt;
  for (uint32_t i = 0; i < cnt; i++) {
    if (insns[i].code != RV_BPF_LD_IMM64)
      continue;
    if (insns[i].src_reg == BPF_PSEUDO_MAP_FD ||
        insns[i].src_reg == BPF_PSEUDO_MAP_VALUE) {
      int hfd = rv_guest_fd_host_of(insns[i].imm);
      if (hfd < 0) {
        rv_tmp_free(insns_map_len ? insns : NULL, insns_map_len);
        return -EBADF;
      }
      insns[i].imm = hfd;
    } else if (insns[i].src_reg == BPF_PSEUDO_MAP_IDX ||
               insns[i].src_reg == BPF_PSEUDO_MAP_IDX_VALUE) {
      if (insns[i].imm < 0 || (uint32_t)insns[i].imm >= RV_BPF_MAX_FD_ARRAY) {
        rv_tmp_free(insns_map_len ? insns : NULL, insns_map_len);
        return -EINVAL;
      }
      if ((uint32_t)insns[i].imm + 1u > needed_fd_array)
        needed_fd_array = (uint32_t)insns[i].imm + 1u;
    }
    i++; /* LD_IMM64 occupies two 8-byte instruction slots */
  }

  uint32_t *fd_arr = NULL;
  size_t fd_arr_map_len = 0;
  if (a->fd_array != 0 && needed_fd_array > 0) {
    if (needed_fd_array > RV_BPF_MAX_FD_ARRAY) {
      rv_tmp_free(insns_map_len ? insns : NULL, insns_map_len);
      return -EINVAL;
    }
    void *garr = NULL;
    rc = rv_bpf_guest_u64_ptr(a->fd_array, needed_fd_array * 4u, &garr);
    if (rc != 0) {
      rv_tmp_free(insns_map_len ? insns : NULL, insns_map_len);
      return rc;
    }
    fd_arr = rv_tmp_alloc(needed_fd_array * 4u, &fd_arr_map_len);
    if (fd_arr == NULL) {
      rv_tmp_free(insns_map_len ? insns : NULL, insns_map_len);
      return -ENOMEM;
    }
    for (uint32_t i = 0; i < needed_fd_array; i++) {
      uint32_t gfd = rvvm_le32((const uint8_t *)garr + i * 4u);
      int hfd = rv_guest_fd_host_of((int)gfd);
      if (hfd < 0) {
        rv_tmp_free(fd_arr, fd_arr_map_len);
        rv_tmp_free(insns_map_len ? insns : NULL, insns_map_len);
        return -EBADF;
      }
      fd_arr[i] = (uint32_t)hfd;
    }
  } else if (a->fd_array != 0) {
    rv_tmp_free(insns_map_len ? insns : NULL, insns_map_len);
    return -EINVAL;
  }

  a->insns = (uint64_t)(uintptr_t)insns;
  a->license = (uint64_t)(uintptr_t)lic;
  a->log_buf = (uint64_t)(uintptr_t)logp;
  a->func_info = (uint64_t)(uintptr_t)finfo;
  a->line_info = (uint64_t)(uintptr_t)linfo;
  a->core_relos = (uint64_t)(uintptr_t)crelos;
  a->signature = (uint64_t)(uintptr_t)sigp;
  a->fd_array = (uint64_t)(uintptr_t)fd_arr;

  long r = C2_LX3(__NR_bpf, BPF_PROG_LOAD, a, sz);
  rv_tmp_free(fd_arr, fd_arr_map_len);
  rv_tmp_free(insns_map_len ? insns : NULL, insns_map_len);
  rv_bpf_wb_u32(gattr, sz, offsetof(union rv_bpf_attr, log_true_size),
                a->log_true_size);
  return rv_bpf_wrap_fd(r);
}

static int64_t bpf_obj_pin_get(int cmd, union rv_bpf_attr *a, uint32_t sz) {
  char path[RVVM_PATH_MAX];
  int rc = rv_bpf_guest_str(a->pathname, path, sizeof(path));
  if (rc != 0)
    return rc;
  a->pathname = (uint64_t)(uintptr_t)path;
  if (cmd == BPF_OBJ_PIN) {
    rc = rv_bpf_fd_from_guest(a->bpf_fd, &a->bpf_fd);
    if (rc != 0)
      return rc;
  }
  if ((a->file_flags & RV_BPF_F_PATH_FD) != 0) {
    uint32_t hfd = 0;
    rc = rv_bpf_fd_from_guest((uint32_t)a->path_fd, &hfd);
    if (rc != 0)
      return rc;
    a->path_fd = (int32_t)hfd;
  }
  long r = C2_LX3(__NR_bpf, cmd, a, sz);
  return cmd == BPF_OBJ_GET ? rv_bpf_wrap_fd(r) : r;
}

static int64_t bpf_prog_attach_detach(int cmd, union rv_bpf_attr *a,
                                      uint32_t sz) {
  int rc;
  if (!rv_bpf_attach_uses_ifindex(a->attach_type) && a->target_fd != 0) {
    rc = rv_bpf_fd_from_guest(a->target_fd, &a->target_fd);
    if (rc != 0)
      return rc;
  }
  if (cmd == BPF_PROG_ATTACH || a->attach_bpf_fd != 0) {
    rc = rv_bpf_fd_from_guest(a->attach_bpf_fd, &a->attach_bpf_fd);
    if (rc != 0)
      return rc;
  }
  if (cmd == BPF_PROG_ATTACH && (a->attach_flags & BPF_F_REPLACE) != 0) {
    rc = rv_bpf_fd_from_guest(a->replace_bpf_fd, &a->replace_bpf_fd);
    if (rc != 0)
      return rc;
  }
  if ((a->attach_flags & (RV_BPF_F_BEFORE | RV_BPF_F_AFTER)) != 0 &&
      (a->attach_flags & RV_BPF_F_ID) == 0 && a->relative_fd != 0) {
    rc = rv_bpf_fd_from_guest(a->relative_fd, &a->relative_fd);
    if (rc != 0)
      return rc;
  }
  return C2_LX3(__NR_bpf, cmd, a, sz);
}

static int64_t bpf_prog_test_run(union rv_bpf_attr *a, uint32_t gattr,
                                 uint32_t sz) {
  int rc = rv_bpf_fd_from_guest(a->test.prog_fd, &a->test.prog_fd);
  if (rc != 0)
    return rc;
  void *din = NULL, *dout = NULL, *cin = NULL, *cout = NULL;
  if (a->test.data_in != 0 || a->test.data_size_in != 0) {
    rc = rv_bpf_guest_u64_ptr(a->test.data_in, a->test.data_size_in, &din);
    if (rc != 0)
      return rc;
  }
  if (a->test.data_out != 0 || a->test.data_size_out != 0) {
    rc = rv_bpf_guest_u64_ptr(a->test.data_out, a->test.data_size_out, &dout);
    if (rc != 0)
      return rc;
  }
  if (a->test.ctx_in != 0 || a->test.ctx_size_in != 0) {
    rc = rv_bpf_guest_u64_ptr(a->test.ctx_in, a->test.ctx_size_in, &cin);
    if (rc != 0)
      return rc;
  }
  if (a->test.ctx_out != 0 || a->test.ctx_size_out != 0) {
    rc = rv_bpf_guest_u64_ptr(a->test.ctx_out, a->test.ctx_size_out, &cout);
    if (rc != 0)
      return rc;
  }
  a->test.data_in = (uint64_t)(uintptr_t)din;
  a->test.data_out = (uint64_t)(uintptr_t)dout;
  a->test.ctx_in = (uint64_t)(uintptr_t)cin;
  a->test.ctx_out = (uint64_t)(uintptr_t)cout;
  long r = C2_LX3(__NR_bpf, BPF_PROG_TEST_RUN, a, sz);
  rv_bpf_wb_u32(gattr, sz, offsetof(union rv_bpf_attr, test.retval),
                a->test.retval);
  rv_bpf_wb_u32(gattr, sz, offsetof(union rv_bpf_attr, test.data_size_out),
                a->test.data_size_out);
  rv_bpf_wb_u32(gattr, sz, offsetof(union rv_bpf_attr, test.duration),
                a->test.duration);
  rv_bpf_wb_u32(gattr, sz, offsetof(union rv_bpf_attr, test.ctx_size_out),
                a->test.ctx_size_out);
  return r;
}

static int64_t bpf_obj_get_info(union rv_bpf_attr *a, uint32_t gattr,
                                uint32_t sz) {
  int rc = rv_bpf_fd_from_guest(a->info.bpf_fd, &a->info.bpf_fd);
  if (rc != 0)
    return rc;
  uint32_t ilen = a->info.info_len;
  if (ilen > RV_BPF_MAX_INFO_LEN)
    return -EINVAL;
  void *ginfo = NULL;
  if (ilen > 0) {
    rc = rv_bpf_guest_u64_ptr(a->info.info, ilen, &ginfo);
    if (rc != 0)
      return rc;
    /* Reject non-zero input structs so untranslated nested user pointers inside
     * bpf_prog_info/bpf_btf_info can never reach the host kernel. */
    const uint8_t *b = ginfo;
    for (uint32_t i = 0; i < ilen; i++) {
      if (b[i] != 0)
        return -EINVAL;
    }
  }
  uint8_t local[RV_BPF_MAX_INFO_LEN];
  if (ilen > 0)
    rvvm_memzero(local, ilen);
  a->info.info = ilen > 0 ? (uint64_t)(uintptr_t)local : 0;
  long r = C2_LX3(__NR_bpf, BPF_OBJ_GET_INFO_BY_FD, a, sz);
  if (!c2_linux_is_err(r)) {
    uint32_t out_len = a->info.info_len < ilen ? a->info.info_len : ilen;
    if (out_len > 0)
      rvvm_memcpy(ginfo, local, out_len);
    rv_bpf_wb_u32(gattr, sz, offsetof(union rv_bpf_attr, info.info_len),
                  a->info.info_len);
  }
  return r;
}

static int64_t bpf_prog_query(union rv_bpf_attr *a, uint32_t gattr,
                              uint32_t sz) {
  int rc;
  if (!rv_bpf_attach_uses_ifindex(a->query.attach_type) &&
      a->query.target_fd != 0) {
    rc = rv_bpf_fd_from_guest(a->query.target_fd, &a->query.target_fd);
    if (rc != 0)
      return rc;
  }
  uint32_t arr_bytes = 0;
  if (rv_bpf_mul_u32(a->query.prog_cnt, 4u, &arr_bytes) != 0)
    return -EINVAL;
  void *pids = NULL, *pflags = NULL, *lids = NULL, *lflags = NULL;
  if (a->query.prog_ids != 0) {
    rc = rv_bpf_guest_u64_ptr(a->query.prog_ids, arr_bytes, &pids);
    if (rc != 0)
      return rc;
  }
  if (a->query.prog_attach_flags != 0) {
    rc = rv_bpf_guest_u64_ptr(a->query.prog_attach_flags, arr_bytes, &pflags);
    if (rc != 0)
      return rc;
  }
  if (a->query.link_ids != 0) {
    rc = rv_bpf_guest_u64_ptr(a->query.link_ids, arr_bytes, &lids);
    if (rc != 0)
      return rc;
  }
  if (a->query.link_attach_flags != 0) {
    rc = rv_bpf_guest_u64_ptr(a->query.link_attach_flags, arr_bytes, &lflags);
    if (rc != 0)
      return rc;
  }
  a->query.prog_ids = (uint64_t)(uintptr_t)pids;
  a->query.prog_attach_flags = (uint64_t)(uintptr_t)pflags;
  a->query.link_ids = (uint64_t)(uintptr_t)lids;
  a->query.link_attach_flags = (uint64_t)(uintptr_t)lflags;
  long r = C2_LX3(__NR_bpf, BPF_PROG_QUERY, a, sz);
  rv_bpf_wb_u32(gattr, sz, offsetof(union rv_bpf_attr, query.attach_flags),
                a->query.attach_flags);
  rv_bpf_wb_u32(gattr, sz, offsetof(union rv_bpf_attr, query.prog_cnt),
                a->query.prog_cnt);
  rv_bpf_wb_u64(gattr, sz, offsetof(union rv_bpf_attr, query.revision),
                a->query.revision);
  return r;
}

static int64_t bpf_btf_load(union rv_bpf_attr *a, uint32_t gattr, uint32_t sz) {
  void *btfp = NULL, *logp = NULL;
  int rc = rv_bpf_guest_u64_ptr(a->btf, a->btf_size, &btfp);
  if (rc != 0)
    return rc;
  if (a->btf_log_buf != 0 || a->btf_log_size != 0) {
    rc = rv_bpf_guest_u64_ptr(a->btf_log_buf, a->btf_log_size, &logp);
    if (rc != 0)
      return rc;
  }
  if ((a->btf_flags & RV_BPF_F_TOKEN_FD) != 0 && a->btf_token_fd > 0) {
    uint32_t hfd = 0;
    rc = rv_bpf_fd_from_guest((uint32_t)a->btf_token_fd, &hfd);
    if (rc != 0)
      return rc;
    a->btf_token_fd = (int32_t)hfd;
  }
  a->btf = (uint64_t)(uintptr_t)btfp;
  a->btf_log_buf = (uint64_t)(uintptr_t)logp;
  long r = C2_LX3(__NR_bpf, BPF_BTF_LOAD, a, sz);
  rv_bpf_wb_u32(gattr, sz, offsetof(union rv_bpf_attr, btf_log_true_size),
                a->btf_log_true_size);
  return rv_bpf_wrap_fd(r);
}

static int64_t bpf_link_create(union rv_bpf_attr *a, uint32_t sz) {
  int rc =
      rv_bpf_fd_from_guest(a->link_create.prog_fd, &a->link_create.prog_fd);
  if (rc != 0)
    return rc;
  uint32_t at = a->link_create.attach_type;
  if (!rv_bpf_attach_uses_ifindex(at) && at != RV_BPF_ATTACH_NETFILTER &&
      a->link_create.target_fd != 0) {
    rc = rv_bpf_fd_from_guest(a->link_create.target_fd,
                              &a->link_create.target_fd);
    if (rc != 0)
      return rc;
  }

  char upath[RVVM_PATH_MAX];
  if (at == BPF_TRACE_ITER) {
    if (a->link_create.iter_info != 0 || a->link_create.iter_info_len != 0) {
      void *ip = NULL;
      rc = rv_bpf_guest_u64_ptr(a->link_create.iter_info,
                                a->link_create.iter_info_len, &ip);
      if (rc != 0)
        return rc;
      a->link_create.iter_info = (uint64_t)(uintptr_t)ip;
    }
  } else if (at == RV_BPF_ATTACH_TRACE_KPROBE_MULTI ||
             at == RV_BPF_ATTACH_TRACE_KPROBE_SESSION) {
    if (a->link_create.kprobe_multi.syms != 0)
      return -ENOSYS;
    uint32_t bytes = 0;
    if (rv_bpf_mul_u32(a->link_create.kprobe_multi.cnt, 8u, &bytes) != 0)
      return -EINVAL;
    void *addrs = NULL, *cookies = NULL;
    if (a->link_create.kprobe_multi.addrs != 0) {
      rc = rv_bpf_guest_u64_ptr(a->link_create.kprobe_multi.addrs, bytes,
                                &addrs);
      if (rc != 0)
        return rc;
    }
    if (a->link_create.kprobe_multi.cookies != 0) {
      rc = rv_bpf_guest_u64_ptr(a->link_create.kprobe_multi.cookies, bytes,
                                &cookies);
      if (rc != 0)
        return rc;
    }
    a->link_create.kprobe_multi.addrs = (uint64_t)(uintptr_t)addrs;
    a->link_create.kprobe_multi.cookies = (uint64_t)(uintptr_t)cookies;
  } else if (at == RV_BPF_ATTACH_TRACE_UPROBE_MULTI ||
             at == RV_BPF_ATTACH_TRACE_UPROBE_SESSION) {
    rc = rv_bpf_guest_str(a->link_create.uprobe_multi.path, upath,
                          sizeof(upath));
    if (rc != 0)
      return rc;
    uint32_t bytes = 0;
    if (rv_bpf_mul_u32(a->link_create.uprobe_multi.cnt, 8u, &bytes) != 0)
      return -EINVAL;
    void *offs = NULL, *refs = NULL, *cookies = NULL;
    if (a->link_create.uprobe_multi.offsets != 0) {
      rc = rv_bpf_guest_u64_ptr(a->link_create.uprobe_multi.offsets, bytes,
                                &offs);
      if (rc != 0)
        return rc;
    }
    if (a->link_create.uprobe_multi.ref_ctr_offsets != 0) {
      rc = rv_bpf_guest_u64_ptr(a->link_create.uprobe_multi.ref_ctr_offsets,
                                bytes, &refs);
      if (rc != 0)
        return rc;
    }
    if (a->link_create.uprobe_multi.cookies != 0) {
      rc = rv_bpf_guest_u64_ptr(a->link_create.uprobe_multi.cookies, bytes,
                                &cookies);
      if (rc != 0)
        return rc;
    }
    a->link_create.uprobe_multi.path = (uint64_t)(uintptr_t)upath;
    a->link_create.uprobe_multi.offsets = (uint64_t)(uintptr_t)offs;
    a->link_create.uprobe_multi.ref_ctr_offsets = (uint64_t)(uintptr_t)refs;
    a->link_create.uprobe_multi.cookies = (uint64_t)(uintptr_t)cookies;
  } else if ((at == RV_BPF_ATTACH_TCX_INGRESS ||
              at == RV_BPF_ATTACH_TCX_EGRESS ||
              at == RV_BPF_ATTACH_NETKIT_PRIMARY ||
              at == RV_BPF_ATTACH_NETKIT_PEER) &&
             (a->link_create.flags & (RV_BPF_F_BEFORE | RV_BPF_F_AFTER)) != 0 &&
             (a->link_create.flags & RV_BPF_F_ID) == 0 &&
             a->link_create.tcx.relative_fd != 0) {
    rc = rv_bpf_fd_from_guest(a->link_create.tcx.relative_fd,
                              &a->link_create.tcx.relative_fd);
    if (rc != 0)
      return rc;
  }

  return rv_bpf_wrap_fd(C2_LX3(__NR_bpf, BPF_LINK_CREATE, a, sz));
}

/* ---- Entry points -------------------------------------------------------- */

int64_t rv_gate_bpf(const uint32_t args[6]) {
  int cmd = (int)args[0];
  uint32_t gattr = args[1];
  uint32_t sz = args[2];
  if (sz == 0 || sz > sizeof(union rv_bpf_attr))
    return -EINVAL;
  const void *src = rvvm_guest_ptr(gattr, sz);
  if (src == NULL)
    return -EFAULT;
  union rv_bpf_attr attr;
  rvvm_memzero(&attr, sizeof(attr));
  rvvm_memcpy(&attr, src, sz);

  switch (cmd) {
  case BPF_MAP_CREATE:
    return bpf_map_create(&attr, sz);
  case BPF_MAP_LOOKUP_ELEM:
  case BPF_MAP_UPDATE_ELEM:
  case BPF_MAP_DELETE_ELEM:
  case BPF_MAP_GET_NEXT_KEY:
  case BPF_MAP_LOOKUP_AND_DELETE_ELEM:
    return bpf_map_elem(cmd, &attr, sz);
  case BPF_MAP_FREEZE: {
    int rc = rv_bpf_fd_from_guest(attr.map_fd, &attr.map_fd);
    return rc != 0 ? rc : C2_LX3(__NR_bpf, cmd, &attr, sz);
  }
  case BPF_MAP_LOOKUP_BATCH:
  case BPF_MAP_LOOKUP_AND_DELETE_BATCH:
  case BPF_MAP_UPDATE_BATCH:
  case BPF_MAP_DELETE_BATCH:
    return bpf_map_batch(cmd, &attr, gattr, sz);
  case BPF_PROG_LOAD:
    return bpf_prog_load(&attr, gattr, sz);
  case BPF_OBJ_PIN:
  case BPF_OBJ_GET:
    return bpf_obj_pin_get(cmd, &attr, sz);
  case BPF_PROG_ATTACH:
  case BPF_PROG_DETACH:
    return bpf_prog_attach_detach(cmd, &attr, sz);
  case BPF_PROG_TEST_RUN:
    return bpf_prog_test_run(&attr, gattr, sz);
  case BPF_PROG_GET_NEXT_ID:
  case BPF_MAP_GET_NEXT_ID:
  case BPF_BTF_GET_NEXT_ID:
  case BPF_LINK_GET_NEXT_ID: {
    long r = C2_LX3(__NR_bpf, cmd, &attr, sz);
    if (!c2_linux_is_err(r))
      rv_bpf_wb_u32(gattr, sz, offsetof(union rv_bpf_attr, next_id),
                    attr.next_id);
    return r;
  }
  case BPF_PROG_GET_FD_BY_ID:
  case BPF_MAP_GET_FD_BY_ID:
  case BPF_BTF_GET_FD_BY_ID:
  case BPF_LINK_GET_FD_BY_ID: {
    if ((attr.open_flags & RV_BPF_F_TOKEN_FD) != 0 &&
        attr.fd_by_id_token_fd > 0) {
      uint32_t hfd = 0;
      int rc = rv_bpf_fd_from_guest((uint32_t)attr.fd_by_id_token_fd, &hfd);
      if (rc != 0)
        return rc;
      attr.fd_by_id_token_fd = (int32_t)hfd;
    }
    return rv_bpf_wrap_fd(C2_LX3(__NR_bpf, cmd, &attr, sz));
  }
  case BPF_OBJ_GET_INFO_BY_FD:
    return bpf_obj_get_info(&attr, gattr, sz);
  case BPF_PROG_QUERY:
    return bpf_prog_query(&attr, gattr, sz);
  case BPF_RAW_TRACEPOINT_OPEN: {
    char name[RVVM_PATH_MAX];
    const char *np = NULL;
    if (attr.raw_tracepoint.name != 0) {
      int rc = rv_bpf_guest_str(attr.raw_tracepoint.name, name, sizeof(name));
      if (rc != 0)
        return rc;
      np = name;
    }
    int rc = rv_bpf_fd_from_guest(attr.raw_tracepoint.prog_fd,
                                  &attr.raw_tracepoint.prog_fd);
    if (rc != 0)
      return rc;
    attr.raw_tracepoint.name = (uint64_t)(uintptr_t)np;
    return rv_bpf_wrap_fd(C2_LX3(__NR_bpf, cmd, &attr, sz));
  }
  case BPF_BTF_LOAD:
    return bpf_btf_load(&attr, gattr, sz);
  case BPF_TASK_FD_QUERY: {
    void *bp = NULL;
    if (attr.task_fd_query.buf != 0 || attr.task_fd_query.buf_len != 0) {
      int rc = rv_bpf_guest_u64_ptr(attr.task_fd_query.buf,
                                    attr.task_fd_query.buf_len, &bp);
      if (rc != 0)
        return rc;
    }
    attr.task_fd_query.buf = (uint64_t)(uintptr_t)bp;
    long r = C2_LX3(__NR_bpf, cmd, &attr, sz);
    if (!c2_linux_is_err(r)) {
      rv_bpf_wb_u32(gattr, sz,
                    offsetof(union rv_bpf_attr, task_fd_query.buf_len),
                    attr.task_fd_query.buf_len);
      rv_bpf_wb_u32(gattr, sz,
                    offsetof(union rv_bpf_attr, task_fd_query.prog_id),
                    attr.task_fd_query.prog_id);
      rv_bpf_wb_u32(gattr, sz,
                    offsetof(union rv_bpf_attr, task_fd_query.fd_type),
                    attr.task_fd_query.fd_type);
      rv_bpf_wb_u64(gattr, sz,
                    offsetof(union rv_bpf_attr, task_fd_query.probe_offset),
                    attr.task_fd_query.probe_offset);
      rv_bpf_wb_u64(gattr, sz,
                    offsetof(union rv_bpf_attr, task_fd_query.probe_addr),
                    attr.task_fd_query.probe_addr);
    }
    return r;
  }
  case BPF_LINK_CREATE:
    return bpf_link_create(&attr, sz);
  case BPF_LINK_UPDATE: {
    int rc = rv_bpf_fd_from_guest(attr.link_update.link_fd,
                                  &attr.link_update.link_fd);
    if (rc != 0)
      return rc;
    rc = rv_bpf_fd_from_guest(attr.link_update.new_prog_fd,
                              &attr.link_update.new_prog_fd);
    if (rc != 0)
      return rc;
    if ((attr.link_update.flags & BPF_F_REPLACE) != 0) {
      rc = rv_bpf_fd_from_guest(attr.link_update.old_prog_fd,
                                &attr.link_update.old_prog_fd);
      if (rc != 0)
        return rc;
    }
    return C2_LX3(__NR_bpf, cmd, &attr, sz);
  }
  case BPF_LINK_DETACH: {
    int rc = rv_bpf_fd_from_guest(attr.link_detach.link_fd,
                                  &attr.link_detach.link_fd);
    return rc != 0 ? rc : C2_LX3(__NR_bpf, cmd, &attr, sz);
  }
  case BPF_ENABLE_STATS:
    return rv_bpf_wrap_fd(C2_LX3(__NR_bpf, cmd, &attr, sz));
  case BPF_ITER_CREATE: {
    int rc = rv_bpf_fd_from_guest(attr.iter_create.link_fd,
                                  &attr.iter_create.link_fd);
    if (rc != 0)
      return rc;
    return rv_bpf_wrap_fd(C2_LX3(__NR_bpf, cmd, &attr, sz));
  }
  case BPF_PROG_BIND_MAP: {
    int rc = rv_bpf_fd_from_guest(attr.prog_bind_map.prog_fd,
                                  &attr.prog_bind_map.prog_fd);
    if (rc != 0)
      return rc;
    rc = rv_bpf_fd_from_guest(attr.prog_bind_map.map_fd,
                              &attr.prog_bind_map.map_fd);
    if (rc != 0)
      return rc;
    return C2_LX3(__NR_bpf, cmd, &attr, sz);
  }
  case RV_BPF_CMD_TOKEN_CREATE: {
    int rc = rv_bpf_fd_from_guest(attr.token_create.bpffs_fd,
                                  &attr.token_create.bpffs_fd);
    if (rc != 0)
      return rc;
    return rv_bpf_wrap_fd(C2_LX3(__NR_bpf, cmd, &attr, sz));
  }
  default:
    return -EINVAL;
  }
}

int64_t rv_gate_perf_event_open(const uint32_t args[6]) {
  const uint8_t *hdr = rvvm_guest_ptr(args[0], 8);
  if (hdr == NULL)
    return -EFAULT;
  uint32_t asz = rvvm_le32(hdr + 4);
  if (asz == 0)
    asz = PERF_ATTR_SIZE_VER0;
  if (asz < PERF_ATTR_SIZE_VER0 || asz > RV_PERF_ATTR_MAX)
    return -EINVAL;
  const void *src = rvvm_guest_ptr(args[0], asz);
  if (src == NULL)
    return -EFAULT;

  union {
    struct perf_event_attr a;
    uint8_t raw[RV_PERF_ATTR_MAX];
  } attr;
  rvvm_memzero(&attr, sizeof(attr));
  rvvm_memcpy(attr.raw, src, asz);
  attr.a.size = asz;

  /* Dynamic PMUs (kprobe/uprobe, type >= PERF_TYPE_MAX) pass a NUL-terminated
   * symbol or binary path in config1 (kprobe_func / uprobe_path). */
  char probe_str[RVVM_PATH_MAX];
  if (attr.a.type >= PERF_TYPE_MAX && attr.a.config1 != 0) {
    int rc = rv_bpf_guest_str(attr.a.config1, probe_str, sizeof(probe_str));
    if (rc != 0)
      return rc;
    attr.a.config1 = (uint64_t)(uintptr_t)probe_str;
  }

  int group_fd = (int)args[3];
  if (group_fd != -1) {
    group_fd = rv_guest_fd_host_of(group_fd);
    if (group_fd < 0)
      return -EBADF;
  }
  unsigned long flags = (unsigned long)args[4] | PERF_FLAG_FD_CLOEXEC;
  long r = C2_LX5(__NR_perf_event_open, &attr.a, (int)args[1], (int)args[2],
                  group_fd, flags);
  return rv_bpf_wrap_fd(r);
}

int64_t rv_gate_perf_ioctl(int host_fd, uint32_t req, uint32_t arg) {
  switch (req) {
  case PERF_EVENT_IOC_ENABLE:
  case PERF_EVENT_IOC_DISABLE:
  case PERF_EVENT_IOC_RESET:
  case PERF_EVENT_IOC_PAUSE_OUTPUT:
    return C2_LX3(__NR_ioctl, host_fd, req, (unsigned long)arg);
  case PERF_EVENT_IOC_SET_OUTPUT: {
    int out_fd = (int)arg;
    if (out_fd != -1) {
      out_fd = rv_guest_fd_host_of(out_fd);
      if (out_fd < 0)
        return -EBADF;
    }
    return C2_LX3(__NR_ioctl, host_fd, PERF_EVENT_IOC_SET_OUTPUT, out_fd);
  }
  case PERF_EVENT_IOC_SET_BPF: {
    int prog_fd = rv_guest_fd_host_of((int)arg);
    if (prog_fd < 0)
      return -EBADF;
    return C2_LX3(__NR_ioctl, host_fd, PERF_EVENT_IOC_SET_BPF, prog_fd);
  }
  case RV_PERF_EVENT_IOC_ID: {
    if (rvvm_guest_ptr(arg, 8) == NULL)
      return -EFAULT;
    uint64_t id = 0;
    long r = C2_LX3(__NR_ioctl, host_fd, PERF_EVENT_IOC_ID, &id);
    if (!c2_linux_is_err(r))
      rvvm_guest_wr64(arg, id);
    return r;
  }
  default:
    return -EINVAL;
  }
}
