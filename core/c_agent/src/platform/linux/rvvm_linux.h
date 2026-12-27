#ifndef C2_PLATFORM_LINUX_RVVM_LINUX_H
#define C2_PLATFORM_LINUX_RVVM_LINUX_H

/*
 * rvvm_linux.h — internal interface between the Linux RVVM syscall gate
 * (rvvm.c) and the Linux eBPF/perf syscall gate (rvvm_bpf.c).
 */

#include "rvvm_internal.h"

#include <stdint.h>

/* Guest file descriptors live in a private table starting at 1024 so a guest
 * can never address or close the agent's own descriptors. */
#define RV_GUEST_FD_BASE 1024
#define RV_GUEST_FD_SLOTS 256

int rv_guest_fd_alloc(int host_fd);
int rv_guest_fd_alloc_from(int host_fd, int min_guest_fd);
int rv_guest_fd_host_of(int guest_fd);
int rv_guest_fd_take(int guest_fd);

/* Per-slot BPF map metadata so map element lookups/updates/batches can
 * strictly bounds-check guest key and value pointers. */
void rv_guest_fd_set_bpf_map(int guest_fd, uint32_t map_type, uint32_t key_size,
                             uint32_t value_size);
int rv_guest_fd_get_bpf_map(int guest_fd, uint32_t *map_type,
                            uint32_t *key_size, uint32_t *value_size);

/* Implemented in rvvm_bpf.c. */
int64_t rv_gate_bpf(const uint32_t a[6]);
int64_t rv_gate_perf_event_open(const uint32_t a[6]);
int64_t rv_gate_perf_ioctl(int host_fd, uint32_t req, uint32_t arg);

#endif /* C2_PLATFORM_LINUX_RVVM_LINUX_H */
