#ifndef C2_RVVM_INTERNAL_H
#define C2_RVVM_INTERNAL_H

/*
 * rvvm_internal.h — contract between the portable RV32 VM core and the
 * platform syscall gate.
 *
 * The core owns guest RAM, the ELF loader, the instruction loop and the
 * output buffer. The platform gate owns guest Linux syscalls, host file
 * descriptors and host randomness/identity. Every guest pointer crossing into
 * the gate is validated by the core helpers here.
 */

#include "rvvm.h"
#include "rvvm_abi.h"

#include <stddef.h>
#include <stdint.h>

/* Guest errno values are the Linux RV32 ABI, independent of the host OS. */
#define RVVM_EINVAL 22
#define RVVM_EFAULT 14
#define RVVM_ENOSYS 38
#define RVVM_ENOMEM 12
#define RVVM_ERANGE 34

/* Shared bounds for host/guest strings and the guest environment block. */
#define RVVM_PATH_MAX 1024u
#define RVVM_ENV_MAX (1u << 20)
#define RVVM_ENV_MAX_ENTRIES 4096u

/* ---- core helpers used by the platform gate ---------------------------- */

/* Translate a guest address to a host pointer after bounds checking. */
uint8_t *rvvm_guest_ptr(uint32_t addr, uint32_t len);

/* Copy a NUL-terminated guest path into `out`; returns 0 or -1. */
int rvvm_guest_path(uint32_t addr, char *out, size_t cap);

/* Little-endian guest word accessors; invalid addresses latch a bus fault. */
uint32_t rvvm_le32(const uint8_t *p);
int64_t rvvm_le64(const uint8_t *p);
void rvvm_guest_wr16(uint32_t addr, uint16_t v);
void rvvm_guest_wr32(uint32_t addr, uint32_t v);
void rvvm_guest_wr64(uint32_t addr, uint64_t v);
int64_t rvvm_guest_rd64(uint32_t addr);

/* Guest heap and mmap arena. */
uint32_t rvvm_guest_brk(uint32_t want);
uint32_t rvvm_guest_mmap(uint32_t len);
uint32_t rvvm_guest_mmap_fd(uint32_t len, int prot, int flags, int host_fd,
                            uint64_t off, int *err_out);
void rvvm_guest_munmap(uint32_t addr, uint32_t len);
uint32_t rvvm_guest_mremap(uint32_t old_addr, uint32_t old_len,
                           uint32_t new_len, uint32_t flags, int *err_out);

/* Output capture, error latch and guest exit. */
void rvvm_memzero(void *dst, size_t n);
void rvvm_memcpy(void *dst, const void *src, size_t n);
void rvvm_set_err(const char *msg);
int rvvm_out_append(const void *data, size_t len);
void rvvm_stop(int status);

/* Host bridge primitives called by the guest syscall gate. */
int64_t rvvm_host_read_into_guest(const char *path, uint32_t out_addr,
                                  uint32_t cap);
int64_t rvvm_host_write_from_guest(const char *path, uint32_t src_addr,
                                   uint32_t len);
int64_t rvvm_host_upload_from_guest(uint32_t token_addr, uint32_t path_addr,
                                    uint32_t offset);
int64_t rvvm_host_sha256_to_guest(uint32_t src_addr, uint32_t len,
                                  uint32_t hex_addr, uint32_t hex_cap);
int64_t rvvm_host_relay_from_guest(const char *token, int fd,
                                   uint32_t idle_seconds);
int64_t rvvm_host_list_to_guest(const char *path, uint32_t out_addr,
                                uint32_t cap);

/* ---- platform gate ------------------------------------------------------ */

/* Platform guest RAM backing (non-executable RW arena, plus optional FD-backed
 * MAP_FIXED mappings into guest mmap slots). */
uint8_t *rvvm_platform_ram_alloc(size_t size);
void rvvm_platform_ram_free(uint8_t *ram, size_t size);
int rvvm_platform_ram_map_fd(void *dst, size_t len, int prot, int flags,
                             int host_fd, uint64_t off);
void rvvm_platform_ram_reset_range(void *dst, size_t len);

/* Fill `len` bytes from the host CSPRNG. Returns 0, or -1 on failure. */
int rvvm_platform_random(void *dst, size_t len);

/* Host identity values exposed to the guest through auxv. */
void rvvm_platform_ids(uint32_t *uid, uint32_t *euid, uint32_t *gid,
                       uint32_t *egid);

/* Handle guest ECALL number `nr` with a0..a5; returns the guest result. */
int64_t rvvm_platform_syscall(uint32_t nr, uint32_t a0, uint32_t a1,
                              uint32_t a2, uint32_t a3, uint32_t a4,
                              uint32_t a5);

/* Close guest-owned descriptors at the start and end of every run. */
void rvvm_platform_reset(void);

#ifdef RV_TRACE
const char *rvvm_platform_syscall_name(uint32_t nr);
#endif

#endif /* C2_RVVM_INTERNAL_H */
