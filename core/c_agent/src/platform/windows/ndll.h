#ifndef C2_WINDOWS_NDLL_H
#define C2_WINDOWS_NDLL_H

#include <stddef.h>
#include <stdint.h>

#define WIN32_LEAN_AND_MEAN
#include <windows.h>

/* DJB2 (seed 1572, case-folded) used for module and export names. */
uint32_t c2_win_hash_ascii(const char *name);
uint32_t c2_win_hash_wide(const WCHAR *name);

/* PEB and process heap for the current thread. */
void *c2_win_peb(void);
HANDLE c2_win_process_heap(void);

/* Resolve a module already loaded in this process. */
void *c2_win_module_find(const char *name);
void *c2_win_module_find_hash(uint32_t hash);

/* Load a module through ntdll's LdrLoadDll, then return its base. The encoded
 * form is a plain byte array and is used when the caller must not retain the
 * module name in the image. */
void *c2_win_module_load(const char *name);
void *c2_win_module_load_xor(uint32_t hash, const uint8_t *name, size_t len,
                             uint8_t key);

/* Load crypt32.dll on demand (certificate store trust-root enumeration). */
void *c2_win_load_crypt32(void);

/* Resolve an export by name, hash or ordinal from a module base. */
void *c2_win_module_symbol(void *base, const char *name, unsigned ordinal);
void *c2_win_module_symbol_hash(void *base, uint32_t hash, unsigned ordinal);

/* Release a module returned by c2_win_module_load*. */
void c2_win_module_release(void *base);

#endif
