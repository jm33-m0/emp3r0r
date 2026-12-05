/*
 * ndll.c — indirect module lookup for the Windows backend.
 *
 * The beacon does not import LoadLibraryA or GetProcAddress. Module handles
 * come from the PEB loader lists; a missing dependency is loaded through
 * ntdll's LdrLoadDll, whose address is found by parsing ntdll's own export
 * table. Exports are resolved by parsing IMAGE_EXPORT_DIRECTORY directly.
 */

#define WIN32_LEAN_AND_MEAN

#include "ndll.h"

#include <windows.h>

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#ifdef C2_PE_TRACE
#define ND_TRACE(...)                                                          \
  do {                                                                         \
    fprintf(stderr, __VA_ARGS__);                                              \
    fflush(stderr);                                                            \
  } while (0)
#else
#define ND_TRACE(...)                                                          \
  do {                                                                         \
  } while (0)
#endif

typedef struct {
  USHORT Length;
  USHORT MaximumLength;
  PWSTR Buffer;
} UNICODE_STRING;
#include <string.h>

typedef struct {
  LIST_ENTRY InMemoryOrderLinks;
  void *Reserved1[2];
  void *DllBase;
  void *EntryPoint;
  ULONG SizeOfImage;
  UNICODE_STRING FullDllName;
  UNICODE_STRING BaseDllName;
} LDR_DATA_TABLE_ENTRY_LOCAL;

static void *peb(void) {
#ifdef _WIN64
  return (void *)__readgsqword(0x60);
#else
  return (void *)__readfsdword(0x30);
#endif
}

static int name_eq(const UNICODE_STRING *u, const char *ascii) {
  if (u == NULL || u->Buffer == NULL)
    return 0;
  size_t n = u->Length / sizeof(WCHAR);
  size_t want = strlen(ascii);
  if (n != want)
    return 0;
  for (size_t i = 0; i < n; i++) {
    WCHAR a = u->Buffer[i];
    char b = ascii[i];
    if (a >= 'A' && a <= 'Z')
      a = (WCHAR)(a + 32);
    if (b >= 'A' && b <= 'Z')
      b = (char)(b + 32);
    if (a != (WCHAR)b)
      return 0;
  }
  return 1;
}

typedef struct {
  ULONG Length;
  BOOLEAN Initialized;
  PVOID SsHandle;
  LIST_ENTRY InLoadOrderModuleList;
  LIST_ENTRY InMemoryOrderModuleList;
} PEB_LDR_LOCAL;

typedef struct {
#ifdef _WIN64
  BYTE Reserved[0x18];
#else
  BYTE Reserved[0x0c];
#endif
  PEB_LDR_LOCAL *Ldr;
} PEB_LOCAL;

void *c2_win_module_find(const char *name) {
  if (name == NULL || name[0] == '\0')
    return NULL;
  PEB_LOCAL *pe = (PEB_LOCAL *)peb();
  if (pe == NULL || pe->Ldr == NULL)
    return NULL;
  LIST_ENTRY *head = &pe->Ldr->InMemoryOrderModuleList;
  for (LIST_ENTRY *e = head->Flink; e != head; e = e->Flink) {
    LDR_DATA_TABLE_ENTRY_LOCAL *m =
        (LDR_DATA_TABLE_ENTRY_LOCAL *)((char *)e -
                                       offsetof(LDR_DATA_TABLE_ENTRY_LOCAL,
                                                InMemoryOrderLinks));
    if (name_eq(&m->BaseDllName, name))
      return m->DllBase;
  }
  return NULL;
}

static void *export_lookup_depth(void *base, const char *name, unsigned ordinal,
                                 int depth) {
  if (base == NULL)
    return NULL;
  IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)base;
  if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0)
    return NULL;
  IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)((char *)base + dos->e_lfanew);
  if (nt->Signature != IMAGE_NT_SIGNATURE)
    return NULL;
  DWORD size = nt->OptionalHeader.SizeOfImage;
  IMAGE_DATA_DIRECTORY dir =
      nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
  if (dir.Size == 0 || dir.VirtualAddress == 0 || dir.VirtualAddress >= size)
    return NULL;
  if (dir.Size > size - dir.VirtualAddress)
    return NULL;
  IMAGE_EXPORT_DIRECTORY *exp =
      (IMAGE_EXPORT_DIRECTORY *)((char *)base + dir.VirtualAddress);
  if (exp->NumberOfFunctions == 0)
    return NULL;
  DWORD *functions = (DWORD *)((char *)base + exp->AddressOfFunctions);
  if (exp->AddressOfFunctions == 0 || exp->AddressOfFunctions >= size)
    return NULL;

  DWORD index = 0;
  if (name != NULL) {
    DWORD *names = (DWORD *)((char *)base + exp->AddressOfNames);
    WORD *ords = (WORD *)((char *)base + exp->AddressOfNameOrdinals);
    if (exp->AddressOfNames == 0 || exp->AddressOfNameOrdinals == 0)
      return NULL;
    for (DWORD i = 0; i < exp->NumberOfNames; i++) {
      if (names[i] >= size)
        return NULL;
      const char *candidate = (const char *)base + names[i];
      if (strcmp(candidate, name) == 0) {
        index = ords[i];
        break;
      }
      if (i + 1 == exp->NumberOfNames)
        return NULL;
    }
  } else {
    if (ordinal < exp->Base || ordinal - exp->Base >= exp->NumberOfFunctions)
      return NULL;
    index = ordinal - exp->Base;
  }
  if (index >= exp->NumberOfFunctions)
    return NULL;
  DWORD rva = functions[index];
  if (rva == 0 || rva >= size)
    return NULL;
  if (rva >= dir.VirtualAddress && rva < dir.VirtualAddress + dir.Size) {
    /* Forwarded export: "MODULE.Function" or "MODULE.#ordinal". */
    if (depth > 8)
      return NULL;
    const char *forward = (const char *)base + rva;
    size_t limit = dir.VirtualAddress + dir.Size - rva;
    const char *dot = memchr(forward, '.', limit);
    if (dot == NULL || (size_t)(dot - forward) >= 128)
      return NULL;
    char module[128];
    size_t mlen = (size_t)(dot - forward);
    memcpy(module, forward, mlen);
    module[mlen] = '\0';
    char symbol[128];
    size_t slen = 0;
    while (dot[1 + slen] != '\0' &&
           (size_t)(dot + 1 + slen - forward) < limit &&
           slen + 1 < sizeof(symbol)) {
      symbol[slen] = dot[1 + slen];
      slen++;
    }
    symbol[slen] = '\0';
    if (slen == 0)
      return NULL;
    void *target = c2_win_module_load(module);
    if (target == NULL)
      return NULL;
    if (symbol[0] == '#')
      return export_lookup_depth(
          target, NULL, (unsigned)strtoul(symbol + 1, NULL, 10), depth + 1);
    return export_lookup_depth(target, symbol, 0, depth + 1);
  }
  return (char *)base + rva;
}

static void *export_lookup(void *base, const char *name, unsigned ordinal) {
  return export_lookup_depth(base, name, ordinal, 0);
}

void *c2_win_module_symbol(void *base, const char *name, unsigned ordinal) {
  return export_lookup(base, name, ordinal);
}

typedef LONG(NTAPI *ldr_load_fn)(PWSTR path, ULONG flags, UNICODE_STRING *name,
                                 HMODULE *out);
typedef LONG(NTAPI *ldr_unload_fn)(HMODULE module);

static ldr_load_fn g_ldr_load;
static ldr_unload_fn g_ldr_unload;

static void load_ldr(void) {
  if (g_ldr_load != NULL && g_ldr_unload != NULL)
    return;
  void *ntdll = c2_win_module_find("ntdll.dll");
  if (ntdll == NULL) {
    ND_TRACE("[ndll] ntdll not found in PEB\n");
    return;
  }
  g_ldr_load = (ldr_load_fn)export_lookup(ntdll, "LdrLoadDll", 0);
  g_ldr_unload = (ldr_unload_fn)export_lookup(ntdll, "LdrUnloadDll", 0);
  ND_TRACE("[ndll] ntdll=%p LdrLoadDll=%p LdrUnloadDll=%p\n", ntdll,
           (void *)g_ldr_load, (void *)g_ldr_unload);
}

void *c2_win_module_load(const char *name) {
  void *found = c2_win_module_find(name);
  if (found != NULL)
    return found;
  ND_TRACE("[ndll] %s not in PEB, loading\n", name);
  load_ldr();
  if (g_ldr_load == NULL)
    return NULL;
  size_t n = strlen(name);
  WCHAR wide[256];
  if (n == 0 || n >= sizeof(wide) / sizeof(wide[0]))
    return NULL;
  for (size_t i = 0; i < n; i++) {
    char c = name[i];
    if (c >= 'A' && c <= 'Z')
      c = (char)(c + 32);
    wide[i] = (WCHAR)c;
  }
  UNICODE_STRING u;
  u.Length = (USHORT)(n * sizeof(WCHAR));
  u.MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
  u.Buffer = wide;
  HMODULE module = NULL;
  LONG status = g_ldr_load(NULL, 0, &u, &module);
  ND_TRACE("[ndll] LdrLoadDll(%s)=%ld module=%p\n", name, (long)status,
           (void *)module);
  if (status != 0 || module == NULL)
    return NULL;
  return (void *)module;
}

void c2_win_module_release(void *base) {
  if (base == NULL)
    return;
  load_ldr();
  if (g_ldr_unload != NULL)
    (void)g_ldr_unload((HMODULE)base);
}
