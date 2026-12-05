#ifndef C2_WINDOWS_NDLL_H
#define C2_WINDOWS_NDLL_H

/* Resolve a module already loaded in this process without LoadLibraryA. */
void *c2_win_module_find(const char *name);
/* Load a module through ntdll's LdrLoadDll, then return its base. */
void *c2_win_module_load(const char *name);
/* Resolve an export by name or ordinal from a module base. */
void *c2_win_module_symbol(void *base, const char *name, unsigned ordinal);
/* Release a module returned by c2_win_module_load. */
void c2_win_module_release(void *base);

#endif
