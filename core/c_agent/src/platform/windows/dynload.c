/*
 * dynload.c — Windows runtime libraries through the in-memory PE mapper.
 *
 * A DLL is read into memory and mapped by image.c (the C counterpart of
 * memmod); LoadLibraryA/LdrLoadDll are not used for the library itself. The
 * mapper resolves the image's imports through the PEB and ntdll only.
 */

#define WIN32_LEAN_AND_MEAN

#include "platform.h"

#include <windows.h>

#include "api.h"

#include <stdint.h>
#include <stdlib.h>

static uint8_t *lib_read(const char *path, size_t *out_len) {
  HANDLE f = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL,
                         OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
  if (f == INVALID_HANDLE_VALUE)
    return NULL;
  LARGE_INTEGER size;
  if (!GetFileSizeEx(f, &size) || size.QuadPart <= 0 ||
      size.QuadPart > (64ll << 20)) {
    CloseHandle(f);
    return NULL;
  }
  uint8_t *buf = (uint8_t *)malloc((size_t)size.QuadPart);
  if (buf == NULL) {
    CloseHandle(f);
    return NULL;
  }
  DWORD got = 0;
  if (!ReadFile(f, buf, (DWORD)size.QuadPart, &got, NULL) ||
      got != (DWORD)size.QuadPart) {
    free(buf);
    CloseHandle(f);
    return NULL;
  }
  CloseHandle(f);
  *out_len = (size_t)size.QuadPart;
  return buf;
}

static int lib_path(const char *name, char *out, size_t cap) {
  if (name == NULL || name[0] == '\0')
    return -1;
  if (strchr(name, '\\') != NULL || strchr(name, '/') != NULL ||
      (name[1] == ':')) {
    if (snprintf(out, cap, "%s", name) >= (int)cap)
      return -1;
    return GetFileAttributesA(out) != INVALID_FILE_ATTRIBUTES ? 0 : -1;
  }
  char sysdir[MAX_PATH];
  UINT n = GetSystemDirectoryA(sysdir, sizeof(sysdir));
  if (n != 0 && n < sizeof(sysdir) &&
      snprintf(out, cap, "%s\\%s", sysdir, name) < (int)cap &&
      GetFileAttributesA(out) != INVALID_FILE_ATTRIBUTES)
    return 0;
  if (snprintf(out, cap, "%s", name) >= (int)cap)
    return -1;
  return GetFileAttributesA(out) != INVALID_FILE_ATTRIBUTES ? 0 : -1;
}

int c2_lib_open(c2_lib *lib, const char *name) {
  if (lib == NULL || name == NULL || name[0] == '\0')
    return -1;
  char path[MAX_PATH];
  if (lib_path(name, path, sizeof(path)) != 0)
    return -1;
  size_t len = 0;
  uint8_t *image = lib_read(path, &len);
  if (image == NULL)
    return -1;
  char err[160];
  c2_module *mod = c2_module_map(image, len, err, sizeof(err));
  free(image);
  if (mod == NULL)
    return -1;
  lib->handle = mod;
  lib->state = NULL;
  return 0;
}

void *c2_lib_sym(const c2_lib *lib, const char *name) {
  if (lib == NULL || lib->handle == NULL || name == NULL)
    return NULL;
  return c2_module_sym((const c2_module *)lib->handle, name);
}

void c2_lib_close(c2_lib *lib) {
  if (lib == NULL || lib->handle == NULL)
    return;
  c2_module_free((c2_module *)lib->handle);
  lib->handle = NULL;
  lib->state = NULL;
}
