/*
 * Cobalt Strike 4.X BOF compatibility layer
 * -----------------------------------------
 * The whole point of these files are to allow beacon object files built for CS
 * to run fine inside of other tools without recompiling.
 *
 * Built off of the beacon.h file provided to build for CS.
 */
// clang-format off
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <stdarg.h>
// clang-format on
#ifdef _WIN32
#include <windows.h>

#include "beacon_compatibility.h"

#define DEFAULTPROCESSNAME "rundll32.exe"
#ifdef _WIN64
#define X86PATH "SysWOW64"
#define X64PATH "System32"
#else
#define X86PATH "System32"
#define X64PATH "sysnative"
#endif

/* Data Parsing */
unsigned char *InternalFunctions[30][2] = {
    {(unsigned char *)"BeaconDataParse", (unsigned char *)BeaconDataParse},
    {(unsigned char *)"BeaconDataInt", (unsigned char *)BeaconDataInt},
    {(unsigned char *)"BeaconDataShort", (unsigned char *)BeaconDataShort},
    {(unsigned char *)"BeaconDataLength", (unsigned char *)BeaconDataLength},
    {(unsigned char *)"BeaconDataExtract", (unsigned char *)BeaconDataExtract},
    {(unsigned char *)"BeaconFormatAlloc", (unsigned char *)BeaconFormatAlloc},
    {(unsigned char *)"BeaconFormatReset", (unsigned char *)BeaconFormatReset},
    {(unsigned char *)"BeaconFormatFree", (unsigned char *)BeaconFormatFree},
    {(unsigned char *)"BeaconFormatAppend",
     (unsigned char *)BeaconFormatAppend},
    {(unsigned char *)"BeaconFormatPrintf",
     (unsigned char *)BeaconFormatPrintf},
    {(unsigned char *)"BeaconFormatToString",
     (unsigned char *)BeaconFormatToString},
    {(unsigned char *)"BeaconFormatInt", (unsigned char *)BeaconFormatInt},
    {(unsigned char *)"BeaconPrintf", (unsigned char *)BeaconPrintf},
    {(unsigned char *)"BeaconOutput", (unsigned char *)BeaconOutput},
    {(unsigned char *)"BeaconUseToken", (unsigned char *)BeaconUseToken},
    {(unsigned char *)"BeaconRevertToken", (unsigned char *)BeaconRevertToken},
    {(unsigned char *)"BeaconIsAdmin", (unsigned char *)BeaconIsAdmin},
    {(unsigned char *)"BeaconGetSpawnTo", (unsigned char *)BeaconGetSpawnTo},
    {(unsigned char *)"BeaconSpawnTemporaryProcess",
     (unsigned char *)BeaconSpawnTemporaryProcess},
    {(unsigned char *)"BeaconInjectProcess",
     (unsigned char *)BeaconInjectProcess},
    {(unsigned char *)"BeaconInjectTemporaryProcess",
     (unsigned char *)BeaconInjectTemporaryProcess},
    {(unsigned char *)"BeaconCleanupProcess",
     (unsigned char *)BeaconCleanupProcess},
    {(unsigned char *)"toWideChar", (unsigned char *)toWideChar},
    {(unsigned char *)"LoadLibraryA", (unsigned char *)LoadLibraryA},
    {(unsigned char *)"GetProcAddress", (unsigned char *)GetProcAddress},
    {(unsigned char *)"GetModuleHandleA", (unsigned char *)GetModuleHandleA},
    {(unsigned char *)"FreeLibrary", (unsigned char *)FreeLibrary},
    {(unsigned char *)"__C_specific_handler", NULL}

};

uint32_t swap_endianess(uint32_t indata) {
  uint32_t testint = 0xaabbccdd;
  uint32_t outint = indata;
  if (((unsigned char *)&testint)[0] == 0xdd) {
    ((unsigned char *)&outint)[0] = ((unsigned char *)&indata)[3];
    ((unsigned char *)&outint)[1] = ((unsigned char *)&indata)[2];
    ((unsigned char *)&outint)[2] = ((unsigned char *)&indata)[1];
    ((unsigned char *)&outint)[3] = ((unsigned char *)&indata)[0];
  }
  return outint;
}

char *beacon_compatibility_output = NULL;
int beacon_compatibility_size = 0;
int beacon_compatibility_offset = 0;

void BeaconDataParse(datap *parser, char *buffer, int size) {
  if (parser == NULL) {
    return;
  }
  memset(parser, 0, sizeof(*parser));
  parser->original = buffer;
  parser->buffer = buffer;
  if (buffer == NULL || size < 4) {
    return;
  }
  parser->length = size - 4;
  parser->size = size - 4;
  parser->buffer += 4;
}

int BeaconDataInt(datap *parser) {
  if (parser == NULL) {
    return 0;
  }

  int32_t fourbyteint = 0;
  if (parser->length < 4) {
    return 0;
  }
  memcpy(&fourbyteint, parser->buffer, 4);
  parser->buffer += 4;
  parser->length -= 4;
  return (int)fourbyteint;
}

short BeaconDataShort(datap *parser) {
  if (parser == NULL) {
    return 0;
  }

  int16_t retvalue = 0;
  if (parser->length < 2) {
    return 0;
  }
  memcpy(&retvalue, parser->buffer, 2);
  parser->buffer += 2;
  parser->length -= 2;
  return (short)retvalue;
}

int BeaconDataLength(datap *parser) {
  if (parser == NULL) {
    return 0;
  }

  return parser->length;
}

char *BeaconDataExtract(datap *parser, int *size) {
  if (parser == NULL || parser->length < 4 || parser->buffer == NULL) {
    return NULL;
  }

  uint32_t length = 0;
  memcpy(&length, parser->buffer, 4);
  int remaining = parser->length - 4;
  if (length > (uint32_t)remaining) {
    return NULL;
  }
  parser->buffer += 4;
  char *outdata = parser->buffer;
  parser->buffer += (size_t)length;
  parser->length = remaining - (int)length;
  if (size != NULL) {
    *size = (int)length;
  }
  return outdata;
}

/* format API */

void BeaconFormatAlloc(formatp *format, int maxsz) {
  if (format == NULL) {
    return;
  }
  memset(format, 0, sizeof(*format));
  if (maxsz <= 0) {
    return;
  }

  format->original = calloc((size_t)maxsz, 1);
  if (format->original == NULL) {
    return;
  }
  format->buffer = format->original;
  format->length = 0;
  format->size = maxsz;
}

void BeaconFormatReset(formatp *format) {
  if (format == NULL || format->original == NULL || format->size <= 0) {
    return;
  }

  memset(format->original, 0, (size_t)format->size);
  format->buffer = format->original;
  format->length = 0;
}

void BeaconFormatFree(formatp *format) {
  if (format == NULL) {
    return;
  }
  if (format->original) {
    free(format->original);
    format->original = NULL;
  }
  format->buffer = NULL;
  format->length = 0;
  format->size = 0;
  return;
}

void BeaconFormatAppend(formatp *format, char *text, int len) {
  if (format == NULL || text == NULL || format->original == NULL ||
      format->buffer == NULL || format->size <= 0 || len <= 0 ||
      format->length < 0 || len > INT_MAX - format->length) {
    return;
  }
  uintptr_t orig = (uintptr_t)format->original;
  uintptr_t buf = (uintptr_t)format->buffer;
  if (orig > buf || buf - orig > (uintptr_t)format->size) {
    return;
  }
  size_t remaining = (size_t)format->size - (size_t)(buf - orig);
  if ((size_t)len > remaining) {
    return;
  }

  memcpy(format->buffer, text, (size_t)len);
  format->buffer += len;
  format->length += len;
}

void BeaconFormatPrintf(formatp *format, char *fmt, ...) {
  if (format == NULL || fmt == NULL || format->original == NULL ||
      format->buffer == NULL || format->size <= 0) {
    return;
  }

  va_list args;
  va_start(args, fmt);
  int length = vsnprintf(NULL, 0, fmt, args);
  va_end(args);
  if (length < 0 || length == INT_MAX) {
    return;
  }
  uintptr_t orig = (uintptr_t)format->original;
  uintptr_t buf = (uintptr_t)format->buffer;
  if (orig > buf || buf - orig > (uintptr_t)format->size) {
    return;
  }
  if (format->length < 0 || length > INT_MAX - format->length) {
    return;
  }
  size_t remaining = (size_t)format->size - (size_t)(buf - orig);
  if ((size_t)length + 1 > remaining) {
    return;
  }

  va_start(args, fmt);
  int written = vsnprintf(format->buffer, (size_t)length + 1, fmt, args);
  va_end(args);
  if (written < 0) {
    return;
  }
  format->length += length;
  format->buffer += length;
}

char *BeaconFormatToString(formatp *format, int *size) {
  if (format == NULL || size == NULL) {
    return NULL;
  }

  *size = format->length;
  return format->original;
}

void BeaconFormatInt(formatp *format, int value) {
  if (format == NULL || format->original == NULL || format->buffer == NULL ||
      format->size <= 0 || format->length < 0 || format->length > INT_MAX - 4) {
    return;
  }

  uintptr_t orig = (uintptr_t)format->original;
  uintptr_t buf = (uintptr_t)format->buffer;
  if (orig > buf || buf - orig > (uintptr_t)format->size) {
    return;
  }
  size_t remaining = (size_t)format->size - (size_t)(buf - orig);
  if (remaining < 4) {
    return;
  }
  uint32_t indata = (uint32_t)value;
  uint32_t outdata = swap_endianess(indata);
  memcpy(format->buffer, &outdata, 4);
  format->length += 4;
  format->buffer += 4;
}

/* Main output functions */

void BeaconPrintf(int type, char *fmt, ...) {
  if (fmt == NULL) {
    return;
  }

  /* Change to maintain internal buffer, and return after done running. */
  int length = 0;
  char *tempptr = NULL;
  va_list args;
  va_start(args, fmt);
  vprintf(fmt, args);
  va_end(args);

  va_start(args, fmt);
  length = vsnprintf(NULL, 0, fmt, args);
  va_end(args);
  if (length < 0 || beacon_compatibility_size > INT_MAX - length - 1) {
    return;
  }
  tempptr = realloc(beacon_compatibility_output,
                    (size_t)beacon_compatibility_size + (size_t)length + 1);
  if (tempptr == NULL) {
    return;
  }
  beacon_compatibility_output = tempptr;
  va_start(args, fmt);
  length = vsnprintf(beacon_compatibility_output + beacon_compatibility_offset,
                     (size_t)length + 1, fmt, args);
  va_end(args);
  if (length < 0) {
    return;
  }
  beacon_compatibility_size += length;
  beacon_compatibility_offset += length;
}

void BeaconOutput(int type, char *data, int len) {
  if (data == NULL || len < 0 ||
      beacon_compatibility_size > INT_MAX - len - 1) {
    return;
  }

  char *tempptr = realloc(beacon_compatibility_output,
                          (size_t)beacon_compatibility_size + (size_t)len + 1);
  if (tempptr == NULL) {
    return;
  }
  beacon_compatibility_output = tempptr;
  memset(beacon_compatibility_output + beacon_compatibility_offset, 0,
         (size_t)len + 1);
  if (len > 0) {
    memcpy(beacon_compatibility_output + beacon_compatibility_offset, data,
           (size_t)len);
  }
  beacon_compatibility_size += len;
  beacon_compatibility_offset += len;
}

/* Token Functions */

BOOL BeaconUseToken(HANDLE token) {
  /* Probably needs to handle DuplicateTokenEx too */
  SetThreadToken(NULL, token);
  return TRUE;
}

void BeaconRevertToken(void) {
  if (!RevertToSelf()) {
#ifdef DEBUG
    printf("RevertToSelf Failed!\n");
#endif
  }
  return;
}

BOOL BeaconIsAdmin(void) {
  /* Leaving this to be implemented by people needing it */
#ifdef DEBUG
  printf("BeaconIsAdmin Called\n");
#endif
  return FALSE;
}

/* Injection/spawning related stuffs
 *
 * These functions are basic place holders, and if implemented into something
 * real should be just calling internal functions for your tools. */
void BeaconGetSpawnTo(BOOL x86, char *buffer, int length) {
  char *tempBufferPath = NULL;
  if (buffer == NULL) {
    return;
  }
  if (x86) {
    tempBufferPath = "C:\\Windows\\" X86PATH "\\" DEFAULTPROCESSNAME;
  } else {
    tempBufferPath = "C:\\Windows\\" X64PATH "\\" DEFAULTPROCESSNAME;
  }

  if ((int)strlen(tempBufferPath) > length) {
    return;
  }
  memcpy(buffer, tempBufferPath, strlen(tempBufferPath));
  return;
}

BOOL BeaconSpawnTemporaryProcess(BOOL x86, BOOL ignoreToken, STARTUPINFO *sInfo,
                                 PROCESS_INFORMATION *pInfo) {
  BOOL bSuccess = FALSE;
  if (x86) {
    bSuccess = CreateProcessA(
        NULL, (char *)"C:\\Windows\\" X86PATH "\\" DEFAULTPROCESSNAME, NULL,
        NULL, TRUE, CREATE_NO_WINDOW, NULL, NULL, sInfo, pInfo);
  } else {
    bSuccess = CreateProcessA(
        NULL, (char *)"C:\\Windows\\" X64PATH "\\" DEFAULTPROCESSNAME, NULL,
        NULL, TRUE, CREATE_NO_WINDOW, NULL, NULL, sInfo, pInfo);
  }
  return bSuccess;
}

void BeaconInjectProcess(HANDLE hProc, int pid, char *payload, int p_len,
                         int p_offset, char *arg, int a_len) {
  /* Leaving this to be implemented by people needing/wanting it */
  return;
}

void BeaconInjectTemporaryProcess(PROCESS_INFORMATION *pInfo, char *payload,
                                  int p_len, int p_offset, char *arg,
                                  int a_len) {
  /* Leaving this to be implemented by people needing/wanting it */
  return;
}

void BeaconCleanupProcess(PROCESS_INFORMATION *pInfo) {
  if (pInfo != NULL) {
    (void)CloseHandle(pInfo->hThread);
    (void)CloseHandle(pInfo->hProcess);
  }
  return;
}

BOOL toWideChar(char *src, wchar_t *dst, int max) {
  if (src == NULL || dst == NULL || max < (int)sizeof(wchar_t)) {
    return FALSE;
  }
  return MultiByteToWideChar(CP_ACP, MB_ERR_INVALID_CHARS, src, -1, dst,
                             max / (int)sizeof(wchar_t));
}

char *BeaconGetOutputData(int *outsize) {
  if (outsize == NULL) {
    return NULL;
  }

  char *outdata = beacon_compatibility_output;
  *outsize = beacon_compatibility_size;
  beacon_compatibility_output = NULL;
  beacon_compatibility_size = 0;
  beacon_compatibility_offset = 0;
  return outdata;
}

#endif
