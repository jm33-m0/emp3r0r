/*
 * pico_container.c — Crystal Palace PICO container validation and relocation.
 *
 * The directive stream is parsed fully before any write and parsed again by
 * pico_container_apply(), so callers cannot bypass bounds validation with an
 * inconsistent header or truncated buffer.
 */
#include "pico_container.h"

#include <limits.h>
#include <string.h>

#define PICO_HEADER_SIZE 16u

_Static_assert(sizeof(uintptr_t) == 8,
               "pico_container requires a 64-bit uintptr_t");

#define PICO_INST_COMPLETE 0
#define PICO_INST_PATCH 1
#define PICO_INST_COPY 2
#define PICO_INST_LL 3
#define PICO_INST_GPA 4
#define PICO_INST_PATCH_DIFF 5
#define PICO_INST_PATCH_FUNC 6
#define PICO_INST_EXPORT 7

#define PICO_PATCH_TEXT_TEXT 0
#define PICO_PATCH_TEXT_BASE 1
#define PICO_PATCH_BASE_TEXT 2
#define PICO_PATCH_BASE_BASE 3

#define PICO_CONTEXT_CODE 5
#define PICO_CONTEXT_DATA 6

static uint16_t rd16le(const uint8_t *p) {
  return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static int32_t rd32sle(const uint8_t *p) {
  uint32_t v = (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
               ((uint32_t)p[3] << 24);
  return (int32_t)v;
}

static int range_ok(int32_t off, uint64_t len, uint64_t total) {
  if (off < 0)
    return 0;
  uint64_t uoff = (uint64_t)off;
  return uoff <= total && len <= total - uoff;
}

static int range_i32_ok(int32_t off, int32_t len, uint64_t total) {
  if (len < 0)
    return 0;
  return range_ok(off, (uint64_t)len, total);
}

static int delta_ok(uintptr_t code, uintptr_t data, int32_t *out) {
  int64_t diff;
  if (data >= code) {
    uint64_t v = (uint64_t)(data - code);
    if (v > (uint64_t)INT32_MAX)
      return 0;
    diff = (int64_t)v;
  } else {
    uint64_t v = (uint64_t)(code - data);
    if (v > (uint64_t)INT32_MAX + 1u)
      return 0;
    diff = -(int64_t)v;
  }
  *out = (int32_t)diff;
  return 1;
}

int pico_container_parse(const uint8_t *blob, size_t size, pico_header *out) {
  if (blob == NULL || out == NULL || size < PICO_HEADER_SIZE)
    return 0;

  pico_header h;
  h.code_length = rd32sle(blob);
  h.data_length = rd32sle(blob + 4);
  h.rsrc_offset = rd32sle(blob + 8);
  h.entry_address = rd32sle(blob + 12);

  if (h.code_length <= 0 || h.data_length < 0 || h.rsrc_offset < 16 ||
      (uint64_t)h.rsrc_offset > (uint64_t)size || h.entry_address < 0 ||
      h.entry_address >= h.code_length)
    return 0;
  if ((uint64_t)h.code_length + (uint64_t)h.data_length >
      PICO_CONTAINER_MAX_IMAGE_BYTES)
    return 0;

  const size_t rsrc = (size_t)h.rsrc_offset;
  size_t off = PICO_HEADER_SIZE;
  while (off < rsrc) {
    if (rsrc - off < 4)
      return 0;
    const uint8_t *d = blob + off;
    uint8_t type = d[0];
    uint8_t option = d[1];
    uint16_t len = rd16le(d + 2);
    if (len < 4 || (size_t)len > rsrc - off)
      return 0;

    switch (type) {
    case PICO_INST_COMPLETE:
      if (len != 4)
        return 0;
      off += len;
      /* COMPLETE must terminate the directive stream. */
      if (off != rsrc)
        return 0;
      *out = h;
      return 1;
    case PICO_INST_PATCH: {
      if (len < 8 || option > PICO_PATCH_BASE_BASE)
        return 0;
      int is_code =
          option == PICO_PATCH_TEXT_TEXT || option == PICO_PATCH_TEXT_BASE;
      uint64_t cap = (uint64_t)(is_code ? h.code_length : h.data_length);
      if (!range_ok(rd32sle(d + 4), 8, cap))
        return 0;
      break;
    }
    case PICO_INST_PATCH_DIFF:
      if (len < 8 || !range_ok(rd32sle(d + 4), 4, (uint64_t)h.code_length))
        return 0;
      break;
    case PICO_INST_PATCH_FUNC:
      if (len < 8 || option > 2 ||
          !range_ok(rd32sle(d + 4), 8, (uint64_t)h.data_length))
        return 0;
      break;
    case PICO_INST_COPY: {
      if (len < 16)
        return 0;
      int32_t src_off = rd32sle(d + 4);
      int32_t dst_off = rd32sle(d + 8);
      int32_t total = rd32sle(d + 12);
      uint64_t cap;
      if (option == PICO_CONTEXT_CODE)
        cap = (uint64_t)h.code_length;
      else if (option == PICO_CONTEXT_DATA)
        cap = (uint64_t)h.data_length;
      else
        return 0;
      if (!range_i32_ok(src_off, total, (uint64_t)(size - rsrc)) ||
          !range_i32_ok(dst_off, total, cap))
        return 0;
      break;
    }
    case PICO_INST_LL:
    case PICO_INST_GPA:
      if (len < 5 || d[4] == 0 || memchr(d + 4, 0, (size_t)len - 4) == NULL)
        return 0;
      break;
    case PICO_INST_EXPORT: {
      if (len < 12)
        return 0;
      int32_t offset = rd32sle(d + 8);
      if (offset < 0 || offset >= h.code_length)
        return 0;
      break;
    }
    default:
      return 0;
    }
    off += len;
  }
  return 0;
}

int pico_container_looks_like(const uint8_t *blob, size_t size) {
  if (blob == NULL || size < PICO_HEADER_SIZE + 4u)
    return 0;
  int32_t code_length = rd32sle(blob);
  int32_t data_length = rd32sle(blob + 4);
  int32_t rsrc_offset = rd32sle(blob + 8);
  int32_t entry_address = rd32sle(blob + 12);
  if (code_length <= 0 || data_length < 0 ||
      rsrc_offset < (int32_t)(PICO_HEADER_SIZE + 4u) ||
      (uint64_t)rsrc_offset > (uint64_t)size ||
      (uint64_t)rsrc_offset > PICO_CONTAINER_MAX_IMAGE_BYTES ||
      entry_address < 0 || entry_address >= code_length)
    return 0;
  if ((uint64_t)code_length + (uint64_t)data_length >
      PICO_CONTAINER_MAX_IMAGE_BYTES)
    return 0;

  uint8_t type = blob[PICO_HEADER_SIZE];
  uint8_t option = blob[PICO_HEADER_SIZE + 1u];
  uint16_t len = rd16le(blob + PICO_HEADER_SIZE + 2u);
  if (type > PICO_INST_EXPORT || len < 4u ||
      (uint64_t)PICO_HEADER_SIZE + (uint64_t)len > (uint64_t)rsrc_offset)
    return 0;
  switch (type) {
  case PICO_INST_COMPLETE:
    return len == 4u && (uint64_t)rsrc_offset == PICO_HEADER_SIZE + 4u;
  case PICO_INST_PATCH:
    return len >= 8u && option <= PICO_PATCH_BASE_BASE;
  case PICO_INST_COPY:
    return len >= 16u &&
           (option == PICO_CONTEXT_CODE || option == PICO_CONTEXT_DATA);
  case PICO_INST_LL:
  case PICO_INST_GPA:
    return len >= 5u;
  case PICO_INST_PATCH_DIFF:
    return len >= 8u;
  case PICO_INST_PATCH_FUNC:
    return len >= 8u && option <= 2u;
  case PICO_INST_EXPORT:
    return len >= 12u;
  default:
    return 0;
  }
}

int pico_container_has_imports(const uint8_t *blob, size_t size) {
  pico_header h;
  if (!pico_container_parse(blob, size, &h))
    return 0;
  size_t off = PICO_HEADER_SIZE;
  while (off < (size_t)h.rsrc_offset) {
    const uint8_t *d = blob + off;
    uint8_t type = d[0];
    uint16_t len = rd16le(d + 2);
    if (type == PICO_INST_LL || type == PICO_INST_GPA ||
        type == PICO_INST_PATCH_FUNC)
      return 1;
    if (type == PICO_INST_COMPLETE)
      break;
    off += len;
  }
  return 0;
}

int pico_container_apply_at(const uint8_t *blob, size_t size, uint8_t *code,
                            size_t code_cap, uint8_t *data, size_t data_cap,
                            uintptr_t code_base, uintptr_t data_base,
                            const pico_import_ops *ops) {
  pico_header h;
  if (!pico_container_parse(blob, size, &h))
    return -1;
  if (code == NULL || code_cap < (size_t)h.code_length || data == NULL ||
      data_cap < (size_t)h.data_length)
    return -1;

  int32_t diff = 0;
  if (!delta_ok(code_base, data_base, &diff))
    return -1;

  uintptr_t module = 0;
  uintptr_t address = 0;
  int have_address = 0;
  size_t off = PICO_HEADER_SIZE;
  while (off < (size_t)h.rsrc_offset) {
    const uint8_t *d = blob + off;
    uint8_t type = d[0];
    uint8_t option = d[1];
    uint16_t len = rd16le(d + 2);

    switch (type) {
    case PICO_INST_COMPLETE:
      return 0;
    case PICO_INST_PATCH: {
      int32_t offset = rd32sle(d + 4);
      uint8_t *dst =
          (option == PICO_PATCH_BASE_TEXT || option == PICO_PATCH_BASE_BASE)
              ? data
              : code;
      uintptr_t base;
      if (option == PICO_PATCH_TEXT_TEXT || option == PICO_PATCH_BASE_TEXT)
        base = code_base;
      else
        base = data_base;
      uintptr_t value;
      memcpy(&value, dst + offset, sizeof(value));
      value += base;
      memcpy(dst + offset, &value, sizeof(value));
      break;
    }
    case PICO_INST_PATCH_DIFF: {
      int32_t offset = rd32sle(d + 4);
      uint32_t value;
      memcpy(&value, code + offset, sizeof(value));
      value += (uint32_t)diff;
      memcpy(code + offset, &value, sizeof(value));
      break;
    }
    case PICO_INST_PATCH_FUNC: {
      if (ops == NULL)
        return -1;
      uintptr_t value;
      if (option == 0) {
        if (!have_address)
          return -1;
        value = address;
      } else if (option == 1) {
        if (ops->load_library_address == 0)
          return -1;
        value = ops->load_library_address;
      } else {
        if (ops->get_proc_address == 0)
          return -1;
        value = ops->get_proc_address;
      }
      memcpy(data + rd32sle(d + 4), &value, sizeof(value));
      break;
    }
    case PICO_INST_COPY: {
      int32_t src_off = rd32sle(d + 4);
      int32_t dst_off = rd32sle(d + 8);
      int32_t total = rd32sle(d + 12);
      const uint8_t *src = blob + h.rsrc_offset + src_off;
      uint8_t *dst = (option == PICO_CONTEXT_CODE ? code : data) + dst_off;
      if (total > 0)
        memcpy(dst, src, (size_t)total);
      break;
    }
    case PICO_INST_LL:
      if (ops == NULL || ops->load_library == NULL)
        return -1;
      module = ops->load_library((const char *)(d + 4), ops->ctx);
      if (module == 0)
        return -1;
      have_address = 0;
      break;
    case PICO_INST_GPA:
      if (ops == NULL || ops->get_proc == NULL || module == 0)
        return -1;
      address = ops->get_proc(module, (const char *)(d + 4), ops->ctx);
      if (address == 0)
        return -1;
      have_address = 1;
      break;
    case PICO_INST_EXPORT:
      break;
    default:
      return -1;
    }
    off += len;
  }
  return -1;
}

int pico_container_apply(const uint8_t *blob, size_t size, uint8_t *code,
                         size_t code_cap, uint8_t *data, size_t data_cap,
                         const pico_import_ops *ops) {
  return pico_container_apply_at(blob, size, code, code_cap, data, data_cap,
                                 (uintptr_t)code, (uintptr_t)data, ops);
}
