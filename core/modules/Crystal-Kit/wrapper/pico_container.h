/*
 * pico_container.h — portable validator and relocator for Crystal Palace PICO
 * containers.
 *
 * The loader and the host fuzz target share this parser. Parsing validates the
 * complete directive stream before any allocation or write; applying the
 * container re-validates it and never trusts the caller-provided header.
 */
#ifndef PICO_CONTAINER_H
#define PICO_CONTAINER_H

#include <stddef.h>
#include <stdint.h>

/* Refuse malformed headers that would otherwise claim an unbounded image. */
#define PICO_CONTAINER_MAX_IMAGE_BYTES (128u * 1024u * 1024u)

typedef struct {
  int32_t code_length;
  int32_t data_length;
  int32_t rsrc_offset;
  int32_t entry_address;
} pico_header;

typedef struct {
  uintptr_t (*load_library)(const char *name, void *ctx);
  uintptr_t (*get_proc)(uintptr_t module, const char *name, void *ctx);
  uintptr_t load_library_address;
  uintptr_t get_proc_address;
  void *ctx;
} pico_import_ops;

/* Return 1 when blob is a complete, in-bounds PICO container; 0 otherwise. */
int pico_container_parse(const uint8_t *blob, size_t size, pico_header *out);

/*
 * Return 1 when blob starts with a plausible PICO header even if the stream is
 * malformed or truncated. The loader uses this to refuse a malformed container
 * instead of falling back to executing its header bytes as raw shellcode.
 */
int pico_container_looks_like(const uint8_t *blob, size_t size);

/* Return 1 when a valid container requires loader-process import resolution. */
int pico_container_has_imports(const uint8_t *blob, size_t size);

/*
 * Validate and apply all directives into caller-provided code/data buffers.
 * Returns 0 on success and -1 on invalid input, insufficient capacity, or an
 * unresolved import.
 *
 * pico_container_apply_at prepares the buffers for a different runtime image:
 * relocations use code_base/data_base instead of the buffers' own addresses,
 * so a host can patch an image locally and copy it into another process.
 */
int pico_container_apply_at(const uint8_t *blob, size_t size, uint8_t *code,
                            size_t code_cap, uint8_t *data, size_t data_cap,
                            uintptr_t code_base, uintptr_t data_base,
                            const pico_import_ops *ops);
int pico_container_apply(const uint8_t *blob, size_t size, uint8_t *code,
                         size_t code_cap, uint8_t *data, size_t data_cap,
                         const pico_import_ops *ops);

#endif /* PICO_CONTAINER_H */
