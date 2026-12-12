/*
 * Overlay payload reader for on-disk containers.
 *
 * build.sh appends the packed blobs past SizeOfImage as wrapped base64 text
 * followed by an (offset, length) index and a short trailer, so the mapped
 * section table holds no high-entropy ciphertext. This reader finds that
 * trailer in the running module's own file and returns the decoded blob.
 */
#ifndef STAGED_LOADER_OVERLAY_READ_H
#define STAGED_LOADER_OVERLAY_READ_H

#include <stddef.h>

/*
 * overlay_read_payload reads and base64-decodes the payload (the last blob in
 * the overlay) of the executing image.
 */
int overlay_read_payload(unsigned char **out, size_t *out_len);

/*
 * overlay_read_stage reads and base64-decodes the stage DLL (the first blob,
 * present only in the two-layer apc/ct build). It fails when the overlay
 * carries a single blob.
 */
int overlay_read_stage(unsigned char **out, size_t *out_len);

#endif /* STAGED_LOADER_OVERLAY_READ_H */
