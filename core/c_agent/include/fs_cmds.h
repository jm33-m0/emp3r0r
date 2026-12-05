#ifndef C2_FS_CMDS_H
#define C2_FS_CMDS_H

/*
 * fs_cmds.h — native encoders for the internal filesystem APIs.
 *
 * `!ls_dir` (operator path completion) and `!stat` (file-transfer sizing) are
 * internal commands. They must not depend on a BOF, so the agent encodes their
 * CBOR directly in the same shapes the Go agent uses: []util.Dentry and
 * util.FileStat.
 */

#include "common.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Encode []util.Dentry for path. A directory is listed; a file becomes a
 * one-entry array. *out is malloc'd and must be freed by the caller. */
c2_status c2_fs_ls_dir_cbor(const char *path, uint8_t **out, size_t *out_len);

/* Encode util.FileStat for path. */
c2_status c2_fs_stat_cbor(const char *path, uint8_t **out, size_t *out_len);

#ifdef __cplusplus
}
#endif

#endif
