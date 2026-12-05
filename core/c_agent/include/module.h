#ifndef C2_MODULE_H
#define C2_MODULE_H

/*
 * module.h — decode a COFF module invocation (the `!custom_module` payload).
 *
 * The C2 renders def.ResolvedInvocation with concrete argument values and
 * base64-encodes it. c2_coff_invocation_parse extracts the COFF export and
 * arguments as the token strings the BOF loader packs, so the C agent runs a
 * module exactly like the Go agent's ModuleHandler does for `coff`.
 */

#include "common.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Decode `b64` (standard or URL-safe base64 CBOR) and extract the COFF export
 * and arguments. `export_name` receives the entry point (empty when the
 * invocation does not set one; callers default to "go"). Each argument token is
 * appended to `buf` (the running offset is `*buf_used`) and recorded in
 * `tokens`; at most `tokens_cap` tokens are produced. Returns C2_OK, or
 * C2_ERR_PROTO/C2_ERR_NOMEM on malformed input / exhausted storage.
 */
c2_status c2_coff_invocation_parse(const char *b64, size_t b64len,
                                   char *export_name, size_t export_cap,
                                   c2_str *tokens, size_t *tokenc,
                                   size_t tokens_cap, char *buf, size_t buf_cap,
                                   size_t *buf_used);

/* Module execution context (ResolvedInvocation keys 5, 11, 12). Windows uses
 * it to impersonate --token/--user and import a --ticket before the payload
 * runs; other platforms carry the values but do not act on them. */
#define C2_MODULE_TOKEN_MAX 256
#define C2_MODULE_TICKET_MAX (64u * 1024u)
typedef struct {
  char token[C2_MODULE_TOKEN_MAX];
  char session_user[C2_MODULE_TOKEN_MAX];
  char ticket[C2_MODULE_TICKET_MAX];
} c2_module_context;

c2_status c2_module_context_parse(const char *b64, size_t b64len,
                                  c2_module_context *out);

/* One companion file of a multi-file module (ResolvedInvocation.ModuleFiles,
 * key 10). Files are downloaded to encrypted memfs. */
#define C2_MODULE_FILE_MAX 8
typedef struct {
  char name[256];
  char mem_path[512];
  char checksum[128];
} c2_module_file;

/*
 * Decode `b64` and extract ResolvedInvocation.ModuleFiles (key 10). Returns
 * C2_OK with *count entries, or a protocol error on malformed input.
 */
c2_status c2_module_files_parse(const char *b64, size_t b64len,
                                c2_module_file *files, size_t *count);

#ifdef __cplusplus
}
#endif

#endif /* C2_MODULE_H */
