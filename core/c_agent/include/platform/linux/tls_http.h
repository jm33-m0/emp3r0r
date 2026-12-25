#ifndef C2_PLATFORM_LINUX_TLS_HTTP_H
#define C2_PLATFORM_LINUX_TLS_HTTP_H

/*
 * Shared HTTPS-capable HTTP exchange built on the vendored mbedTLS client.
 * Compiled both as the `mbedtls` transport and as a helper for DoH on builds
 * that use another transport.
 */

#include "common.h"

#ifdef __cplusplus
extern "C" {
#endif

struct hp_http_request;

c2_status c2_tls_http_perform(const struct hp_http_request *req);

#ifdef __cplusplus
}
#endif

#endif /* C2_PLATFORM_LINUX_TLS_HTTP_H */
