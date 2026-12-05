#ifndef C2_MBEDTLS_AGENT_CONFIG_H
#define C2_MBEDTLS_AGENT_CONFIG_H

/*
 * mbedtls_agent_config.h — build-time overrides for the vendored mbedTLS.
 *
 * Selected with MBEDTLS_USER_CONFIG_FILE when the library archives are built
 * for either platform. On Windows the agent links a minimal CRT that resolves
 * a closed set of kernel32 and ws2_32 entry points, so the X.509 parser must
 * not reach the wide-character file APIs of its path loader and must use its
 * own inet_pton instead of the winsock one.
 */

/* Self-test entry points would otherwise be linked from every crypto object,
 * carrying RFC test vectors and format strings into the shipped image. */
#undef MBEDTLS_SELF_TEST

#if defined(_WIN32)
#undef MBEDTLS_FS_IO
#undef MBEDTLS_PSA_ITS_FILE_C
#undef MBEDTLS_PSA_CRYPTO_STORAGE_C
#define MBEDTLS_TEST_SW_INET_PTON
#endif

#endif /* C2_MBEDTLS_AGENT_CONFIG_H */
