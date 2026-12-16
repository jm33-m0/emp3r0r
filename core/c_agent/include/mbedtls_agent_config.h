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

/* Error prose and version tables spell out library API names and feature
 * strings; keep them out of shipped artifacts. */
#undef MBEDTLS_ERROR_C
#undef MBEDTLS_ERROR_STRERROR_DUMMY
#undef MBEDTLS_VERSION_FEATURES
#undef MBEDTLS_VERSION_C

#if defined(_WIN32)
#undef MBEDTLS_FS_IO
#undef MBEDTLS_PSA_ITS_FILE_C
#undef MBEDTLS_PSA_CRYPTO_STORAGE_C
#define MBEDTLS_TEST_SW_INET_PTON
#endif

/*
 * A Crystal Palace PICO is built from relocatable objects whose calls must
 * land on symbols. The AES-NI key schedules call local assembly labels, which
 * the linker cannot resolve as functions, so use the portable AES path in PICO
 * builds.
 */
#if defined(C2_AGENT_PICO)
#undef MBEDTLS_AESNI_C
#undef MBEDTLS_PADLOCK_C
#undef MBEDTLS_TIMING_C
#define MBEDTLS_PLATFORM_MS_TIME_ALT
#endif

#endif /* C2_MBEDTLS_AGENT_CONFIG_H */
