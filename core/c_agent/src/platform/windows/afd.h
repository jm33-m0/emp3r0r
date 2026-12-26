#ifndef C2_WINDOWS_AFD_H
#define C2_WINDOWS_AFD_H

/*
 * afd.h — client TCP sockets through the Ancillary Function Driver.
 *
 * The transport receives a small slot id instead of a WinSock handle so the
 * rest of the raw HTTP path stays platform-neutral and never loads ws2_32.
 */

#include <stddef.h>
#include <stdint.h>

int c2_win_afd_connect(const char *host, const char *port, uint32_t timeout_ms);
/* Connect to an already-resolved address. family is C2_HOST_FAMILY_V4 or
 * C2_HOST_FAMILY_V6; port is host byte order. */
int c2_win_afd_connect_addr(uint8_t family, const uint8_t *addr,
                            uint32_t scope_id, uint16_t port,
                            uint32_t timeout_ms);
int c2_win_afd_send(int slot, const uint8_t *buf, size_t len);
int c2_win_afd_recv(int slot, uint8_t *buf, size_t cap);
void c2_win_afd_close(int slot);

#endif /* C2_WINDOWS_AFD_H */
