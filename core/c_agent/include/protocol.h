#ifndef C2_PROTOCOL_H
#define C2_PROTOCOL_H

/*
 * protocol.h — umbrella header for the emp3r0r C2 wire protocol.
 *
 *   common.h     constants, limits, status, byte-order and text codecs
 *   crypto.h     crypto backend contract (AES-GCM, SHA-256, HKDF, P-256)
 *   messages.h   MsgAuth / MsgTunData / Emp3r0rAgent / AgentToken schemas
 *   secureconn.h SecureConn framing and key lifecycle
 *   transport.h  build config, channel contract, agent session flow
 *
 * PROTOCOL.md is normative; the Go implementation, that document and these
 * headers change together.
 *
 * C99 and freestanding-friendly (only <stdint.h>/<stddef.h>). Crypto and
 * channel are behind vtables. The codecs never allocate: callers own buffers
 * and decode results borrow from the input.
 */

#include "common.h"

#include "crypto.h"
#include "messages.h"
#include "secureconn.h"
#include "transport.h"

#endif /* C2_PROTOCOL_H */
