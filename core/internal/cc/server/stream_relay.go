package server

import (
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/base/agents"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/base/network"
	"github.com/jm33-m0/emp3r0r/core/internal/def"
	"github.com/jm33-m0/emp3r0r/core/internal/transport"
	"github.com/jm33-m0/emp3r0r/core/lib/logging"
	"github.com/jm33-m0/emp3r0r/core/lib/util"
)

const emptyFileSHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

type relayStream struct {
	ownerSession string
	conn         io.ReadWriteCloser
	writeMu      sync.Mutex
	done         chan struct{}
	doneOnce     sync.Once
	bytes        atomic.Int64 // bytes handed to the agent over this relay
	failed       atomic.Bool  // true when the operator closed the relay with an error
}

// wwwRelayUnexpectedEmpty reports whether a zero-byte WWW relay indicates a
// failure rather than an explicitly verified empty-file delivery.
func wwwRelayUnexpectedEmpty(dl *network.WWWDownload, rs *relayStream) bool {
	if rs == nil || rs.bytes.Load() != 0 {
		return false
	}
	if rs.failed.Load() {
		return true
	}
	if dl == nil || dl.ExpectedSize > 0 {
		return true
	}
	return !strings.EqualFold(dl.Checksum, emptyFileSHA256)
}

func (rs *relayStream) signalDone() {
	if rs == nil || rs.done == nil {
		return
	}
	rs.doneOnce.Do(func() {
		close(rs.done)
	})
}

var (
	proxyRelayStreams sync.Map // map[token]*relayStream
	wwwRelayStreams   sync.Map // map[streamID]*relayStream
)

// asRelayStream extracts a *relayStream from a sync.Map value, tolerating a
// missing or mismatched entry instead of panicking on the type assertion.
func asRelayStream(val any) (*relayStream, bool) {
	rs, ok := val.(*relayStream)
	return rs, ok && rs != nil
}

// loadRelayStream is the checked Load counterpart for the relay registries.
func loadRelayStream(m *sync.Map, streamID string) (*relayStream, bool) {
	val, ok := m.Load(streamID)
	if !ok {
		return nil, false
	}
	return asRelayStream(val)
}

// loadDeleteRelayStream is the checked LoadAndDelete counterpart.
func loadDeleteRelayStream(m *sync.Map, streamID string) (*relayStream, bool) {
	val, ok := m.LoadAndDelete(streamID)
	if !ok {
		return nil, false
	}
	return asRelayStream(val)
}

func verifyAuxRouteAgent(agentUUID, remoteAddr, route string) bool {
	if agentUUID == "" {
		logging.Errorf("%s relay: blocked stream from %s with empty agentUUID", route, remoteAddr)
		return false
	}
	if agents.AgentDB == nil {
		logging.Errorf("%s relay: AgentDB unavailable for %s from %s", route, util.AgentRef(agentUUID), remoteAddr)
		return false
	}
	pinnedKey, _, found, lookupErr := agents.GetPinnedIdentity(agentUUID)
	if lookupErr != nil {
		logging.Errorf("%s relay: AgentDB lookup failed for %s from %s: %v", route, util.AgentRef(agentUUID), remoteAddr, lookupErr)
		return false
	}
	if !found || pinnedKey == "" {
		logging.Warningf("%s relay: agent %s not enrolled or has empty pinned key from %s", route, util.AgentRef(agentUUID), remoteAddr)
		return false
	}
	return true
}

// handleProxyRelayStream is the C2-side endpoint of a SOCKS5 pivot relay.
// The agent opened this stream (Proxy route) after successfully dialing the
// requested target; its token identifies the operator-side SOCKS5 connection
// that is waiting for it. Once matched, the C2 answers the SOCKS5 CONNECT and
// acts as a pure byte relay between the two.
func handleProxyRelayStream(conn io.ReadWriteCloser, agentUUID, streamID, remoteAddr string, cancel context.CancelFunc) {
	defer cancel()
	defer conn.Close()

	if !verifyAuxRouteAgent(agentUUID, remoteAddr, "proxy") {
		return
	}
	streamID = strings.TrimSpace(streamID)
	if streamID == "" {
		logging.Warningf("proxy relay: empty stream id from %s", remoteAddr)
		return
	}

	entry := lookupPendingProxyEntry(streamID)
	if entry == nil {
		logging.Warningf("proxy relay: unknown token %q from %s (timeout or spoofed)", streamID, remoteAddr)
		return
	}
	if entry.agentUUID != agentUUID {
		logging.Warningf("proxy relay: agent %s hijacked token %q owned by %s", util.AgentRef(agentUUID), streamID, util.AgentRef(entry.agentUUID))
		return
	}

	// The agent dials the target BEFORE opening this stream, so its arrival is
	// the CONNECT acknowledgement — answer the operator now.
	entry.markStreamUp(conn)
	// A dispatch result that crossed this stream may already have failed the
	// CONNECT: this stream then belongs to an attempt the operator was told
	// about, so drop it instead of relaying.
	if entry.resultFailed() {
		return
	}
	// The outcome is decided: no dial-failure response will follow, so drop the
	// job bookkeeping we registered when ordering the agent.
	clearProxyJobBookkeeping(streamID)
	if err := socks5Reply(entry.sock, socks5RepSuccess, "0.0.0.0", 0); err != nil {
		logging.Errorf("proxy relay: CONNECT reply failed for %q: %v", streamID, err)
		entry.teardown()
		return
	}
	logging.Infof("SOCKS5 relay for %q established (agent %s)", streamID, util.AgentRef(agentUUID))

	relaySOCKS5Stream(entry.sock, conn, streamID)
	logging.Debugf("proxy relay for %q finished", streamID)
	entry.teardown()
}

// relaySOCKS5Stream pumps bytes between the operator-side SOCKS5 connection
// and the agent's relay stream. Data flow in either direction resets the idle
// timer; when the relay stays idle for socks5RelayIdleTimeout (or either leg
// finishes) both connections are closed so nothing lingers. The caller owns
// the surrounding bookkeeping (pending entry etc.) and calls teardown after
// this returns.
func relaySOCKS5Stream(sock net.Conn, stream io.ReadWriteCloser, token string) {
	// Bulk relay: skip per-frame padding so the tunnel does not inflate
	// large transfers. Reads are unchanged.
	stream = transport.NewBulkWriter(stream)

	var lastActivity atomic.Int64
	lastActivity.Store(time.Now().UnixNano())
	touch := func() { lastActivity.Store(time.Now().UnixNano()) }

	copyLoop := func(dst io.Writer, src io.Reader) {
		buf := make([]byte, 64*1024)
		for {
			n, rerr := src.Read(buf)
			if n > 0 {
				touch()
				if _, werr := dst.Write(buf[:n]); werr != nil {
					return
				}
			}
			if rerr != nil {
				return
			}
		}
	}

	done := make(chan struct{}, 2)
	go func() {
		copyLoop(sock, stream) // agent stream -> operator
		done <- struct{}{}
	}()
	go func() {
		copyLoop(stream, sock) // operator -> agent stream
		done <- struct{}{}
	}()

	watch := time.NewTicker(socks5RelayWatchInterval)
	defer watch.Stop()
	for {
		select {
		case <-done:
			// One leg finished: close both so the other unblocks.
			_ = sock.Close()
			_ = stream.Close()
			return
		case <-watch.C:
			if time.Since(time.Unix(0, lastActivity.Load())) > socks5RelayIdleTimeout {
				logging.Infof("SOCKS5 relay %s idle for %s, tearing down", token, socks5RelayIdleTimeout)
				_ = sock.Close()
				_ = stream.Close()
				return
			}
		}
	}
}

func handleWWWRelayStream(conn io.ReadWriteCloser, agentUUID, streamID, remoteAddr string) {
	if !verifyAuxRouteAgent(agentUUID, remoteAddr, "www") {
		conn.Close()
		return
	}
	// Bulk relay: files pushed to the agent skip per-frame padding.
	conn = transport.NewBulkWriter(conn)
	streamID = strings.TrimSpace(streamID)
	if streamID == "" {
		logging.Warningf("www relay: empty stream id from %s", remoteAddr)
		conn.Close()
		return
	}

	// The agent may only fetch a file an operator registered for it. The key is
	// scoped by agent, so an entry for one agent can never satisfy another
	// agent's request (stable module names are otherwise identical).
	key := network.WWWDownloadKey(agentUUID, streamID)
	val, found := network.WWWDownloads.Load(key)
	if !found {
		logging.Errorf("www relay: refused %q from agent %s: no operator-registered download", streamID, util.AgentRef(agentUUID))
		conn.Close()
		return
	}
	dl, ok := val.(*network.WWWDownload)
	if !ok || dl == nil {
		network.WWWDownloads.Delete(key)
		logging.Errorf("www relay: refused %q: invalid registration", streamID)
		conn.Close()
		return
	}
	if dl.AgentUUID != "" && dl.AgentUUID != agentUUID {
		logging.Errorf("www relay: refused %q: registered for agent %s, requested by %s",
			streamID, util.AgentRef(dl.AgentUUID), util.AgentRef(agentUUID))
		conn.Close()
		return
	}
	// An agent-initiated fetch is served by the operator that owns the agent
	// (or the sole online operator in single-operator mode). A registration
	// made by a different operator would let it serve bytes to an agent it
	// does not control.
	ownerSession, err := wwwRelayOperatorFor(agentUUID)
	if err != nil {
		logging.Errorf("www relay: refused %q: %v", streamID, err)
		conn.Close()
		return
	}
	if dl.OperatorSession != "" && dl.OperatorSession != ownerSession {
		logging.Errorf("www relay: refused %q: registered by operator %s, but agent %s is served by %s",
			streamID, dl.OperatorSession, util.AgentRef(agentUUID), ownerSession)
		conn.Close()
		return
	}

	rs := &relayStream{ownerSession: ownerSession, conn: conn, done: make(chan struct{})}
	wwwRelayStreams.Store(streamID, rs)
	defer wwwRelayStreams.Delete(streamID)
	defer conn.Close()

	if err := fwdMsgToOperator(ownerSession, def.OperatorMsg{Tag: def.TagWWWRelayRequestPrefix + streamID}); err != nil {
		logging.Errorf("www relay: request forwarding failed for %q: %v", streamID, err)
		return
	}

	// Keep this stream alive until operator finishes or errors; otherwise agent receives EOF with empty body.
	<-rs.done

	// A zero-byte relay is a failure the agent can only report as "no data", so
	// say here what the agent could not know: how much was delivered and to
	// which operator session the request went.
	// A transient registration is a one-shot copy for this transfer. Module and
	// loader archives stay registered so a retry can fetch them again.
	if dl.Transient {
		network.WWWDownloads.Delete(key)
	}
	logging.Infof("www relay %q: delivered %d bytes to the agent (operator %s)",
		streamID, rs.bytes.Load(), ownerSession)
	if wwwRelayUnexpectedEmpty(dl, rs) {
		logging.Errorf("www relay %q: delivered nothing; check the operator's www root and the relay errors above", streamID)
	}
}

// wwwRelayOperatorFor resolves which operator should serve a WWW relay stream
// opened by agentUUID. A WWW stream fetches a file hosted in an operator's WWW
// root, so it must be served by the operator that currently owns the agent.
// When no operator holds the agent (an agent-initiated fetch such as a module
// download during check-in), it falls back to the sole online operator so
// single-operator deployments keep working; when several operators are online
// the request is ambiguous and is refused rather than letting an agent pick an
// arbitrary operator to serve from its filesystem.
func wwwRelayOperatorFor(agentUUID string) (string, error) {
	if owner := agentLockOwnerSession(agentUUID); owner != "" {
		return owner, nil
	}
	return getOnlyOperatorSession()
}

func getOnlyOperatorSession() (string, error) {
	count := 0
	session := ""
	OPERATORS.Range(func(key, _ any) bool {
		count++
		session, _ = key.(string)
		return true
	})
	if count != 1 || session == "" {
		return "", fmt.Errorf("www relay requires exactly one active operator session (have %d)", count)
	}
	return session, nil
}

func handleOperatorRelayFrame(operatorSession string, msg *def.OperatorMsg) {
	if msg == nil {
		return
	}
	tag := msg.Tag
	switch {
	case strings.HasPrefix(tag, def.TagProxyRelayBackPrefix):
		streamID := strings.TrimPrefix(tag, def.TagProxyRelayBackPrefix)
		if rs, ok := loadRelayStream(&proxyRelayStreams, streamID); ok {
			if rs.ownerSession != operatorSession {
				logging.Warningf("proxy relay owner mismatch for %q", streamID)
				return
			}
			rs.writeMu.Lock()
			_, _ = rs.conn.Write(msg.Response)
			rs.writeMu.Unlock()
		}
	case strings.HasPrefix(tag, def.TagProxyRelayDonePrefix):
		streamID := strings.TrimPrefix(tag, def.TagProxyRelayDonePrefix)
		if rs, ok := loadRelayStream(&proxyRelayStreams, streamID); ok {
			if rs.ownerSession == operatorSession {
				_ = rs.conn.Close()
			}
		}
	case strings.HasPrefix(tag, def.TagWWWRelayDataPrefix):
		streamID := strings.TrimPrefix(tag, def.TagWWWRelayDataPrefix)
		if rs, ok := loadRelayStream(&wwwRelayStreams, streamID); ok {
			if rs.ownerSession != operatorSession {
				logging.Warningf("www relay owner mismatch for %q", streamID)
				return
			}
			rs.writeMu.Lock()
			n, err := rs.conn.Write(msg.Response)
			rs.writeMu.Unlock()
			if n > 0 {
				rs.bytes.Add(int64(n))
			}
			if err != nil {
				logging.Errorf("www relay write failed for %q: %v", streamID, err)
				rs.failed.Store(true)
				wwwRelayStreams.Delete(streamID)
				rs.signalDone()
				_ = rs.conn.Close()
			}
		}
	case strings.HasPrefix(tag, def.TagWWWRelayDonePrefix):
		streamID := strings.TrimPrefix(tag, def.TagWWWRelayDonePrefix)
		if rs, ok := loadDeleteRelayStream(&wwwRelayStreams, streamID); ok {
			if rs.ownerSession == operatorSession {
				rs.signalDone()
				_ = rs.conn.Close()
			}
		}
	case strings.HasPrefix(tag, def.TagWWWRelayErrorPrefix):
		streamID := strings.TrimPrefix(tag, def.TagWWWRelayErrorPrefix)
		logging.Errorf("WWW relay failed for %q: %s", streamID, string(msg.Response))
		if rs, ok := loadDeleteRelayStream(&wwwRelayStreams, streamID); ok {
			if rs.ownerSession == operatorSession {
				rs.failed.Store(true)
				rs.signalDone()
				_ = rs.conn.Close()
			}
		}
	}
}
