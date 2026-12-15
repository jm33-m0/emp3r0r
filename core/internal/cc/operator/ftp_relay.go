package operator

import (
	"fmt"
	"io"
	"strings"
	"sync"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/api/client"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/base/ftp"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/base/network"
	"github.com/jm33-m0/emp3r0r/core/internal/def"
	"github.com/jm33-m0/emp3r0r/core/lib/logging"
)

type relayFTPConn struct {
	ch     chan []byte
	closed chan struct{}
	once   sync.Once
	buf    []byte
}

func newRelayFTPConn() *relayFTPConn {
	return &relayFTPConn{
		ch:     make(chan []byte, 64),
		closed: make(chan struct{}),
	}
}

func (c *relayFTPConn) Read(p []byte) (int, error) {
	for len(c.buf) == 0 {
		select {
		case chunk := <-c.ch:
			c.buf = chunk
		case <-c.closed:
			// The transfer is over, but a frame that was already queued still
			// belongs to the stream: the receiver's gzip reader fails with
			// "unexpected EOF" if the tail is dropped.
			select {
			case chunk := <-c.ch:
				c.buf = chunk
				continue
			default:
				return 0, io.EOF
			}
		}
	}
	n := copy(p, c.buf)
	c.buf = c.buf[n:]
	return n, nil
}

func (c *relayFTPConn) Write(_ []byte) (int, error) {
	return 0, fmt.Errorf("relayFTPConn is read-only")
}

func (c *relayFTPConn) Close() error {
	// The queue is never closed: a frame can arrive after the transfer ends,
	// and sending on a closed channel would panic. Readers stop on c.closed
	// once the queue is empty.
	c.once.Do(func() { close(c.closed) })
	return nil
}

func (c *relayFTPConn) Push(data []byte) error {
	chunk := append([]byte(nil), data...)
	select {
	case <-c.closed:
		return io.EOF
	default:
	}
	select {
	case c.ch <- chunk:
		return nil
	case <-c.closed:
		return io.EOF
	}
}

var ftpRelayConns sync.Map // map[token]*relayFTPConn

// dropFTPRelayConn removes token from the relay registry and closes its
// connection, then tells the server to drop the stream registration. The local
// stream entry stays when a relay handler was started: the agent can close a
// tiny transfer before HandleFTPStream's goroutine gets scheduled, and deleting
// the entry here would make that handler time out and lose the already-buffered
// data. HandleFTPStream's cleanup removes the local entry after draining.
func dropFTPRelayConn(token string) {
	val, ok := ftpRelayConns.LoadAndDelete(token)
	started := ok
	if started {
		if rc, ok := val.(*relayFTPConn); ok && rc != nil {
			_ = rc.Close()
		}
	}

	filePath := ""
	network.FTPStreams.Range(func(k, v any) bool {
		sh, isSh := v.(*network.StreamHandler)
		if !isSh || sh == nil || sh.Token != token {
			return true
		}
		if key, isStr := k.(string); isStr && !strings.HasPrefix(key, "token:") {
			filePath = key
		}
		if !started {
			network.FTPStreams.Delete(k)
		}
		return true
	})
	if filePath != "" {
		if err := client.UnregisterFTPStream(token, filePath); err != nil {
			logging.Warningf("ftp relay: unregister token %q: %v", token, err)
		}
	}
}

func getOrCreateFTPRelay(token string) (*relayFTPConn, error) {
	if val, ok := ftpRelayConns.Load(token); ok {
		if conn, castOK := val.(*relayFTPConn); castOK && conn != nil {
			return conn, nil
		}
	}

	streamVal, ok := network.FTPStreams.Load("token:" + token)
	if !ok {
		return nil, fmt.Errorf("ftp relay token %q not registered locally", token)
	}
	sh, ok := streamVal.(*network.StreamHandler)
	if !ok || sh == nil {
		return nil, fmt.Errorf("ftp relay token %q has invalid stream handler", token)
	}
	if sh.OperatorSession == "" {
		sh.OperatorSession = client.SessionID
	}

	conn := newRelayFTPConn()
	actual, loaded := ftpRelayConns.LoadOrStore(token, conn)
	if loaded {
		if existing, ok := actual.(*relayFTPConn); ok && existing != nil {
			return existing, nil
		}
		// The registry held an unexpected value; publish our connection so the
		// caller and later readers agree on one instance.
		ftpRelayConns.Store(token, conn)
	}

	go ftp.HandleFTPStream(conn, token, "relay", func() {})
	return conn, nil
}

func handleFTPRelayMessage(data *def.OperatorMsg) bool {
	if data == nil {
		return false
	}

	tag := data.Tag
	switch {
	case strings.HasPrefix(tag, def.TagFTPRelayDataPrefix):
		token := strings.TrimPrefix(tag, def.TagFTPRelayDataPrefix)
		conn, err := getOrCreateFTPRelay(token)
		if err != nil {
			logging.Errorf("ftp relay setup failed for token %q: %v", token, err)
			return true
		}
		if err := conn.Push(data.Response); err != nil {
			logging.Errorf("ftp relay push failed for token %q: %v", token, err)
		}
		return true
	case strings.HasPrefix(tag, def.TagFTPRelayDonePrefix):
		token := strings.TrimPrefix(tag, def.TagFTPRelayDonePrefix)
		dropFTPRelayConn(token)
		return true
	case strings.HasPrefix(tag, def.TagFTPRelayErrorPrefix):
		token := strings.TrimPrefix(tag, def.TagFTPRelayErrorPrefix)
		logging.Errorf("FTP relay failed for token %q: %s", token, string(data.Response))
		dropFTPRelayConn(token)
		return true
	default:
		return false
	}
}
