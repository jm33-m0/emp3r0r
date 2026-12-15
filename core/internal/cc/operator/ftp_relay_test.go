package operator

import (
	"testing"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/base/network"
)

func TestDropFTPRelayConnKeepsStreamForStartedHandler(t *testing.T) {
	token := "race-token-"
	sh := &network.StreamHandler{Token: token}
	network.FTPStreams.Store("token:"+token, sh)
	rc := newRelayFTPConn()
	ftpRelayConns.Store(token, rc)
	t.Cleanup(func() {
		network.FTPStreams.Delete("token:" + token)
		ftpRelayConns.Delete(token)
	})

	dropFTPRelayConn(token)

	if _, ok := network.FTPStreams.Load("token:" + token); !ok {
		t.Fatal("drop removed the local stream before the handler could read it")
	}
	if _, ok := ftpRelayConns.Load(token); ok {
		t.Fatal("drop left the relay connection registered")
	}
	select {
	case <-rc.closed:
	default:
		t.Fatal("drop did not close the relay connection")
	}
}

func TestDropFTPRelayConnRemovesStreamWithoutHandler(t *testing.T) {
	token := "no-handler-"
	sh := &network.StreamHandler{Token: token}
	network.FTPStreams.Store("token:"+token, sh)
	t.Cleanup(func() { network.FTPStreams.Delete("token:" + token) })

	dropFTPRelayConn(token)

	if _, ok := network.FTPStreams.Load("token:" + token); ok {
		t.Fatal("drop left a stream with no handler registered")
	}
}
