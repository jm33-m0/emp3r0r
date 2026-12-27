package server

import (
	"testing"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/base/network"
)

func TestWWWRelayUnexpectedEmpty(t *testing.T) {
	cases := []struct {
		name     string
		dl       *network.WWWDownload
		bytes    int64
		failed   bool
		wantFail bool
	}{
		{
			name:     "verified empty file succeeded",
			dl:       &network.WWWDownload{ExpectedSize: 0, Checksum: emptyFileSHA256},
			bytes:    0,
			failed:   false,
			wantFail: false,
		},
		{
			name:     "empty file relay errored",
			dl:       &network.WWWDownload{ExpectedSize: 0, Checksum: emptyFileSHA256},
			bytes:    0,
			failed:   true,
			wantFail: true,
		},
		{
			name:     "unspecified size with non-empty checksum delivered nothing",
			dl:       &network.WWWDownload{ExpectedSize: 0, Checksum: "deadbeef"},
			bytes:    0,
			failed:   false,
			wantFail: true,
		},
		{
			name:     "unspecified size without checksum delivered nothing",
			dl:       &network.WWWDownload{ExpectedSize: 0},
			bytes:    0,
			failed:   false,
			wantFail: true,
		},
		{
			name:     "expected non-empty file delivered nothing",
			dl:       &network.WWWDownload{ExpectedSize: 42, Checksum: "deadbeef"},
			bytes:    0,
			failed:   false,
			wantFail: true,
		},
		{
			name:     "non-empty transfer delivered bytes",
			dl:       &network.WWWDownload{ExpectedSize: 42, Checksum: "deadbeef"},
			bytes:    42,
			failed:   false,
			wantFail: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rs := &relayStream{}
			rs.bytes.Store(tc.bytes)
			rs.failed.Store(tc.failed)
			if got := wwwRelayUnexpectedEmpty(tc.dl, rs); got != tc.wantFail {
				t.Fatalf("wwwRelayUnexpectedEmpty() = %v, want %v", got, tc.wantFail)
			}
		})
	}
}
