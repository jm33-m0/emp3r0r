package sandbox

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

type zeroStream struct{}

func (zeroStream) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

func TestDoAcceptsLinuxSizedSandboxResponse(t *testing.T) {
	const size = 64<<20 + 1
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if _, err := io.CopyN(w, zeroStream{}, size); err != nil {
			t.Errorf("write response: %v", err)
		}
	}))
	defer server.Close()

	client, err := NewClient(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	data, _, err := client.do(context.Background(), http.MethodGet, "/api/results/dynamic/test", "", nil)
	if err != nil {
		t.Fatalf("do: %v", err)
	}
	if len(data) != size {
		t.Fatalf("response bytes = %d, want %d", len(data), size)
	}
}
