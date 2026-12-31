package engine

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/sandbox"
	"github.com/jm33-m0/emp3r0r/core/lib/logging"
)

type fakeSFTPGuest struct {
	*fakeGuestRunner
	uploadedLocal   string
	uploadedGuest   string
	downloadedGuest string
	downloadedLocal string
	bytes           int64
	downloadErr     error
}

func (f *fakeSFTPGuest) UploadFile(_ context.Context, localPath, guestPath string) (GuestFileTransfer, error) {
	f.uploadedLocal = localPath
	f.uploadedGuest = guestPath
	return GuestFileTransfer{LocalPath: localPath, GuestPath: guestPath, Bytes: f.bytes}, nil
}

func (f *fakeSFTPGuest) DownloadFile(_ context.Context, guestPath, localPath string) (GuestFileTransfer, error) {
	f.downloadedGuest = guestPath
	f.downloadedLocal = localPath
	if f.downloadErr != nil {
		return GuestFileTransfer{}, f.downloadErr
	}
	return GuestFileTransfer{LocalPath: localPath, GuestPath: guestPath, Bytes: f.bytes}, nil
}

func TestGuestSFTPToolUploadsAndDownloads(t *testing.T) {
	guest := &fakeSFTPGuest{fakeGuestRunner: &fakeGuestRunner{}, bytes: 4}
	e := newGuestToolTestEvolver(t, guest)
	local := filepath.Join(e.cfg.StoreRoot, "artifact.exe")
	if err := os.WriteFile(local, []byte("data"), 0o600); err != nil {
		t.Fatal(err)
	}
	toolUnderTest := e.guestSFTPTool()

	res, err := toolUnderTest.Call(context.Background(), json.RawMessage(`{
		"action":"upload","local_path":"`+strings.ReplaceAll(local, `\`, `\\`)+`","guest_path":"C:\\LitterBox\\emp-debug\\artifact.exe"
	}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("upload: err=%v result=%+v", err, res)
	}
	if guest.uploadedLocal != local || guest.uploadedGuest != `C:\LitterBox\emp-debug\artifact.exe` {
		t.Fatalf("upload paths = %q -> %q", guest.uploadedLocal, guest.uploadedGuest)
	}
	if !strings.Contains(res.Flatten(), `"bytes":4`) {
		t.Fatalf("upload result = %s", res.Flatten())
	}

	res, err = toolUnderTest.Call(context.Background(), json.RawMessage(`{"action":"download","guest_path":"C:\\LitterBox\\Results\\out.log"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("download: err=%v result=%+v", err, res)
	}
	if guest.downloadedGuest != `C:\LitterBox\Results\out.log` {
		t.Fatalf("download guest = %q", guest.downloadedGuest)
	}
	if !strings.HasPrefix(guest.downloadedLocal, filepath.Join(e.cfg.StoreRoot, "guest-downloads")+string(os.PathSeparator)) {
		t.Fatalf("download local = %q", guest.downloadedLocal)
	}
	if filepath.Base(guest.downloadedLocal) != "out.log" {
		t.Fatalf("download name = %q", guest.downloadedLocal)
	}
}

func TestGuestSFTPToolRejectsOutsideStore(t *testing.T) {
	guest := &fakeSFTPGuest{fakeGuestRunner: &fakeGuestRunner{}}
	e := newGuestToolTestEvolver(t, guest)
	outside := filepath.Join(t.TempDir(), "outside.exe")
	if err := os.WriteFile(outside, []byte("data"), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := e.guestSFTPTool().Call(context.Background(), json.RawMessage(`{
		"action":"upload","local_path":"`+strings.ReplaceAll(outside, `\`, `\\`)+`","guest_path":"C:\\LitterBox\\emp-debug\\outside.exe"
	}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "inside the loop store") {
		t.Fatalf("outside-store upload result = %+v / %s", res, res.Flatten())
	}
	if guest.uploadedLocal != "" {
		t.Fatalf("outside-store upload reached the guest: %q", guest.uploadedLocal)
	}
}

func TestGuestSFTPToolRejectsSensitiveStoreFiles(t *testing.T) {
	guest := &fakeSFTPGuest{fakeGuestRunner: &fakeGuestRunner{}}
	e := newGuestToolTestEvolver(t, guest)
	for _, rel := range []string{
		"guest_known_hosts",
		"telemetry.db",
		"telemetry.db-wal",
		filepath.Join("transcripts", "loop", "session.jsonl"),
		filepath.Join("git", "loop", "HEAD"),
	} {
		full := filepath.Join(e.cfg.StoreRoot, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("secret"), 0o600); err != nil {
			t.Fatal(err)
		}
		res, err := e.guestSFTPTool().Call(context.Background(), json.RawMessage(`{
			"action":"upload","local_path":"`+filepath.ToSlash(rel)+`","guest_path":"C:\\LitterBox\\emp-debug\\leak.bin"
		}`), nil)
		if err != nil {
			t.Fatal(err)
		}
		if !res.IsError || !strings.Contains(res.Flatten(), "sensitive store file") {
			t.Fatalf("sensitive upload %q result = %+v / %s, want rejection", rel, res, res.Flatten())
		}
		if guest.uploadedLocal != "" {
			t.Fatalf("sensitive upload %q reached guest", rel)
		}
	}
}

func TestGuestSFTPToolRejectsInvalidGuestPaths(t *testing.T) {
	guest := &fakeSFTPGuest{fakeGuestRunner: &fakeGuestRunner{}}
	e := newGuestToolTestEvolver(t, guest)
	for _, bad := range []string{
		"relative.log",
		`C:\`,
		`\\evil\share\file.log`,
		`C:\LitterBox\..\Windows\win.ini`,
		`C:\LitterBox\dir\`,
	} {
		raw, _ := json.Marshal(map[string]any{"action": "download", "guest_path": bad})
		res, err := e.guestSFTPTool().Call(context.Background(), raw, nil)
		if err != nil {
			t.Fatal(err)
		}
		if !res.IsError {
			t.Fatalf("invalid guest_path %q was accepted: %s", bad, res.Flatten())
		}
	}
}

func TestGuestSFTPToolDownloadDoesNotOverwriteAndCleansUpOnError(t *testing.T) {
	guest := &fakeSFTPGuest{fakeGuestRunner: &fakeGuestRunner{}, bytes: 10}
	e := newGuestToolTestEvolver(t, guest)
	toolUnderTest := e.guestSFTPTool()

	res1, err := toolUnderTest.Call(context.Background(), json.RawMessage(`{"action":"download","guest_path":"C:\\run1\\out.log"}`), nil)
	if err != nil || res1.IsError {
		t.Fatalf("download 1: err=%v res=%s", err, res1.Flatten())
	}
	first := guest.downloadedLocal

	res2, err := toolUnderTest.Call(context.Background(), json.RawMessage(`{"action":"download","guest_path":"C:\\run2\\out.log"}`), nil)
	if err != nil || res2.IsError {
		t.Fatalf("download 2: err=%v res=%s", err, res2.Flatten())
	}
	second := guest.downloadedLocal
	if first == second {
		t.Fatalf("repeated basename download overwrote path %q", first)
	}
	if filepath.Base(first) != "out.log" || filepath.Base(second) != "out.log" {
		t.Fatalf("basenames = %q, %q, want out.log", filepath.Base(first), filepath.Base(second))
	}

	guest.downloadErr = errors.New("sftp read failed")
	res3, err := toolUnderTest.Call(context.Background(), json.RawMessage(`{"action":"download","guest_path":"C:\\run3\\out.log"}`), nil)
	if err != nil || !res3.IsError {
		t.Fatalf("expected download failure: err=%v res=%s", err, res3.Flatten())
	}
	if _, statErr := os.Stat(filepath.Dir(guest.downloadedLocal)); !os.IsNotExist(statErr) {
		t.Fatalf("failed download left empty subdirectory %q behind", filepath.Dir(guest.downloadedLocal))
	}
}

func TestGuestSFTPRequiresGuestPath(t *testing.T) {
	guest := &fakeSFTPGuest{fakeGuestRunner: &fakeGuestRunner{}}
	e := newGuestToolTestEvolver(t, guest)
	res, err := e.guestSFTPTool().Call(context.Background(), json.RawMessage(`{"action":"download","guest_path":"  "}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "guest_path is required") {
		t.Fatalf("empty guest path result = %+v / %s", res, res.Flatten())
	}
}

func TestGuestDownloadNameStaysBounded(t *testing.T) {
	longWithDot := strings.Repeat("a", 95) + ".log"
	for _, test := range []struct {
		guest string
		want  string
	}{
		{`C:\LitterBox\Results\dynamic.json`, "dynamic.json"},
		{`../../etc/passwd`, "passwd"},
		{`C:\LitterBox\Results\weird name?.log`, "weird_name_.log"},
		{`C:\`, ""},
		{`C:\LitterBox\` + longWithDot, strings.Repeat("a", 95)},
	} {
		if got := guestDownloadName(test.guest); got != test.want {
			t.Fatalf("guestDownloadName(%q) = %q, want %q", test.guest, got, test.want)
		}
	}
}

func TestGuestSFTPToolEndToEndRealSFTPServer(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX path end-to-end SFTP tool test runs on Linux")
	}
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatal(err)
	}
	clientPub, clientPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshClientPub, err := ssh.NewPublicKey(clientPub)
	if err != nil {
		t.Fatal(err)
	}
	pemBlock, err := ssh.MarshalPrivateKey(clientPriv, "")
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(t.TempDir(), "sftp_ed25519")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(pemBlock), 0o600); err != nil {
		t.Fatal(err)
	}
	serverCfg := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if bytes.Equal(key.Marshal(), sshClientPub.Marshal()) {
				return &ssh.Permissions{}, nil
			}
			return nil, errors.New("unauthorized")
		},
	}
	serverCfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			rawConn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				sConn, chans, reqs, srvErr := ssh.NewServerConn(c, serverCfg)
				if srvErr != nil {
					return
				}
				defer func() { _ = sConn.Close() }()
				go ssh.DiscardRequests(reqs)
				for newChan := range chans {
					if newChan.ChannelType() != "session" {
						_ = newChan.Reject(ssh.UnknownChannelType, "unsupported")
						continue
					}
					ch, chReqs, acceptChErr := newChan.Accept()
					if acceptChErr != nil {
						continue
					}
					go func(channel ssh.Channel, requests <-chan *ssh.Request) {
						defer func() { _ = channel.Close() }()
						for req := range requests {
							if req.Type == "subsystem" && len(req.Payload) >= 4 && string(req.Payload[4:]) == "sftp" {
								_ = req.Reply(true, nil)
								srv, sftpErr := sftp.NewServer(channel)
								if sftpErr != nil {
									return
								}
								_ = srv.Serve()
								_ = srv.Close()
								return
							}
							if req.WantReply {
								_ = req.Reply(false, nil)
							}
						}
					}(ch, chReqs)
				}
			}(rawConn)
		}
	}()

	storeRoot := t.TempDir()
	remoteDir := t.TempDir()
	tcpAddr := ln.Addr().(*net.TCPAddr)
	guest, err := sandbox.NewGuestSSH(model.GuestSSHConfig{
		Platform:    platformLinux,
		Host:        "127.0.0.1",
		Port:        tcpAddr.Port,
		User:        "penguinbox",
		KeyPath:     keyPath,
		Fingerprint: ssh.FingerprintSHA256(hostSigner.PublicKey()),
		ExcludePath: remoteDir,
		Timeout:     10 * time.Second,
	}, storeRoot)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = guest.Close() }()

	e := &evolver{
		cfg: EvolveConfig{
			Platform:  platformLinux,
			StoreRoot: storeRoot,
			Guest: &GuestSSHConfig{
				Platform: platformLinux, Host: "127.0.0.1", Port: tcpAddr.Port,
				User: "penguinbox", ExcludePath: remoteDir,
			},
		},

		logf: func(logging.Class, string, ...any) {}, debugState: debugState{guest: guest},
	}
	toolUnderTest := e.guestSFTPTool()

	// Upload a file from the loop store through GuestSFTP to the real SFTP server.
	srcPath := filepath.Join(storeRoot, "shellcode", "agent.bin")
	if err := os.MkdirAll(filepath.Dir(srcPath), 0o700); err != nil {
		t.Fatal(err)
	}
	wantBytes := []byte("real-sftp-roundtrip-payload-bytes")
	if err := os.WriteFile(srcPath, wantBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	remoteFile := filepath.Join(remoteDir, "agent.bin")
	upArgs, _ := json.Marshal(map[string]any{
		"action":     "upload",
		"local_path": "shellcode/agent.bin",
		"guest_path": remoteFile,
	})
	upRes, err := toolUnderTest.Call(t.Context(), upArgs, nil)
	if err != nil || upRes.IsError {
		t.Fatalf("GuestSFTP upload failed: err=%v res=%s", err, upRes.Flatten())
	}
	gotRemote, err := os.ReadFile(remoteFile)
	if err != nil || !bytes.Equal(gotRemote, wantBytes) {
		t.Fatalf("remote uploaded file = %q err=%v, want %q", gotRemote, err, wantBytes)
	}

	// Download that file back through GuestSFTP into <store>/guest-downloads/<rand>/agent.bin.
	downArgs, _ := json.Marshal(map[string]any{
		"action":     "download",
		"guest_path": remoteFile,
	})
	downRes, err := toolUnderTest.Call(t.Context(), downArgs, nil)
	if err != nil || downRes.IsError {
		t.Fatalf("GuestSFTP download failed: err=%v res=%s", err, downRes.Flatten())
	}
	var transfer GuestFileTransfer
	if err := json.Unmarshal([]byte(downRes.Flatten()), &transfer); err != nil {
		t.Fatalf("unmarshal GuestSFTP download result: %v (%s)", err, downRes.Flatten())
	}
	if transfer.Bytes != int64(len(wantBytes)) || filepath.Base(transfer.LocalPath) != "agent.bin" {
		t.Fatalf("download transfer = %+v", transfer)
	}
	gotLocal, err := os.ReadFile(transfer.LocalPath)
	if err != nil || !bytes.Equal(gotLocal, wantBytes) {
		t.Fatalf("downloaded file = %q err=%v, want %q", gotLocal, err, wantBytes)
	}
}
