package builder

import (
	"bytes"
	"debug/elf"
	"debug/pe"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jm33-m0/emp3r0r/core/internal/def"
	"github.com/jm33-m0/emp3r0r/core/internal/live"
	"github.com/jm33-m0/emp3r0r/core/internal/transport"
	"github.com/jm33-m0/emp3r0r/core/lib/util"
)

func TestCAgentBuildArgs(t *testing.T) {
	args := cAgentBuildArgs("/src", "/tmp/cfg.c", CAgentProviders{
		Crypto:    "mbedtls",
		Gzip:      "none",
		Transport: "libcurl",
		Dynload:   "auto",
		Glibc:     "2.17",
		Libc:      "musl",
		Arch:      "arm64",
		Bof:       "0",
		Rvvm:      "0",
		Spoof:     "none",
		Sleepmask: "none",
	})
	joined := strings.Join(args, " ")
	for _, want := range []string{
		"-C /src",
		"agent",
		"CONFIG_SRC=/tmp/cfg.c",
		"ARCH=arm64",
		"CRYPTO=mbedtls",
		"GZIP=none",
		"TRANSPORT=libcurl",
		"DYNLOAD_MODE=auto",
		"GLIBC_VERSION=2.17",
		"LIBC=musl",
		"BOF=0",
		"RVVM=0",
		"SPOOF=none",
		"SLEEPMASK=none",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("build args missing %q: %v", want, args)
		}
	}
}

func TestCAgentBuildArgsOmitsEmptyProviders(t *testing.T) {
	args := cAgentBuildArgs("/src", "/cfg", CAgentProviders{})
	joined := strings.Join(args, " ")
	for _, unwanted := range []string{"ARCH=", "CRYPTO=", "GZIP=", "TRANSPORT=", "DYNLOAD_MODE=", "GLIBC_VERSION=", "LIBC=", "BOF=", "RVVM=", "SPOOF=", "SLEEPMASK=", "PICO_SPEC="} {
		if strings.Contains(joined, unwanted) {
			t.Errorf("empty provider should be omitted, got %q", joined)
		}
	}
}

func TestCAgentBuildArgsCustomTransport(t *testing.T) {
	args := cAgentBuildArgs("/src", "/cfg", CAgentProviders{
		Transport: "mydns",
	})
	if !strings.Contains(strings.Join(args, " "), "TRANSPORT=mydns") {
		t.Fatalf("custom transport missing from build args: %v", args)
	}
}

func TestCAgentBuildArgsCustomSpec(t *testing.T) {
	args := cAgentBuildArgs("/src", "/cfg", CAgentProviders{
		Platform: "windows",
		Format:   "pico",
		Spec:     "build/user.spec",
	})
	if !strings.Contains(strings.Join(args, " "), "PICO_SPEC=build/user.spec") {
		t.Fatalf("custom PICO spec missing from build args: %v", args)
	}
}

func TestCAgentBuildTarget(t *testing.T) {
	for format, want := range map[string]string{
		"":          "agent",
		"exe":       "agent",
		"dll":       "dll",
		"pico":      "pico",
		"so":        "so",
		"shellcode": "so",
	} {
		args := cAgentBuildArgs("/src", "/cfg", CAgentProviders{Format: format})
		if args[2] != want {
			t.Errorf("format %q builds target %q, want %q", format, args[2], want)
		}
	}
}

func TestValidateCAgentProviders(t *testing.T) {
	if err := ValidateCAgentProviders(CAgentProviders{}); err != nil {
		t.Fatalf("empty providers should be valid (Makefile defaults): %v", err)
	}
	valid := CAgentProviders{Crypto: "openssl", Gzip: "miniz", Transport: "libcurl", Dynload: "auto", Glibc: "2.17", Libc: "glibc", Arch: "arm64", Format: "so"}
	if err := ValidateCAgentProviders(valid); err != nil {
		t.Fatalf("valid providers rejected: %v", err)
	}
	validMusl := CAgentProviders{Transport: "libcurl", Dynload: "public", Libc: "musl", Arch: "riscv64"}
	if err := ValidateCAgentProviders(validMusl); err != nil {
		t.Fatalf("valid musl providers rejected: %v", err)
	}
	if err := ValidateCAgentProviders(CAgentProviders{Transport: "tor"}); err != nil {
		t.Fatalf("Tor provider rejected: %v", err)
	}
	if err := ValidateCAgentProviders(CAgentProviders{Transport: "mydns"}); err != nil {
		t.Fatalf("custom transport provider rejected: %v", err)
	}
	for _, bad := range []CAgentProviders{
		{Crypto: "bogus"},
		{Gzip: "zlib"},
		{Transport: "quic"},
		{Transport: "h2conn"},
		{Transport: "../mydns"},
		{Transport: "MyDNS"},
		{Dynload: "magic"},
		{Glibc: "1.0"},
		{Libc: "uclibc"},
		{Arch: "mips"},
		{Libc: "musl", Dynload: "libc_dl"},
		{Libc: "musl", Dynload: "auto"},
		{Format: "elf"},
		{Format: "dll"},
		{Format: "exe", Spec: "custom.spec"},
		{Platform: "windows", Format: "exe", Spec: "custom.spec"},
		{Platform: "linux", Format: "pico", Spec: "custom.spec"},
		{Libc: "musl", Format: "shellcode"},
		{Arch: "arm64", Format: "shellcode"},
		{Libc: "glibc", Arch: "riscv64"},
		{Bof: "maybe"},
		{Rvvm: "maybe"},
		{Sleepmask: "bogus"},
	} {
		if err := ValidateCAgentProviders(bad); err == nil {
			t.Errorf("expected error for %+v", bad)
		}
	}
}

// setupCAgentBuildEnv points the on-demand builder at the checkout's c_agent
// tree and a temp workspace, and skips when the pinned zig toolchain or the
// source is unavailable. The previous globals are restored when the test ends.
func setupCAgentBuildEnv(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("zig"); err != nil {
		t.Skip("zig is required to build the C agent")
	}
	coreDir, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		t.Fatalf("resolve core dir: %v", err)
	}
	if !util.IsFileExist(filepath.Join(coreDir, "c_agent", "Makefile")) {
		t.Skip("core/c_agent source not available")
	}
	tmp := t.TempDir()
	origData, origWS, origCfg, origRT := live.EmpDataDir, live.EmpWorkSpace, live.EmpConfigFile, live.RuntimeConfig
	t.Cleanup(func() {
		live.EmpDataDir, live.EmpWorkSpace, live.EmpConfigFile, live.RuntimeConfig = origData, origWS, origCfg, origRT
	})
	live.EmpDataDir = coreDir
	live.EmpWorkSpace = tmp
	live.EmpConfigFile = filepath.Join(tmp, "emp3r0r.json")
	live.RuntimeConfig = &def.Config{}
}

// TestCAgentTransportForEndpoint keeps the transport provider consistent with
// the endpoint scheme the C agent will actually dial.
func TestCAgentTransportForEndpoint(t *testing.T) {
	cases := []struct {
		platform, transport, endpoint, channel, want string
	}{
		{"linux", "http_raw", "http://c2:8080", "http_poll", "http_raw"},
		{"linux", "http_raw", "https://c2:8443", "http_poll", "mbedtls"},
		{"linux", "", "http://c2:8080", "http_poll", "mbedtls"},
		{"linux", "", "https://c2:8443", "http_poll", "mbedtls"},
		{"windows", "http_raw", "https://c2:8443", "http_poll", "mbedtls"},
		{"windows", "http_raw", "http://c2:8080", "http_poll", "http_raw"},
		{"linux", "http_raw", "http://c2", "h2conn", "http_raw"},
		{"windows", "http_raw", "http://c2", "quic", "http_raw"},
		{"linux", "tor", "https://c2:8443", "http_poll", "tor"},
		{"windows", "winhttp", "http://c2", "http_poll", "winhttp"},
	}
	for _, c := range cases {
		if got := CAgentTransportForEndpoint(c.platform, c.transport, c.endpoint, c.channel); got != c.want {
			t.Errorf("platform=%s transport=%s endpoint=%s channel=%s: got %s, want %s",
				c.platform, c.transport, c.endpoint, c.channel, got, c.want)
		}
	}
}

func TestCAgentArtifactName(t *testing.T) {
	agentUUID := "11111111-2222-4333-8444-555555555555"
	runtimeConfig := &def.Config{
		CCAddress:  "https://c2.example.com",
		CCHTTPPort: "8080",
		DoHServer:  "https://1.1.1.1/dns-query",
	}
	providers := CAgentProviders{
		Crypto:    "mbedtls",
		Gzip:      "none",
		Transport: "http_raw",
		Dynload:   "auto",
		Glibc:     "2.17",
		Libc:      "glibc",
		Arch:      "arm64",
		Format:    "so",
	}
	want := "c_agent_linux_arm64_so_glibc-2.17_http-raw_mbedtls_none_auto_" +
		"doh-1.1.1.1_c2.example.com_8080_11111111.so"
	if got := cAgentArtifactName(providers, runtimeConfig, agentUUID); got != want {
		t.Fatalf("artifact name = %q, want %q", got, want)
	}

	// Empty provider fields must describe the Makefile defaults, not an empty
	// or timestamped name.
	wantDefault := "c_agent_linux_amd64_exe_glibc-2.17_mbedtls_mbedtls_miniz_auto_11111111"
	if got := cAgentArtifactName(CAgentProviders{}, nil, agentUUID); got != wantDefault {
		t.Fatalf("default artifact name = %q, want %q", got, wantDefault)
	}
}

// TestGenerateCAgentWorkflow exercises the full operator path: shared config
// plumbing, per-build config key, on-demand `make`, and the copied artifact.
// It is skipped unless the pinned zig toolchain and the C agent source are
// available, and is otherwise covered end to end by the stager suite's
// TestCAgentEndToEnd.
func TestGenerateCAgentWorkflow(t *testing.T) {
	setupCAgentBuildEnv(t)

	res, err := GenerateCAgentWorkflow(AgentConfig{}, CAgentProviders{Crypto: "openssl", Gzip: "miniz"}, nil)
	if err != nil {
		t.Fatalf("GenerateCAgentWorkflow: %v", err)
	}
	if !util.IsFileExist(res.OutputFile) {
		t.Fatalf("output not produced: %s", res.OutputFile)
	}
	if !strings.HasPrefix(filepath.Base(res.OutputFile), "c_agent_linux_amd64_exe_glibc-2.17_") {
		t.Errorf("unexpected output name %q", res.OutputFile)
	}
	if res.AgentUUID == "" || res.ConfigSize == 0 {
		t.Fatalf("incomplete result: %+v", res)
	}
}

func TestGenerateCAgentCustomTransport(t *testing.T) {
	setupCAgentBuildEnv(t)

	mode := "tor"
	address := "abcdefghijklmnop.onion:80"
	res, err := GenerateCAgentWorkflow(AgentConfig{
		CCAddress:            &address,
		C2ChannelMode:        &mode,
		AllowCustomTransport: true,
		TransportOptions:     map[string]string{"socks5": "127.0.0.1:9050"},
	}, CAgentProviders{Transport: "tor"}, nil)
	if err != nil {
		t.Fatalf("GenerateCAgentWorkflow(tor): %v", err)
	}
	if !util.IsFileExist(res.OutputFile) {
		t.Fatalf("output not produced: %s", res.OutputFile)
	}
	if live.RuntimeConfig.C2ChannelMode != mode {
		t.Fatalf("channel mode = %q, want %q", live.RuntimeConfig.C2ChannelMode, mode)
	}
	if got := live.RuntimeConfig.TransportOptions["socks5"]; got != "127.0.0.1:9050" {
		t.Fatalf("transport option = %q", got)
	}
}

// TestGenerateCAgentMuslDynamic pins that a musl build links against musl's
// dynamic loader rather than the static default: dynload needs a loader and a
// /proc/self/maps libc segment to resolve dlopen/dlsym/dlclose.
func TestGenerateCAgentMuslDynamic(t *testing.T) {
	setupCAgentBuildEnv(t)

	res, err := GenerateCAgentWorkflow(AgentConfig{}, CAgentProviders{Libc: "musl", Dynload: "public"}, nil)
	if err != nil {
		t.Fatalf("GenerateCAgentWorkflow(musl): %v", err)
	}
	interp, err := elfInterp(res.OutputFile)
	if err != nil {
		t.Fatalf("read interpreter: %v", err)
	}
	if interp == "" {
		t.Fatal("musl build is static; dynload needs a dynamic loader")
	}
	if !strings.Contains(interp, "ld-musl") {
		t.Fatalf("musl build interpreter = %q, want ld-musl", interp)
	}
}

// TestGenerateCAgentCrossArch pins that --arch reaches the C agent Makefile
// and produces an artifact for that target rather than the build host.
func TestGenerateCAgentCrossArch(t *testing.T) {
	setupCAgentBuildEnv(t)

	res, err := GenerateCAgentWorkflow(AgentConfig{}, CAgentProviders{
		Libc: "musl", Dynload: "public", Arch: "arm64",
	}, nil)
	if err != nil {
		t.Fatalf("GenerateCAgentWorkflow(arm64/musl): %v", err)
	}
	if !strings.HasPrefix(filepath.Base(res.OutputFile), "c_agent_linux_arm64_exe_musl_") {
		t.Errorf("unexpected output name %q", res.OutputFile)
	}
	f, err := elf.Open(res.OutputFile)
	if err != nil {
		t.Fatalf("open cross-built agent: %v", err)
	}
	defer f.Close()
	if f.Machine != elf.EM_AARCH64 {
		t.Errorf("ELF machine = %v, want AARCH64", f.Machine)
	}
}

// elfInterp returns the PT_INTERP program interpreter of an ELF, or "" when
// the binary is static.
func elfInterp(path string) (string, error) {
	f, err := elf.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	for _, p := range f.Progs {
		if p.Type != elf.PT_INTERP {
			continue
		}
		buf := make([]byte, p.Filesz)
		if _, err := p.ReadAt(buf, 0); err != nil {
			return "", err
		}
		return strings.TrimRight(string(buf), "\x00"), nil
	}
	return "", nil
}

// TestGenerateCAgentFormats exercises the shared-object formats for real: the
// `.so` must be a PIC ET_DYN exporting `main`. A shellcode request produces the
// same `.so`; the malasada producer module wraps it.
func TestGenerateCAgentFormats(t *testing.T) {
	setupCAgentBuildEnv(t)

	so, err := GenerateCAgentWorkflow(AgentConfig{}, CAgentProviders{Format: "so"}, nil)
	if err != nil {
		t.Fatalf("GenerateCAgentWorkflow(so): %v", err)
	}
	if !strings.HasSuffix(so.OutputFile, ".so") {
		t.Fatalf("so output name = %q, want .so", so.OutputFile)
	}
	f, err := elf.Open(so.OutputFile)
	if err != nil {
		t.Fatalf("open so: %v", err)
	}
	if f.Type != elf.ET_DYN {
		t.Errorf("so ELF type = %v, want ET_DYN", f.Type)
	}
	syms, err := f.DynamicSymbols()
	if err != nil {
		t.Errorf("read .dynsym: %v", err)
	} else if !hasElfSymbol(syms, "main") {
		t.Errorf("%s does not export main in .dynsym", so.OutputFile)
	}
	_ = f.Close()

	sc, err := GenerateCAgentWorkflow(AgentConfig{}, CAgentProviders{Format: "shellcode"}, nil)
	if err != nil {
		t.Fatalf("GenerateCAgentWorkflow(shellcode): %v", err)
	}
	if !strings.HasSuffix(sc.OutputFile, ".so") {
		t.Fatalf("shellcode input artifact = %q, want .so", sc.OutputFile)
	}
	data, err := os.ReadFile(sc.OutputFile)
	if err != nil {
		t.Fatalf("read shellcode input: %v", err)
	}
	if len(data) == 0 || !bytes.HasPrefix(data, []byte{0x7f, 'E', 'L', 'F'}) {
		t.Fatal("shellcode input is not an ELF shared object")
	}
}

func hasElfSymbol(syms []elf.Symbol, name string) bool {
	for _, s := range syms {
		if s.Name == name {
			return true
		}
	}
	return false
}

func TestGenerateCAgentWindowsPicoWithSpec(t *testing.T) {
	setupCAgentBuildEnv(t)
	if _, err := exec.LookPath("java"); err != nil {
		t.Skip("java is required to link a PICO")
	}
	jar := filepath.Join(live.EmpDataDir, "modules", "Crystal-Kit", "crystalpalace", "crystalpalace.jar")
	if !util.IsFileExist(jar) {
		t.Skip("crystalpalace.jar not available")
	}
	specPath := filepath.Join(t.TempDir(), "custom.spec")
	spec := []byte("x64:\n" +
		"    load \"agent.pico.o\"\n" +
		"        make object\n" +
		"    load \"config.o\"\n" +
		"        merge\n" +
		"    run %transport\n" +
		"    run %spoof\n" +
		"    run %sleepmask\n" +
		"    echo \"custom spec\"\n" +
		"    export\n")
	if err := os.WriteFile(specPath, spec, 0o600); err != nil {
		t.Fatalf("write spec: %v", err)
	}
	res, err := GenerateCAgentWorkflow(AgentConfig{}, CAgentProviders{
		Platform:  "windows",
		Format:    "pico",
		Transport: "winhttp",
		Spec:      specPath,
	}, nil)
	if err != nil {
		t.Fatalf("GenerateCAgentWorkflow(pico): %v", err)
	}
	if !strings.HasSuffix(res.OutputFile, ".pico.bin") {
		t.Fatalf("pico output name = %q, want .pico.bin", res.OutputFile)
	}
	data, err := os.ReadFile(res.OutputFile)
	if err != nil {
		t.Fatalf("read pico: %v", err)
	}
	if len(data) < 16 {
		t.Fatalf("pico too short: %d bytes", len(data))
	}
	codeLen := int64(binary.LittleEndian.Uint32(data[0:4]))
	dataLen := int64(binary.LittleEndian.Uint32(data[4:8]))
	rsrcOff := int64(binary.LittleEndian.Uint32(data[8:12]))
	entry := int64(binary.LittleEndian.Uint32(data[12:16]))
	if codeLen <= 0 || dataLen < 0 || rsrcOff < 16 || rsrcOff > int64(len(data)) || entry < 0 || entry >= codeLen {
		t.Fatalf("invalid PICO header code=%d data=%d rsrc=%d entry=%d file=%d", codeLen, dataLen, rsrcOff, entry, len(data))
	}
}

func TestCAgentBuildEnvFiltersCredentials(t *testing.T) {
	t.Setenv("OPENAI_API_KEY", "sk-test-secret")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "aws-test-secret")
	t.Setenv("EMP3R0R_DETECTION_GUEST_SSH_KEY", "/tmp/secret-key")
	t.Setenv("ZIG_GLOBAL_CACHE_DIR", "/tmp/zig-cache")
	t.Setenv("JAVA", "/opt/jre/bin/java")
	t.Setenv("JAVA_HOME", "/opt/jre")
	t.Setenv("EMP3R0R_PREFIX", "/opt/emp")
	t.Setenv("PREFIX", "/usr/local")

	env := cAgentBuildEnv()
	for _, forbidden := range []string{"OPENAI_API_KEY", "AWS_SECRET_ACCESS_KEY", "EMP3R0R_DETECTION_GUEST_SSH_KEY"} {
		if _, ok := lookupEnv(env, forbidden); ok {
			t.Fatalf("cAgentBuildEnv leaked %s", forbidden)
		}
	}
	for k, want := range map[string]string{
		"ZIG_GLOBAL_CACHE_DIR": "/tmp/zig-cache",
		"JAVA":                 "/opt/jre/bin/java",
		"JAVA_HOME":            "/opt/jre",
		"EMP3R0R_PREFIX":       "/opt/emp",
		"PREFIX":               "/usr/local",
	} {
		if got, ok := lookupEnv(env, k); !ok || got != want {
			t.Fatalf("%s = %q (ok=%v), want %q", k, got, ok, want)
		}
	}
}

func TestStageCAgentSourceFallsBackToDataDirForCrystalPalace(t *testing.T) {
	origData, origWS := live.EmpDataDir, live.EmpWorkSpace
	t.Cleanup(func() {
		live.EmpDataDir, live.EmpWorkSpace = origData, origWS
	})

	ws := t.TempDir()
	dataDir := t.TempDir()
	live.EmpWorkSpace = ws
	live.EmpDataDir = dataDir

	// Editable workspace c_agent tree without a sibling modules/ directory.
	srcDir := filepath.Join(ws, "c_agent")
	for _, sub := range []string{"mk", "src", "include", "vendor", "tools", "pico"} {
		if err := os.MkdirAll(filepath.Join(srcDir, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(srcDir, "Makefile"), []byte("all:\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Put crystalpalace.jar and smw only in the installed data dir.
	jarSrc := filepath.Join(dataDir, "modules", "Crystal-Kit", "crystalpalace", "crystalpalace.jar")
	if err := os.MkdirAll(filepath.Dir(jarSrc), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(jarSrc, []byte("jar-bytes"), 0o644); err != nil {
		t.Fatal(err)
	}
	smwSrc := filepath.Join(dataDir, "modules", "common", "smw", "smw.h")
	if err := os.MkdirAll(filepath.Dir(smwSrc), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(smwSrc, []byte("/* smw */\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	workRoot := t.TempDir()
	dstDir := filepath.Join(workRoot, "c_agent")
	if err := stageCAgentSource(srcDir, dstDir); err != nil {
		t.Fatalf("stageCAgentSource: %v", err)
	}
	stagedJar := filepath.Join(workRoot, "modules", "Crystal-Kit", "crystalpalace", "crystalpalace.jar")
	if data, err := os.ReadFile(stagedJar); err != nil || string(data) != "jar-bytes" {
		t.Fatalf("staged crystalpalace.jar = %q, err=%v", data, err)
	}
	stagedSmw := filepath.Join(workRoot, "modules", "common", "smw", "smw.h")
	if !util.IsFileExist(stagedSmw) {
		t.Fatalf("staged smw.h missing at %s", stagedSmw)
	}
}

func TestReadCAgentSpecFile(t *testing.T) {
	dir := t.TempDir()

	validPath := filepath.Join(dir, "valid.spec")
	if err := os.WriteFile(validPath, []byte("x64:\n    export\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := readCAgentSpecFile(validPath)
	if err != nil {
		t.Fatalf("readCAgentSpecFile(valid): %v", err)
	}
	if string(got) != "x64:\n    export\n" {
		t.Fatalf("spec content = %q", got)
	}

	if _, err := readCAgentSpecFile(dir); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("directory error = %v", err)
	}

	oversizedPath := filepath.Join(dir, "oversized.spec")
	if err := os.WriteFile(oversizedPath, bytes.Repeat([]byte("a"), maxCAgentSpecBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readCAgentSpecFile(oversizedPath); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("oversized error = %v", err)
	}

	if _, err := readCAgentSpecFile(filepath.Join(dir, "missing.spec")); err == nil || !strings.Contains(err.Error(), "read PICO spec") {
		t.Fatalf("missing error = %v", err)
	}
}

func TestCAgentWindowsProviders(t *testing.T) {
	p := cAgentEffectiveProviders(CAgentProviders{Platform: "windows"})
	if p.Arch != "amd64" || p.Format != "exe" || p.Libc != "none" ||
		p.Crypto != "mbedtls" || p.Transport != CAgentTransportProviders[0] {
		t.Fatalf("windows effective providers = %+v", p)
	}
	name := cAgentArtifactName(CAgentProviders{Platform: "windows"}, nil,
		"11111111-2222-4333-8444-555555555555")
	if !strings.HasPrefix(name, "c_agent_windows_amd64_exe_") ||
		!strings.HasSuffix(name, ".exe") {
		t.Fatalf("windows artifact name = %q", name)
	}
	args := strings.Join(cAgentBuildArgs("/src", "/tmp/cfg.c",
		CAgentProviders{Platform: "windows"}), " ")
	if !strings.Contains(args, "PLATFORM=windows") {
		t.Fatalf("windows build args = %q", args)
	}
	if err := ValidateCAgentProviders(CAgentProviders{Platform: "windows", Format: "dll"}); err != nil {
		t.Fatalf("windows dll rejected: %v", err)
	}
	if err := ValidateCAgentProviders(CAgentProviders{Platform: "windows", Format: "pico", Arch: "amd64"}); err != nil {
		t.Fatalf("windows pico rejected: %v", err)
	}
	if err := ValidateCAgentProviders(CAgentProviders{Platform: "windows", Format: "pico", Arch: "amd64", Spec: "custom.spec"}); err != nil {
		t.Fatalf("windows pico custom spec rejected: %v", err)
	}
	if err := ValidateCAgentProviders(CAgentProviders{Platform: "windows", Transport: "winhttp"}); err != nil {
		t.Fatalf("windows winhttp rejected: %v", err)
	}
	dllName := cAgentArtifactName(CAgentProviders{Platform: "windows", Format: "dll"}, nil,
		"11111111-2222-4333-8444-555555555555")
	if !strings.HasPrefix(dllName, "c_agent_windows_amd64_dll_") || !strings.HasSuffix(dllName, ".dll") {
		t.Fatalf("windows dll artifact name = %q", dllName)
	}
	picoName := cAgentArtifactName(CAgentProviders{Platform: "windows", Format: "pico"}, nil,
		"11111111-2222-4333-8444-555555555555")
	if !strings.HasPrefix(picoName, "c_agent_windows_amd64_pico_") || !strings.HasSuffix(picoName, ".pico.bin") {
		t.Fatalf("windows pico artifact name = %q", picoName)
	}
	if err := ValidateCAgentProviders(CAgentProviders{Platform: "windows", Transport: "mbedtls"}); err != nil {
		t.Fatalf("windows mbedtls rejected: %v", err)
	}
	if err := ValidateCAgentProviders(CAgentProviders{Platform: "windows", Resolver: "system"}); err != nil {
		t.Fatalf("windows system resolver rejected: %v", err)
	}
	if err := ValidateCAgentProviders(CAgentProviders{Platform: "windows", Resolver: "bad/value"}); err == nil {
		t.Fatal("invalid resolver name accepted")
	}
	for _, p := range []CAgentProviders{
		{Platform: "windows", Format: "so"},
		{Platform: "windows", Transport: "libcurl"},
		{Platform: "windows", Transport: "libssl"},
		{Platform: "windows", Transport: "tor"},
		{Platform: "windows", Crypto: "openssl"},
		{Platform: "windows", Rvvm: "1"},
		{Platform: "windows", Libc: "glibc"},
		{Platform: "windows", Arch: "riscv64"},
		{Platform: "windows", Format: "pico", Arch: "386"},
		{Platform: "windows", Format: "pico", Arch: "arm64"},
		{Platform: "linux", Format: "pico"},
		{Platform: "linux", Transport: "winhttp"},
	} {
		if err := ValidateCAgentProviders(p); err == nil {
			t.Fatalf("windows providers %+v were accepted", p)
		}
	}
}

func TestGenerateCAgentRejectsMissingPicoSpec(t *testing.T) {
	_, err := GenerateCAgentWorkflowAt(t.TempDir(), AgentConfig{}, CAgentProviders{
		Platform: "windows",
		Format:   "pico",
		Spec:     filepath.Join(t.TempDir(), "missing.spec"),
	}, nil)
	if err == nil || !strings.Contains(err.Error(), "read PICO spec") {
		t.Fatalf("missing PICO spec error = %v", err)
	}
}

// TestGenerateCAgentWindows builds the real Windows agent and checks the PE
// header. It uses the same on-demand staging path as Linux.
func TestGenerateCAgentWindows(t *testing.T) {
	setupCAgentBuildEnv(t)
	res, err := GenerateCAgentWorkflow(AgentConfig{}, CAgentProviders{
		Platform: "windows",
		Crypto:   "mbedtls",
	}, nil)
	if err != nil {
		t.Fatalf("GenerateCAgentWorkflow(windows): %v", err)
	}
	if !strings.HasSuffix(res.OutputFile, ".exe") {
		t.Fatalf("windows output name = %q, want .exe", res.OutputFile)
	}
	f, err := pe.Open(res.OutputFile)
	if err != nil {
		t.Fatalf("open windows PE: %v", err)
	}
	defer f.Close()
	if f.Machine != pe.IMAGE_FILE_MACHINE_AMD64 {
		t.Fatalf("windows PE machine = %#x, want amd64", f.Machine)
	}
	if _, ok := f.OptionalHeader.(*pe.OptionalHeader64); !ok {
		t.Fatalf("windows PE is not PE32+: %T", f.OptionalHeader)
	}
	if f.Section(".text") == nil {
		t.Fatal("windows PE has no .text section")
	}
}

func TestGenerateCAgentWindowsDLL(t *testing.T) {
	setupCAgentBuildEnv(t)
	res, err := GenerateCAgentWorkflow(AgentConfig{}, CAgentProviders{
		Platform: "windows",
		Format:   "dll",
		Crypto:   "mbedtls",
	}, nil)
	if err != nil {
		t.Fatalf("GenerateCAgentWorkflow(windows dll): %v", err)
	}
	if !strings.HasSuffix(res.OutputFile, ".dll") {
		t.Fatalf("windows dll output name = %q, want .dll", res.OutputFile)
	}
	f, err := pe.Open(res.OutputFile)
	if err != nil {
		t.Fatalf("open windows DLL: %v", err)
	}
	defer f.Close()
	if f.Machine != pe.IMAGE_FILE_MACHINE_AMD64 {
		t.Fatalf("windows DLL machine = %#x, want amd64", f.Machine)
	}
	if f.Characteristics&pe.IMAGE_FILE_DLL == 0 {
		t.Fatal("windows output is not marked as a DLL")
	}
	if _, ok := f.OptionalHeader.(*pe.OptionalHeader64); !ok {
		t.Fatalf("windows DLL is not PE32+: %T", f.OptionalHeader)
	}
	if f.Section(".text") == nil {
		t.Fatal("windows DLL has no .text section")
	}
	names, err := peExportNames(res.OutputFile, f)
	if err != nil {
		t.Fatalf("read windows DLL exports: %v", err)
	}
	found := false
	for _, name := range names {
		if name == "Run" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("windows DLL exports = %v, want Run", names)
	}
}

func peRVAOffset(f *pe.File, rva uint32) (uint32, bool) {
	for _, section := range f.Sections {
		size := section.VirtualSize
		if size == 0 {
			size = section.Size
		}
		if rva >= section.VirtualAddress && rva < section.VirtualAddress+size {
			return section.Offset + (rva - section.VirtualAddress), true
		}
	}
	return 0, false
}

func peExportNames(path string, f *pe.File) ([]string, error) {
	var dir pe.DataDirectory
	switch oh := f.OptionalHeader.(type) {
	case *pe.OptionalHeader64:
		if len(oh.DataDirectory) <= pe.IMAGE_DIRECTORY_ENTRY_EXPORT {
			return nil, nil
		}
		dir = oh.DataDirectory[pe.IMAGE_DIRECTORY_ENTRY_EXPORT]
	case *pe.OptionalHeader32:
		if len(oh.DataDirectory) <= pe.IMAGE_DIRECTORY_ENTRY_EXPORT {
			return nil, nil
		}
		dir = oh.DataDirectory[pe.IMAGE_DIRECTORY_ENTRY_EXPORT]
	default:
		return nil, nil
	}
	if dir.VirtualAddress == 0 || dir.Size == 0 {
		return nil, nil
	}
	off, ok := peRVAOffset(f, dir.VirtualAddress)
	if !ok {
		return nil, nil
	}
	raw, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer raw.Close()

	header := make([]byte, 40)
	if _, err := raw.ReadAt(header, int64(off)); err != nil {
		return nil, err
	}
	count := binary.LittleEndian.Uint32(header[24:])
	namesOff, ok := peRVAOffset(f, binary.LittleEndian.Uint32(header[32:]))
	if !ok {
		return nil, nil
	}
	names := make([]string, 0, count)
	for i := uint32(0); i < count; i++ {
		var ptr [4]byte
		if _, err := raw.ReadAt(ptr[:], int64(namesOff+4*i)); err != nil {
			return nil, err
		}
		nameOff, ok := peRVAOffset(f, binary.LittleEndian.Uint32(ptr[:]))
		if !ok {
			continue
		}
		name := make([]byte, 256)
		n, err := raw.ReadAt(name, int64(nameOff))
		if err != nil && n == 0 {
			return nil, err
		}
		if end := bytes.IndexByte(name[:n], 0); end >= 0 {
			name = name[:end]
		}
		names = append(names, string(name))
	}
	return names, nil
}

func TestGenerateCAgentRejectsUnsupportedChannel(t *testing.T) {
	for _, mode := range []string{"h2conn", "quic"} {
		m := mode
		_, err := GenerateCAgentWorkflowAt(t.TempDir(), AgentConfig{C2ChannelMode: &m}, CAgentProviders{}, nil)
		if err == nil || !strings.Contains(err.Error(), "does not support C2 channel mode") {
			t.Fatalf("channel mode %s: err = %v, want unsupported channel error", mode, err)
		}
	}

	// An omitted opts.C2ChannelMode must still reject an unsupported mode
	// loaded from emp3r0r.json before MakeConfig touches certs or runtime state.
	work := t.TempDir()
	origWorkspace := live.EmpWorkSpace
	origCfgFile := live.EmpConfigFile
	origServerCrt := transport.ServerCrtFile
	origCfg := live.GetRuntimeConfig()
	live.EmpWorkSpace = work
	live.EmpConfigFile = filepath.Join(work, "emp3r0r.json")
	transport.ServerCrtFile = filepath.Join(work, "missing-server-cert.pem")
	live.SetRuntimeConfig(&def.Config{C2ChannelMode: def.C2ChannelModeDefault})
	t.Cleanup(func() {
		live.EmpWorkSpace = origWorkspace
		live.EmpConfigFile = origCfgFile
		transport.ServerCrtFile = origServerCrt
		live.SetRuntimeConfig(origCfg)
	})
	if err := os.WriteFile(live.EmpConfigFile, []byte(`{"cc_address":"c2.example.com","c2_channel_mode":"quic"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := GenerateCAgentWorkflowAt(t.TempDir(), AgentConfig{}, CAgentProviders{}, nil)
	if err == nil || !strings.Contains(err.Error(), "does not support C2 channel mode") {
		t.Fatalf("inherited quic channel mode: err = %v, want unsupported channel error", err)
	}
	if got := live.GetRuntimeConfig().C2ChannelMode; got != def.C2ChannelModeDefault {
		t.Fatalf("rejected channel mutated RuntimeConfig.C2ChannelMode to %q, want %q", got, def.C2ChannelModeDefault)
	}
}

func TestPlanCAgent(t *testing.T) {
	cc := "https://front.example.com:8443/"
	port := "8080"
	doh := "https://1.1.1.1/dns-query"
	opts := AgentConfig{CCAddress: &cc, CCHTTPPort: &port, DoHServer: &doh}
	plan := PlanCAgent(opts, CAgentProviders{Platform: "linux", Transport: "http_raw", Resolver: "system"}, "http_poll")
	if plan.Endpoint != "https://front.example.com:8443" {
		t.Fatalf("endpoint = %q, want https URL from options", plan.Endpoint)
	}
	if plan.Transport != "mbedtls" {
		t.Fatalf("transport = %q, want mbedtls for https endpoint", plan.Transport)
	}
	if plan.Resolver != "system" {
		t.Fatalf("resolver = %q, want system", plan.Resolver)
	}
	if len(plan.Warnings) != 1 || !strings.Contains(plan.Warnings[0], "--doh") {
		t.Fatalf("warnings = %v, want --doh warning", plan.Warnings)
	}

	cc = "c2.example.com"
	port = "12356"
	opts = AgentConfig{CCAddress: &cc, CCHTTPPort: &port}
	plan = PlanCAgent(opts, CAgentProviders{Platform: "linux"}, "http_poll")
	if plan.Endpoint != "http://c2.example.com:12356" {
		t.Fatalf("endpoint = %q", plan.Endpoint)
	}
	if plan.Transport != "mbedtls" || plan.Resolver != "doh" {
		t.Fatalf("defaults = transport %q resolver %q, want mbedtls/doh", plan.Transport, plan.Resolver)
	}
	if len(plan.Warnings) != 0 {
		t.Fatalf("default warnings = %v, want none", plan.Warnings)
	}
}

func TestCAgentOptionWarnings(t *testing.T) {
	doh := "https://1.1.1.1/dns-query"
	warnings := CAgentOptionWarnings(
		CAgentProviders{Transport: "mbedtls", Resolver: "system"},
		AgentConfig{DoHServer: &doh},
	)
	if len(warnings) != 1 || !strings.Contains(warnings[0], "--doh") {
		t.Fatalf("resolver=system warnings = %v, want --doh warning", warnings)
	}
	warnings = CAgentOptionWarnings(
		CAgentProviders{Transport: "mbedtls", Resolver: "doh"},
		AgentConfig{TransportOptions: map[string]string{"zone": "example"}},
	)
	if len(warnings) != 1 || !strings.Contains(warnings[0], "--transport-option") {
		t.Fatalf("builtin transport warnings = %v, want --transport-option warning", warnings)
	}
	warnings = CAgentOptionWarnings(
		CAgentProviders{Transport: "tor", Resolver: "doh"},
		AgentConfig{TransportOptions: map[string]string{"socks5": "127.0.0.1:9050"}},
	)
	if len(warnings) != 0 {
		t.Fatalf("custom transport warnings = %v, want none", warnings)
	}
}

func TestParseCAgentTarget(t *testing.T) {
	for _, tc := range []struct {
		target   string
		platform string
		libc     string
		ok       bool
	}{
		{"linux_glibc", "linux", "glibc", true},
		{"linux_musl", "linux", "musl", true},
		{"windows_gnu", "windows", "", true},
		{"windows_", "", "", false},
		{"linux", "", "", false},
	} {
		platform, libc, err := ParseCAgentTarget(tc.target)
		if (err == nil) != tc.ok {
			t.Errorf("ParseCAgentTarget(%q) error = %v, want ok=%v", tc.target, err, tc.ok)
			continue
		}
		if tc.ok && (platform != tc.platform || libc != tc.libc) {
			t.Errorf("ParseCAgentTarget(%q) = %q/%q, want %q/%q", tc.target, platform, libc, tc.platform, tc.libc)
		}
	}
}
