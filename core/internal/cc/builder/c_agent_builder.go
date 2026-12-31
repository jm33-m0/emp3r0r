package builder

import (
	"crypto/rand"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"github.com/google/uuid"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/config"
	"github.com/jm33-m0/emp3r0r/core/internal/def"
	"github.com/jm33-m0/emp3r0r/core/internal/live"
	"github.com/jm33-m0/emp3r0r/core/lib/cagent"
	"github.com/jm33-m0/emp3r0r/core/lib/util"
)

// C agent provider choices select which backend the on-demand Makefile links
// (see core/c_agent/Makefile). They mirror the Makefile's <GROUP>=<name>
// model; the default for each group is the first entry.
var (
	CAgentCryptoProviders    = []string{"mbedtls", "openssl"}
	CAgentGzipProviders      = []string{"miniz", "none"}
	CAgentTransportProviders = []string{"mbedtls", "http_raw", "libcurl", "libssl", "tor", "winhttp"}
	CAgentResolverProviders  = []string{"doh", "system"}
	CAgentSpoofProviders     = []string{"smw", "none"}
	CAgentSleepmaskProviders = []string{"sleepmask", "none"}
	// DYNLOAD_MODE picks the libc symbols dynload resolves: auto
	// (libc_dl with a runtime fallback to the public names), libc_dl
	// (__libc_dlopen_mode, glibc < 2.34), or public (dlopen, glibc >= 2.34).
	// auto is the portable default; it works on both older and newer glibc.
	CAgentDynloadModes = []string{"auto", "libc_dl", "public"}
	// GLIBC_VERSION pins the oldest glibc ABI to link against. It is
	// independent of DYNLOAD_MODE; 2.17 is the oldest the project supports.
	CAgentGlibcVersions = []string{"2.17", "2.34"}
	// LIBC picks the C library the hosted agent links: glibc (pinned via
	// GLIBC_VERSION) or musl (zig's bundled musl, stable ABI).
	CAgentLibcs = []string{"glibc", "musl"}
	// CAgentArches are the Linux targets the C agent Makefile knows how to
	// map to a zig target. The operator command exposes --arch independently
	// of the Go agent's ArchListAll so C-only toolchain targets can be added
	// without widening what the Go builder accepts.
	CAgentArches = []string{"amd64", "386", "arm", "arm64", "riscv64"}
	// CAgentFormats selects the artifact the build prepares: a hosted
	// executable, a Windows DLL, a Windows Crystal Palace PICO, a shared object
	// (dlopen/injection), or the shared object that the malasada producer wraps
	// as raw PIC. The builder never runs the producer itself.
	CAgentFormats = []string{"exe", "dll", "pico", "so", "shellcode"}
	// CAgentPlatforms selects the OS backend. Linux keeps the full deliverable
	// set; Windows supports a hosted executable, a DLL, or a direct PICO.
	CAgentPlatforms = []string{"linux", "windows"}
)

// CAgentProviders selects the providers the built C agent links. Empty fields
// keep the Makefile default.
type CAgentProviders struct {
	Platform  string // PLATFORM=linux|windows
	Crypto    string // CRYPTO=
	Gzip      string // GZIP=
	Transport string // TRANSPORT=
	Resolver  string // RESOLVER=doh|system (or a custom provider)
	Dynload   string // DYNLOAD_MODE=
	Glibc     string // GLIBC_VERSION=
	Libc      string // LIBC=
	Arch      string // ARCH=
	Format    string // exe|dll|pico|so|shellcode (post-build artifact)
	Bof       string // BOF=0|1 (1 keeps the COFF/BOF command surface)
	Rvvm      string // RVVM=0|1 (1 keeps the RISC-V guest command surface)
	Spoof     string // SPOOF=smw|none (Windows amd64 stack-spoofing provider)
	Sleepmask string // SLEEPMASK=sleepmask|none (Windows amd64 sleep-mask provider)
	Spec      string // PICO_SPEC= custom Crystal Palace payload spec (Windows PICO only)
}

const maxCAgentSpecBytes = 1 << 20

// cAgentProviderSpec maps one operator choice to its Makefile variable. A
// single table drives both validation and the make argument vector, so adding
// a provider dimension cannot leave one of them out of sync.
type cAgentProviderSpec struct {
	group   string // operator-facing name, used in errors
	varname string // Makefile variable name
	value   string
	allowed []string
}

func cAgentProviderSpecs(p CAgentProviders) []cAgentProviderSpec {
	return []cAgentProviderSpec{
		{group: "platform", varname: "PLATFORM", value: p.Platform, allowed: CAgentPlatforms},
		{group: "arch", varname: "ARCH", value: p.Arch, allowed: CAgentArches},
		{group: "crypto", varname: "CRYPTO", value: p.Crypto, allowed: CAgentCryptoProviders},
		{group: "gzip", varname: "GZIP", value: p.Gzip, allowed: CAgentGzipProviders},
		{group: "transport", varname: "TRANSPORT", value: p.Transport, allowed: CAgentTransportProviders},
		{group: "resolver", varname: "RESOLVER", value: p.Resolver, allowed: CAgentResolverProviders},
		{group: "dynload", varname: "DYNLOAD_MODE", value: p.Dynload, allowed: CAgentDynloadModes},
		{group: "glibc", varname: "GLIBC_VERSION", value: p.Glibc, allowed: CAgentGlibcVersions},
		{group: "libc", varname: "LIBC", value: p.Libc, allowed: CAgentLibcs},
		{group: "bof", varname: "BOF", value: p.Bof, allowed: []string{"0", "1"}},
		{group: "rvvm", varname: "RVVM", value: p.Rvvm, allowed: []string{"0", "1"}},
		{group: "spoof", varname: "SPOOF", value: p.Spoof, allowed: CAgentSpoofProviders},
		{group: "sleepmask", varname: "SLEEPMASK", value: p.Sleepmask, allowed: CAgentSleepmaskProviders},
	}
}

// cAgentRequiredDirs lists the subdirectories that every usable C agent source
// tree must provide alongside Makefile. Both cAgentSourceDir and
// stageCAgentSource check this list so an incomplete workspace copy falls back
// instead of failing at staging time.
var cAgentRequiredDirs = []string{"mk", "src", "include", "vendor", "tools", "pico"}

func isValidCAgentSourceDir(dir string) bool {
	if strings.TrimSpace(dir) == "" {
		return false
	}
	info, err := os.Stat(filepath.Join(dir, "Makefile"))
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	for _, sub := range cAgentRequiredDirs {
		info, err := os.Stat(filepath.Join(dir, sub))
		if err != nil || !info.IsDir() {
			return false
		}
	}
	return true
}

// cAgentSourceDir resolves the editable C agent source tree. The workspace copy
// wins so local edits affect the next build; the read-only installed copy is the
// fallback.
func cAgentSourceDir() string {
	candidates := []string{
		filepath.Join(live.EmpWorkSpace, "c_agent"),
		filepath.Join(live.EmpDataDir, "c_agent"),
	}
	for _, dir := range candidates {
		if isValidCAgentSourceDir(dir) {
			return dir
		}
	}
	return filepath.Join(live.EmpDataDir, "c_agent")
}

// cAgentModuleAsset resolves a module asset needed during C agent staging.
// Check relative to srcDir first, then the workspace and installed data
// directory so editable workspace builds still find installed assets such as
// crystalpalace.jar.
func cAgentModuleAsset(srcDir string, rel ...string) string {
	bases := []string{
		filepath.Join(srcDir, "..", "modules"),
	}
	if strings.TrimSpace(live.EmpWorkSpace) != "" {
		bases = append(bases, filepath.Join(live.EmpWorkSpace, "modules"))
	}
	if strings.TrimSpace(live.EmpDataDir) != "" {
		bases = append(bases, filepath.Join(live.EmpDataDir, "modules"))
	}
	for _, base := range bases {
		parts := append([]string{base}, rel...)
		candidate := filepath.Join(parts...)
		if util.IsExist(candidate) {
			return candidate
		}
	}
	return ""
}

// stageCAgentSource copies the parts of the installed C agent tree the Makefile
// needs into a writable directory. Only the build inputs are copied, so no
// stale build/ output can leak into the new build.
func stageCAgentSource(srcDir, dstDir string) error {
	if err := os.MkdirAll(dstDir, 0o755); err != nil {
		return fmt.Errorf("create %s: %w", dstDir, err)
	}
	required := append([]string{"Makefile"}, cAgentRequiredDirs...)
	for _, name := range required {
		src := filepath.Join(srcDir, name)
		if !util.IsExist(src) {
			return fmt.Errorf("c agent source %s is missing %s (rebuild the operator kit)", srcDir, name)
		}
		if err := copyStageSource(src, filepath.Join(dstDir, name)); err != nil {
			return fmt.Errorf("stage C agent %s: %w", name, err)
		}
	}
	// Windows stack-spoofing providers live in modules/common so the loader
	// and every payload share one implementation. Keep the relative path the
	// Makefile uses when the agent is built from its own source tree.
	if smwSrc := cAgentModuleAsset(srcDir, "common", "smw"); smwSrc != "" {
		smwDst := filepath.Join(dstDir, "..", "modules", "common", "smw")
		if err := copyStageSource(smwSrc, smwDst); err != nil {
			return fmt.Errorf("stage C agent smw: %w", err)
		}
	}
	// Direct PICO builds link with the bundled Crystal Palace jar copied into
	// the module tree by the installer.
	if cpJar := cAgentModuleAsset(srcDir, "Crystal-Kit", "crystalpalace", "crystalpalace.jar"); cpJar != "" {
		cpDst := filepath.Join(dstDir, "..", "modules", "Crystal-Kit", "crystalpalace", "crystalpalace.jar")
		if err := os.MkdirAll(filepath.Dir(cpDst), 0o755); err != nil {
			return fmt.Errorf("stage Crystal Palace dir: %w", err)
		}
		if err := copyStageSource(cpJar, cpDst); err != nil {
			return fmt.Errorf("stage Crystal Palace jar: %w", err)
		}
	}
	return nil
}

// copyStageSource copies a file or directory, creating directories with writable
// permissions regardless of the source mode (the installed tree is often
// read-only, and a copy must be buildable).
func copyStageSource(src, dst string) error {
	info, err := os.Lstat(src)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		data, err := os.ReadFile(src)
		if err != nil {
			return err
		}
		return os.WriteFile(dst, data, 0o644)
	}
	if err := os.MkdirAll(dst, 0o755); err != nil {
		return err
	}
	entries, err := os.ReadDir(src)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if err := copyStageSource(filepath.Join(src, entry.Name()), filepath.Join(dst, entry.Name())); err != nil {
			return err
		}
	}
	return nil
}

// validCustomTransportName keeps a custom provider name safe to paste into a
// Makefile source path.
func validCustomTransportName(name string) bool {
	if name == "" || len(name) > 64 {
		return false
	}
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-', r == '_':
		default:
			return false
		}
	}
	return true
}

func ValidateCAgentProviders(p CAgentProviders) error {
	for _, spec := range cAgentProviderSpecs(p) {
		if spec.value == "" {
			continue
		}
		if spec.group == "transport" && !slices.Contains(spec.allowed, spec.value) {
			if def.IsBuiltinC2ChannelMode(spec.value) {
				return fmt.Errorf("transport %q is a C2 channel mode, not a C transport provider", spec.value)
			}
			if !validCustomTransportName(spec.value) {
				return fmt.Errorf("invalid custom transport provider %q (use lower-case letters, digits, '-' or '_')", spec.value)
			}
			continue
		}
		if spec.group == "resolver" && !slices.Contains(spec.allowed, spec.value) {
			if !validCustomTransportName(spec.value) {
				return fmt.Errorf("invalid custom resolver provider %q (use lower-case letters, digits, '-' or '_')", spec.value)
			}
			continue
		}
		valid := false
		for _, a := range spec.allowed {
			if a == spec.value {
				valid = true
				break
			}
		}
		if !valid {
			return fmt.Errorf("invalid %s provider %q (available: %v)", spec.group, spec.value, spec.allowed)
		}
	}
	platform := p.Platform
	if platform == "" {
		platform = "linux"
	}
	switch platform {
	case "linux", "windows":
	default:
		return fmt.Errorf("unknown platform %q (available: %v)", platform, CAgentPlatforms)
	}
	if p.Spec != "" {
		if platform != "windows" || p.Format != "pico" {
			return fmt.Errorf("custom PICO spec is only supported with windows format=pico")
		}
		if len(p.Spec) > 4096 || strings.IndexByte(p.Spec, 0) >= 0 {
			return fmt.Errorf("invalid custom PICO spec path")
		}
	}
	if platform == "windows" {
		switch p.Arch {
		case "", "amd64", "386", "arm64":
		default:
			return fmt.Errorf("invalid arch %q for windows (available: amd64, 386, arm64)", p.Arch)
		}
		if p.Format != "" && p.Format != "exe" && p.Format != "dll" && p.Format != "pico" {
			return fmt.Errorf("windows C agent supports only format=exe, dll, or pico, got %q", p.Format)
		}
		if p.Format == "pico" && p.Arch != "" && p.Arch != "amd64" {
			return fmt.Errorf("windows C agent format=pico supports only arch=amd64, got %q", p.Arch)
		}
		if p.Libc != "" || p.Dynload != "" || p.Glibc != "" {
			return fmt.Errorf("windows C agent does not use LIBC, DYNLOAD_MODE, or GLIBC_VERSION")
		}
		if p.Crypto != "" && p.Crypto != "mbedtls" {
			return fmt.Errorf("windows C agent supports only crypto=mbedtls")
		}
		if p.Transport != "" && p.Transport != "mbedtls" && p.Transport != "http_raw" && p.Transport != "winhttp" {
			return fmt.Errorf("windows C agent supports only transport=mbedtls, http_raw, or winhttp (libcurl, libssl, and tor are not Windows transports)")
		}
		if p.Rvvm != "" && p.Rvvm != "0" {
			return fmt.Errorf("RVVM is Linux-only; set rvvm=0 for windows")
		}
	}
	if platform == "linux" {
		if p.Transport == "winhttp" {
			return fmt.Errorf("transport winhttp is Windows-only")
		}
		// musl has no libdl and no __libc_dl* names: the public dlopen/dlsym/
		// dlclose are exported by the loader/libc segment itself, so public is the
		// only mode that can resolve.
		if p.Libc == "musl" && p.Dynload != "" && p.Dynload != "public" {
			return fmt.Errorf("libc musl only provides the public dl* symbols; use dynload=public")
		}
		if p.Format != "" && !slices.Contains(CAgentFormats, p.Format) {
			return fmt.Errorf("invalid format %q (available: %v)", p.Format, CAgentFormats)
		}
		if p.Format == "dll" || p.Format == "pico" {
			return fmt.Errorf("format %s is Windows-only", p.Format)
		}
		// The malasada stage0 resolves glibc's ld-linux by hardcoded path for
		// x86_64, so the wrapped PIC is glibc/amd64-only. The shared objects
		// themselves are fine on every supported C agent target.
		if p.Format == "shellcode" {
			if p.Libc == "musl" {
				return fmt.Errorf("raw PIC (malasada) is glibc-only; use format=exe or so with libc=musl")
			}
			if p.Arch != "" && p.Arch != "amd64" {
				return fmt.Errorf("raw PIC (malasada) is amd64-only; use format=exe or so with arch=%s", p.Arch)
			}
		}
		// zig cannot provide glibc for riscv64 at the project's oldest supported
		// ABI (2.17); the C agent follows the module toolchain and uses musl there.
		if p.Arch == "riscv64" && p.Libc == "glibc" {
			return fmt.Errorf("arch riscv64 requires libc musl: zig has no riscv64 glibc 2.17 target")
		}
	}
	return nil
}

// cAgentMakeTarget maps a format to the Makefile target that produces its
// intermediate artifact: the executable, or the shared object that malasada
// wraps for raw PIC.
func cAgentMakeTarget(format string) string {
	switch format {
	case "so", "shellcode":
		return "so"
	case "dll", "pico":
		return format
	default:
		return "agent"
	}
}

// cAgentBuildArgs is the deterministic `make` argument vector for the on-demand
// agent build. configSrc is the Go-rendered C translation unit carrying the
// encrypted config and magic string (see cagent.EmbeddedConfigSource). Kept
// pure so it can be unit tested without invoking make.
func cAgentBuildArgs(srcDir, configSrc string, p CAgentProviders) []string {
	args := []string{
		"-C", filepath.ToSlash(srcDir), cAgentMakeTarget(p.Format),
		"CONFIG_SRC=" + filepath.ToSlash(configSrc),
	}
	for _, spec := range cAgentProviderSpecs(p) {
		if spec.value != "" {
			args = append(args, spec.varname+"="+spec.value)
		}
	}
	if p.Spec != "" {
		args = append(args, "PICO_SPEC="+p.Spec)
	}
	return args
}

// cAgentBuildEnv keeps provider and operator credentials out of make and zig
// invoked on an editable C agent source tree.
func cAgentBuildEnv() []string {
	env := minimalBuildEnv()
	for _, key := range []string{
		"ZIG_GLOBAL_CACHE_DIR", "ZIG_LOCAL_CACHE_DIR", "XDG_CACHE_HOME", "DEBUG",
		"JAVA", "JAVA_HOME", "EMP3R0R_PREFIX", "PREFIX",
	} {
		if value, ok := os.LookupEnv(key); ok {
			env = setEnv(env, key, value)
		}
	}
	return env
}

// readCAgentSpecFile validates and reads a custom PICO spec from one open file
// handle so the size and regular-file checks cannot race with the read.
func readCAgentSpecFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("read PICO spec %q: %w", path, err)
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("read PICO spec %q: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("PICO spec %q is not a regular file", path)
	}
	if info.Size() > maxCAgentSpecBytes {
		return nil, fmt.Errorf("PICO spec %q exceeds %d bytes", path, maxCAgentSpecBytes)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxCAgentSpecBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read PICO spec %q: %w", path, err)
	}
	if len(data) > maxCAgentSpecBytes {
		return nil, fmt.Errorf("PICO spec %q exceeds %d bytes", path, maxCAgentSpecBytes)
	}
	return data, nil
}

// CAgentTransportForEndpoint keeps the selected provider consistent with the
// endpoint scheme. http_raw speaks plaintext only, so an https endpoint needs
// TLS: the vendored mbedTLS transport (which uses AFD on Windows). An explicit
// provider other than http_raw is left alone.
func CAgentTransportForEndpoint(platform, transport, endpoint, channelMode string) string {
	_ = platform
	_ = channelMode
	if transport == "" {
		return "mbedtls"
	}
	if transport != "http_raw" {
		return transport
	}
	secure := strings.HasPrefix(strings.ToLower(strings.TrimSpace(endpoint)), "https://")
	if !secure {
		return "http_raw"
	}
	return "mbedtls"
}

type CAgentPlan struct {
	Endpoint  string
	Transport string
	Resolver  string
	Warnings  []string
}

// PlanCAgent resolves the effective endpoint, transport, resolver and option
// warnings for a C agent build. It uses the requested options, not mutable
// runtime state left by an earlier operation.
func PlanCAgent(opts AgentConfig, p CAgentProviders, channelMode string) CAgentPlan {
	var cc, httpPort string
	if cfg := live.GetRuntimeConfig(); cfg != nil {
		cc = cfg.CCAddress
		httpPort = cfg.CCHTTPPort
	}
	if opts.CCAddress != nil && strings.TrimSpace(*opts.CCAddress) != "" {
		cc = strings.TrimSpace(*opts.CCAddress)
	}
	if opts.CCHTTPPort != nil && strings.TrimSpace(*opts.CCHTTPPort) != "" {
		httpPort = strings.TrimSpace(*opts.CCHTTPPort)
	}
	endpoint := CAgentEndpoint(cc, httpPort, channelMode)
	p.Transport = CAgentTransportForEndpoint(p.Platform, p.Transport, endpoint, channelMode)
	if p.Resolver == "" {
		p.Resolver = CAgentResolverProviders[0]
	}
	return CAgentPlan{
		Endpoint:  endpoint,
		Transport: p.Transport,
		Resolver:  p.Resolver,
		Warnings:  CAgentOptionWarnings(p, opts),
	}
}

// CAgentOptionWarnings reports accepted generator options that the selected C
// agent configuration ignores.
func CAgentOptionWarnings(p CAgentProviders, opts AgentConfig) []string {
	var warnings []string
	resolver := p.Resolver
	if resolver == "" {
		resolver = CAgentResolverProviders[0]
	}
	if resolver == "system" && opts.DoHServer != nil && strings.TrimSpace(*opts.DoHServer) != "" {
		warnings = append(warnings, "--doh is ignored with resolver=system")
	}
	transport := p.Transport
	if transport == "" {
		transport = CAgentTransportProviders[0]
	}
	if len(opts.TransportOptions) > 0 && IsBuiltinCAgentTransport(transport) {
		warnings = append(warnings, fmt.Sprintf("--transport-option is ignored by builtin transport %s", transport))
	}
	return warnings
}

// GenerateCAgentWorkflow builds core/c_agent's reference agent. It reuses the
// Go generator's config plumbing (MakeConfig + EncryptAgentConfig), but gives
// the embedded config its own random key while MagicString remains the
// batch-wide handshake secret.
func GenerateCAgentWorkflow(opts AgentConfig, providers CAgentProviders, signAgentFn func(uuid string) (string, error)) (*BuildAgentResult, error) {
	return GenerateCAgentWorkflowAt(cAgentSourceDir(), opts, providers, signAgentFn)
}

// validateCAgentChannelMode rejects C2 channel modes the C agent cannot speak
// before MakeConfig mutates runtime state, updates C2 certificates, or rewrites
// emp3r0r.json.
func validateCAgentChannelMode(opts AgentConfig) error {
	var mode string
	if opts.C2ChannelMode != nil {
		mode = *opts.C2ChannelMode
	} else {
		var cfg def.Config
		if cur := live.GetRuntimeConfig(); cur != nil {
			cfg = *cur
		}
		if util.IsExist(live.EmpConfigFile) {
			if data, err := os.ReadFile(live.EmpConfigFile); err == nil {
				_ = config.ReadJSONConfig(data, &cfg)
			}
		}
		mode = cfg.C2ChannelMode
	}
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "h2conn", "quic":
		return fmt.Errorf("C agent does not support C2 channel mode %q", mode)
	default:
		return nil
	}
}

// GenerateCAgentWorkflowAt builds the C agent from an explicit source tree.
// The detection loop passes the repository or installed core/c_agent directory
// it exposes to the model, so an agent source edit is built and detonated
// instead of a stale installed copy.
func GenerateCAgentWorkflowAt(sourceDir string, opts AgentConfig, providers CAgentProviders, signAgentFn func(uuid string) (string, error)) (*BuildAgentResult, error) {
	if err := ValidateCAgentProviders(providers); err != nil {
		return nil, err
	}
	var customSpec []byte
	if providers.Spec != "" {
		var err error
		customSpec, err = readCAgentSpecFile(providers.Spec)
		if err != nil {
			return nil, err
		}
	}
	if err := validateCAgentChannelMode(opts); err != nil {
		return nil, err
	}
	if err := MakeConfig(opts); err != nil {
		return nil, fmt.Errorf("configure agent: %w", err)
	}
	effectiveMode := strings.ToLower(strings.TrimSpace(live.RuntimeConfig.C2ChannelMode))
	if effectiveMode == "h2conn" || effectiveMode == "quic" {
		return nil, fmt.Errorf("C agent does not support C2 channel mode %q", live.RuntimeConfig.C2ChannelMode)
	}
	providers.Transport = CAgentTransportForEndpoint(providers.Platform,
		providers.Transport, live.RuntimeConfig.CCAddress,
		live.RuntimeConfig.C2ChannelMode)

	srcDir := strings.TrimSpace(sourceDir)
	if !util.IsFileExist(filepath.Join(srcDir, "Makefile")) {
		return nil, fmt.Errorf("C agent source not found at %s (rebuild the operator kit)", srcDir)
	}
	if providers.Transport != "" && !slices.Contains(CAgentTransportProviders, providers.Transport) {
		provider := filepath.Join(srcDir, "src", "transport", "transport_"+providers.Transport+".c")
		if !util.IsFileExist(provider) {
			return nil, fmt.Errorf("C transport provider %q not found at %s", providers.Transport, provider)
		}
	}
	if providers.Resolver != "" && !slices.Contains(CAgentResolverProviders, providers.Resolver) {
		provider := filepath.Join(srcDir, "src", "resolver", "resolver_"+providers.Resolver+".c")
		if !util.IsFileExist(provider) {
			return nil, fmt.Errorf("C resolver provider %q not found at %s", providers.Resolver, provider)
		}
	}

	agentUUID := uuid.NewString()
	var sig string
	var err error
	if signAgentFn != nil {
		sig, err = signAgentFn(agentUUID)
		if err != nil {
			return nil, fmt.Errorf("sign agent UUID: %w", err)
		}
	}

	// The config gets its own per-build key. MagicString stays the batch-wide
	// handshake secret in c2_magic_string; it is not the config password.
	configKey := make([]byte, 32)
	if _, err := rand.Read(configKey); err != nil {
		return nil, fmt.Errorf("generate config key: %w", err)
	}

	// Encrypted CBOR config, identical shape to what a Go agent would carry.
	payload, _, err := EncryptAgentConfig(AgentBuildConfig{
		AgentUUID:      agentUUID,
		AgentUUIDSig:   sig,
		ConfigPassword: configKey,
	})
	if err != nil {
		return nil, fmt.Errorf("encrypt config: %w", err)
	}

	// Build from a writable copy of the installed source. The install prefix is
	// often read-only (e.g. /usr), and both the agent build and a CRYPTO=mbedtls
	// build write into the source tree (build/, vendor/mbedtls/library/). The
	// embedded config is rendered into the copy and compiled via CONFIG_SRC, so
	// building needs no Python or Go toolchain on the operator host.
	workRoot, err := os.MkdirTemp(live.EmpWorkSpace, "c_agent_build_")
	if err != nil {
		return nil, fmt.Errorf("create build workspace: %w", err)
	}
	defer os.RemoveAll(workRoot)

	buildSrc := filepath.Join(workRoot, "c_agent")
	if err := stageCAgentSource(srcDir, buildSrc); err != nil {
		return nil, err
	}
	buildDir := filepath.Join(buildSrc, "build")
	if err := os.MkdirAll(buildDir, 0o755); err != nil {
		return nil, fmt.Errorf("create build dir: %w", err)
	}
	configSrcPath := filepath.Join(buildDir, "config_embedded.c")
	if err := os.WriteFile(configSrcPath, cagent.EmbeddedConfigSource(payload, def.MagicString, configKey, def.BuildVersion), 0o600); err != nil {
		return nil, fmt.Errorf("write config source: %w", err)
	}

	buildProviders := providers
	if providers.Spec != "" {
		if err := os.WriteFile(filepath.Join(buildDir, "user.spec"), customSpec, 0o600); err != nil {
			return nil, fmt.Errorf("stage PICO spec: %w", err)
		}
		// Make runs with buildSrc as its working directory. Keep the staged
		// spec path relative so directories with spaces remain valid in make.
		buildProviders.Spec = filepath.ToSlash(filepath.Join("build", "user.spec"))
	}

	// Build with the pinned zig toolchain the kit ships (the Makefile default).
	build := exec.Command("make", cAgentBuildArgs(buildSrc, configSrcPath, buildProviders)...)
	build.Dir = buildSrc
	build.Env = cAgentBuildEnv()
	if out, buildErr := build.CombinedOutput(); buildErr != nil {
		return nil, fmt.Errorf("build C agent: %w\n%s", buildErr, out)
	}

	// The executable and the shared object are distinct make outputs. A raw PIC
	// request builds the shared object that the malasada producer wraps; this
	// builder never runs the producer itself.
	requestedShellcode := providers.Format == "shellcode"
	if requestedShellcode {
		providers.Format = "so"
	}
	built := filepath.Join(buildDir, "agent")
	switch cAgentMakeTarget(providers.Format) {
	case "so":
		built = filepath.Join(buildDir, "agent.so")
	case "dll":
		built = filepath.Join(buildDir, "agent.dll")
	case "pico":
		built = filepath.Join(buildDir, "agent.pico.bin")
	}
	if !util.IsFileExist(built) {
		return nil, fmt.Errorf("build reported success but %s was not produced", built)
	}

	outFile := filepath.Join(live.EmpWorkSpace, cAgentArtifactName(providers, live.RuntimeConfig, agentUUID))
	data, err := os.ReadFile(built)
	if err != nil {
		return nil, fmt.Errorf("read built C agent: %w", err)
	}
	if err := os.WriteFile(outFile, data, 0o755); err != nil {
		return nil, fmt.Errorf("write C agent: %w", err)
	}

	return &BuildAgentResult{
		StubFile:   srcDir,
		OutputFile: outFile,
		AgentUUID:  agentUUID,
		ConfigSize: len(payload),
	}, nil
}
