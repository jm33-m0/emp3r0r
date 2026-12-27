package mcp

import (
	"strings"
	"testing"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/builder"
	"github.com/jm33-m0/emp3r0r/core/internal/def"
	"github.com/jm33-m0/emp3r0r/core/internal/live"
)

func TestGenerateToolDefinitions(t *testing.T) {
	actions := &Actions{}
	tools := actions.Tools()
	for _, name := range []string{"generate", "generate_c"} {
		tool, ok := tools[name]
		if !ok {
			t.Fatalf("missing tool %q", name)
		}
		if !tool.Destructive {
			t.Fatalf("%s must be destructive", name)
		}
		params := tool.Def.Function.Parameters
		required, _ := params["required"].([]string)
		if len(required) != 0 {
			t.Fatalf("%s required = %v, want cc to be optional", name, required)
		}
	}
}

func TestNewGoBuildSpecDefaults(t *testing.T) {
	spec, err := newGoBuildSpec(goGenerateArgs{CC: new("c2.example.com")})
	if err != nil {
		t.Fatal(err)
	}
	if spec.PayloadType != builder.PayloadTypeLinuxSO || spec.Arch != "amd64" {
		t.Fatalf("defaults = %s/%s", spec.PayloadType, spec.Arch)
	}
	if spec.IdleTimeout != 1800 {
		t.Fatalf("idle timeout = %d, want 1800", spec.IdleTimeout)
	}
	if spec.Config.CCAddress == nil || *spec.Config.CCAddress != "c2.example.com" {
		t.Fatalf("cc = %v", spec.Config.CCAddress)
	}
	if spec.Config.KillDate != nil {
		t.Fatalf("kill date = %v, want per-build default (nil)", *spec.Config.KillDate)
	}
}

func TestBuildSpecsParseKillDate(t *testing.T) {
	goSpec, err := newGoBuildSpec(goGenerateArgs{CC: new("c2.example.com"), KillDate: new("none")})
	if err != nil {
		t.Fatal(err)
	}
	if goSpec.Config.KillDate == nil || *goSpec.Config.KillDate != 0 {
		t.Fatalf("go kill date = %v, want disabled", goSpec.Config.KillDate)
	}
	cSpec, err := newCBuildSpec(cGenerateArgs{CC: new("c2.example.com"), KillDate: new("1893456000")})
	if err != nil {
		t.Fatal(err)
	}
	if cSpec.Config.KillDate == nil || *cSpec.Config.KillDate != 1893456000 {
		t.Fatalf("c kill date = %v, want 1893456000", cSpec.Config.KillDate)
	}
	if _, err := newGoBuildSpec(goGenerateArgs{CC: new("c2.example.com"), KillDate: new("not-a-date")}); err == nil {
		t.Fatal("invalid kill date accepted for Go build")
	}
	if _, err := newCBuildSpec(cGenerateArgs{CC: new("c2.example.com"), KillDate: new("not-a-date")}); err == nil {
		t.Fatal("invalid kill date accepted for C build")
	}
}

func TestNewGoBuildSpecRejectsBadInput(t *testing.T) {
	if _, err := newGoBuildSpec(goGenerateArgs{}); err == nil {
		t.Fatal("missing cc accepted")
	}
	if _, err := newGoBuildSpec(goGenerateArgs{
		CC:   new("c2.example.com"),
		Type: builder.PayloadTypeWindowsExecutable,
		Arch: "mips",
	}); err == nil {
		t.Fatal("invalid payload arch accepted")
	}
	if _, err := newGoBuildSpec(goGenerateArgs{
		CC:               new("c2.example.com"),
		TransportOptions: map[string]string{" ": "x"},
	}); err == nil {
		t.Fatal("empty transport option key accepted")
	}
}

func TestBuildSpecsDefaultToConfiguredCC(t *testing.T) {
	goSpec, err := newGoBuildSpecWithCC(goGenerateArgs{}, "https://c2.example.com/")
	if err != nil {
		t.Fatal(err)
	}
	if goSpec.CC != "https://c2.example.com" {
		t.Fatalf("go cc = %q, want the configured address without a trailing slash", goSpec.CC)
	}
	if goSpec.Config.CCAddress == nil || *goSpec.Config.CCAddress != goSpec.CC {
		t.Fatalf("go config cc = %v, want %q", goSpec.Config.CCAddress, goSpec.CC)
	}

	cSpec, err := newCBuildSpecWithCC(cGenerateArgs{}, "https://c2.example.com/")
	if err != nil {
		t.Fatal(err)
	}
	if cSpec.CC != "https://c2.example.com" {
		t.Fatalf("C cc = %q, want the configured address without a trailing slash", cSpec.CC)
	}
	if cSpec.Config.CCAddress == nil || *cSpec.Config.CCAddress != cSpec.CC {
		t.Fatalf("C config cc = %v, want %q", cSpec.Config.CCAddress, cSpec.CC)
	}
}

func TestBuildSpecsIgnoreMutatedRuntimeCC(t *testing.T) {
	old := live.GetRuntimeConfig()
	t.Cleanup(func() { live.SetRuntimeConfig(old) })
	live.SetRuntimeConfig(&def.Config{CCAddress: "https://mutated.example.com"})

	goSpec, err := newGoBuildSpecWithCC(goGenerateArgs{}, "https://initial.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if goSpec.CC != "https://initial.example.com" {
		t.Fatalf("go cc = %q, want the captured session address", goSpec.CC)
	}
	cSpec, err := newCBuildSpecWithCC(cGenerateArgs{}, "https://initial.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if cSpec.CC != "https://initial.example.com" {
		t.Fatalf("C cc = %q, want the captured session address", cSpec.CC)
	}
}

func TestNewCBuildSpecDefaults(t *testing.T) {
	spec, err := newCBuildSpec(cGenerateArgs{CC: new("c2.example.com")})
	if err != nil {
		t.Fatal(err)
	}
	want := builder.CAgentProviders{
		Platform: "linux", Crypto: builder.CAgentCryptoProviders[0], Gzip: builder.CAgentGzipProviders[0],
		Transport: builder.CAgentTransportProviders[0], Resolver: builder.CAgentResolverProviders[0],
		Dynload: "auto", Glibc: builder.CAgentGlibcVersions[0],
		Libc: builder.CAgentLibcs[0], Arch: builder.CAgentArches[0],
		Format: builder.CAgentFormats[0], Bof: "0", Rvvm: "1",
	}
	if spec.Providers != want {
		t.Fatalf("providers = %+v, want %+v", spec.Providers, want)
	}
	bofOptIn, err := newCBuildSpec(cGenerateArgs{CC: new("c2.example.com"), Bof: new(true)})
	if err != nil {
		t.Fatal(err)
	}
	if bofOptIn.Providers.Bof != "1" || bofOptIn.Providers.Rvvm != "1" {
		t.Fatalf("linux opt-in bof providers = %+v, want Bof=1 Rvvm=1", bofOptIn.Providers)
	}
	if spec.ChannelMode != "http_poll" {
		t.Fatalf("channel = %q", spec.ChannelMode)
	}
	if spec.Config.PollInterval == nil || *spec.Config.PollInterval != 60 {
		t.Fatalf("interval = %v", spec.Config.PollInterval)
	}
}

func TestNewCBuildSpecResolver(t *testing.T) {
	spec, err := newCBuildSpec(cGenerateArgs{CC: new("c2.example.com"), Resolver: new("system")})
	if err != nil {
		t.Fatal(err)
	}
	if spec.Providers.Resolver != "system" || spec.Flags["resolver"] != "system" {
		t.Fatalf("resolver = %q flags=%q, want system", spec.Providers.Resolver, spec.Flags["resolver"])
	}
	if _, err := newCBuildSpec(cGenerateArgs{CC: new("c2.example.com"), Resolver: new("../bad")}); err == nil {
		t.Fatal("invalid resolver accepted")
	}
}

func TestNewCBuildSpecWindows(t *testing.T) {
	spec, err := newCBuildSpec(cGenerateArgs{CC: new("c2.example.com"), Type: "windows_gnu"})
	if err != nil {
		t.Fatal(err)
	}
	p := spec.Providers
	if p.Platform != "windows" || p.Format != "exe" || p.Arch != "amd64" ||
		p.Crypto != "mbedtls" || p.Libc != "" || p.Dynload != "" || p.Glibc != "" ||
		p.Bof != "1" || p.Rvvm != "0" {
		t.Fatalf("windows providers = %+v", p)
	}
	dllSpec, err := newCBuildSpec(cGenerateArgs{CC: new("c2.example.com"), Type: "windows_gnu", Format: "dll"})
	if err != nil {
		t.Fatal(err)
	}
	if dllSpec.Providers.Format != "dll" {
		t.Fatalf("windows dll format = %q", dllSpec.Providers.Format)
	}
	if _, err := newCBuildSpec(cGenerateArgs{CC: new("c2.example.com"), Type: "windows_gnu", Format: "so"}); err == nil {
		t.Fatal("windows so accepted")
	}
	if _, err := newCBuildSpec(cGenerateArgs{CC: new("c2.example.com"), Type: "plan9"}); err == nil {
		t.Fatal("unknown target type accepted")
	}
}

func TestNewCBuildSpecMuslDynload(t *testing.T) {
	spec, err := newCBuildSpec(cGenerateArgs{
		CC:   new("c2.example.com"),
		Type: "linux_musl",
	})
	if err != nil {
		t.Fatal(err)
	}
	if spec.Providers.Dynload != "public" {
		t.Fatalf("musl dynload = %q, want public", spec.Providers.Dynload)
	}
}

func TestNewCBuildSpecCustomTransport(t *testing.T) {
	spec, err := newCBuildSpec(cGenerateArgs{
		CC:        new("c2.example.com"),
		Transport: new("tor"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if spec.Providers.Transport != "tor" || spec.ChannelMode != "tor" {
		t.Fatalf("custom transport = %q/%q, want tor/tor", spec.Providers.Transport, spec.ChannelMode)
	}
	if _, err := newCBuildSpec(cGenerateArgs{
		CC:        new("c2.example.com"),
		Transport: new("libcurl"),
	}); err != nil {
		t.Fatalf("built-in transport rejected: %v", err)
	}
	if _, err := newCBuildSpec(cGenerateArgs{
		CC:        new("c2.example.com"),
		Transport: new("../bad"),
	}); err == nil {
		t.Fatal("invalid custom transport accepted")
	}
}

func TestNewCBuildSpecRejectsBadTiming(t *testing.T) {
	if _, err := newCBuildSpec(cGenerateArgs{CC: new("c2.example.com"), Interval: new(0)}); err == nil {
		t.Fatal("zero interval accepted")
	}
	if _, err := newCBuildSpec(cGenerateArgs{CC: new("c2.example.com"), PollWindow: new(0)}); err == nil {
		t.Fatal("zero poll window accepted")
	}
}

func TestNewCBuildSpecCustomPicoSpec(t *testing.T) {
	spec, err := newCBuildSpec(cGenerateArgs{
		CC:     new("c2.example.com"),
		Type:   "windows_gnu",
		Format: "pico",
		Spec:   new("custom.spec"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if spec.Providers.Spec != "custom.spec" || spec.Flags["spec"] != "custom.spec" {
		t.Fatalf("spec = %q flags = %q", spec.Providers.Spec, spec.Flags["spec"])
	}
	if _, err := newCBuildSpec(cGenerateArgs{
		CC:     new("c2.example.com"),
		Type:   "windows_gnu",
		Format: "exe",
		Spec:   new("custom.spec"),
	}); err == nil {
		t.Fatal("spec accepted for non-pico format")
	}
	if _, err := newCBuildSpec(cGenerateArgs{
		CC:   new("c2.example.com"),
		Type: "linux_glibc",
		Spec: new("custom.spec"),
	}); err == nil {
		t.Fatal("spec accepted for Linux target")
	}
}

func TestGenerateSchemasExposeProviderChoices(t *testing.T) {
	actions := &Actions{}
	tools := actions.Tools()
	generate := tools["generate"].Def.Function.Parameters
	arch := generate["properties"].(map[string]any)["arch"].(map[string]any)
	if len(arch["enum"].([]string)) != len(builder.ArchListAll) {
		t.Fatalf("arch enum = %v", arch["enum"])
	}
	generateC := tools["generate_c"].Def.Function.Parameters
	format := generateC["properties"].(map[string]any)["format"].(map[string]any)
	if len(format["enum"].([]string)) != len(builder.CAgentFormats) {
		t.Fatalf("format enum = %v", format["enum"])
	}
	props := tools["generate_c"].Def.Function.Parameters["properties"].(map[string]any)
	if _, ok := props["transport"]; !ok {
		t.Fatal("generate_c schema is missing transport")
	}
	specProp, ok := props["spec"].(map[string]any)
	if !ok {
		t.Fatal("generate_c schema is missing spec")
	}
	specDesc, _ := specProp["description"].(string)
	if !strings.Contains(specDesc, "working directory") || !strings.Contains(specDesc, "inside the spec") {
		t.Fatalf("generate_c spec description = %q, want operator working directory and inside-spec path clarification", specDesc)
	}
	targetType, ok := props["type"].(map[string]any)
	if !ok {
		t.Fatal("generate_c schema is missing type")
	}
	if len(targetType["enum"].([]string)) != len(builder.CAgentTargets) {
		t.Fatalf("type enum = %v", targetType["enum"])
	}
	if _, ok := props["platform"]; ok {
		t.Fatal("generate_c schema still has platform")
	}
	resolverProp, ok := props["resolver"].(map[string]any)
	if !ok {
		t.Fatal("generate_c schema is missing resolver")
	}
	if _, hasEnum := resolverProp["enum"]; hasEnum {
		t.Fatalf("generate_c resolver schema should allow custom providers without enum: %v", resolverProp)
	}
	if _, err := newCBuildSpec(cGenerateArgs{
		CC:       new("c2.example.com"),
		Resolver: new("custom_dns"),
	}); err != nil {
		t.Fatalf("custom resolver rejected: %v", err)
	}
}

func TestGenerationReviewHasNoTargetCapabilities(t *testing.T) {
	for _, kind := range []string{"Go agent", "C agent"} {
		review := buildReview(kind)
		if len(review.Rules) != 0 {
			t.Fatalf("%s rules = %v, want no target capabilities", kind, review.Rules)
		}
		if review.Noise != "low" {
			t.Fatalf("%s noise = %q, want low", kind, review.Noise)
		}
	}
}
