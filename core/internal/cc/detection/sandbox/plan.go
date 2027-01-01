package sandbox

import (
	"fmt"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"sort"
	"strings"
	"time"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/analysis"
	"github.com/jm33-m0/emp3r0r/core/internal/def"
)

// PlanVersion is the persisted plan schema version.
const PlanVersion = 1

// Covered reports whether a local module emits a payload this loop tests.
// The plan is built for these modules automatically after a successful build.
func Covered(module string) bool {
	module = strings.ToLower(strings.TrimSpace(module))
	mod, ok := def.GetModule(module)
	return ok && mod != nil && mod.Detection
}

// Request describes a plan to build.
type Request struct {
	Module         string
	ModuleDir      string
	AgentSourceDir string
	Platform       string
	ArtifactPath   string
	Flags          map[string]string
}

// BuildPlan derives the deterministic test plan from the module, artifact, and
// sandbox capabilities. It performs no network calls and runs nothing.
func BuildPlan(req Request, health Health) (model.Plan, error) {
	module := strings.ToLower(strings.TrimSpace(req.Module))
	if module == "" {
		return model.Plan{}, fmt.Errorf("module is required")
	}
	if strings.TrimSpace(req.ArtifactPath) == "" {
		return model.Plan{}, fmt.Errorf("artifact path is required")
	}
	artifact, err := model.InspectArtifact(req.ArtifactPath)
	if err != nil {
		return model.Plan{}, err
	}
	platform := planPlatform(req.Platform, artifact.Kind)

	plan := newSandboxPlan(req, module, platform, artifact, health)
	appendStaticStages(&plan, health)
	appendDynamicStages(&plan, health)
	appendEDRStages(&plan, health)
	appendPlanNotes(&plan, health)
	plan.SourceTargets = sourceTargets(req.ModuleDir)
	return plan, nil
}

func planPlatform(requested, artifactKind string) string {
	platform := strings.ToLower(strings.TrimSpace(requested))
	if platform != "" {
		return platform
	}
	switch artifactKind {
	case "pe":
		return "windows"
	case "elf":
		return "linux"
	}
	return ""
}

func newSandboxPlan(req Request, module, platform string, artifact model.Artifact, health Health) model.Plan {
	return model.Plan{
		Version:        PlanVersion,
		Module:         module,
		ModuleDir:      req.ModuleDir,
		AgentSourceDir: req.AgentSourceDir,
		Platform:       platform,
		Artifact:       artifact,
		CreatedAt:      time.Now().UTC(),
		Sandbox: model.SandboxPlan{
			URL:          health.URL,
			Available:    health.Available,
			StaticTools:  health.Tools("static"),
			DynamicTools: health.Tools("dynamic"),
			EDRProfiles:  append([]string(nil), health.EDRProfiles...),
			Issues:       append([]string(nil), health.Issues...),
		},
	}
}

func appendStaticStages(plan *model.Plan, health Health) {
	for _, tool := range plan.Sandbox.StaticTools {
		plan.Stages = append(plan.Stages, model.Stage{
			Kind:     model.StageStatic,
			Tool:     tool,
			Executes: false,
			Runnable: health.Available,
			Reason:   staticStageReason(plan.Artifact, tool),
		})
	}
	if len(plan.Stages) == 0 {
		plan.Notes = append(plan.Notes, "no static scanners are configured on the sandbox")
	}
}

func appendDynamicStages(plan *model.Plan, health Health) {
	for _, tool := range plan.Sandbox.DynamicTools {
		stage := model.Stage{Kind: model.StageDynamic, Tool: tool, Executes: true, RequiresApproval: true}
		switch {
		case !health.Available:
			stage.Reason = "sandbox is unreachable"
		case plan.Platform != "windows" && plan.Platform != "linux":
			stage.Reason = "dynamic analysis does not support the " + plan.Platform + " platform"
		default:
			stage.Runnable = true
		}
		plan.Stages = append(plan.Stages, stage)
	}
}

func appendEDRStages(plan *model.Plan, health Health) {
	for _, profile := range plan.Sandbox.EDRProfiles {
		stage := model.Stage{Kind: model.StageEDR, Tool: profile, Executes: true, RequiresApproval: true}
		switch {
		case !health.Available:
			stage.Reason = "sandbox is unreachable"
		case plan.Platform != "windows" && plan.Platform != "linux":
			stage.Reason = "EDR profiles are unavailable for " + plan.Platform + " payloads"
		default:
			stage.Runnable = true
		}
		plan.Stages = append(plan.Stages, stage)
	}
	if len(plan.Sandbox.EDRProfiles) == 0 {
		plan.Notes = append(plan.Notes, "no EDR profiles are configured on the sandbox")
	}
}

func appendPlanNotes(plan *model.Plan, health Health) {
	if !health.Available {
		plan.Notes = append(plan.Notes, "sandbox is unreachable; plan is saved and can run later")
	}
	if plan.Artifact.Kind != "pe" && plan.Platform == "windows" {
		plan.Notes = append(plan.Notes, "artifact is not a PE; PE-only scanners may return no findings")
	}
	plan.Notes = append(plan.Notes,
		"static analysis reads the artifact and never executes it",
		"dynamic and EDR stages detonate the artifact and need explicit approval",
	)
}

func staticStageReason(artifact model.Artifact, tool string) string {
	if artifact.Kind == "pe" {
		return ""
	}
	switch strings.ToLower(tool) {
	case "checkplz", "stringnalyzer":
		return "scanner targets PE structure; result may be empty for a " + artifact.Kind + " artifact"
	}
	return ""
}

// sourceTargets lists the module source files the feedback can point at.
func sourceTargets(moduleDir string) []string {
	if strings.TrimSpace(moduleDir) == "" {
		return nil
	}
	var out []string
	index := analysis.NewSourceIndex(moduleDir)
	for _, file := range index.Files {
		out = append(out, file.Rel)
	}
	sort.Strings(out)
	return out
}
