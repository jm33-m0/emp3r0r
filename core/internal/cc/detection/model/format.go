package model

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/jm33-m0/emp3r0r/core/internal/def"
)

func ClipUTF8(text string, limit int) string {
	if limit <= 0 || len(text) <= limit {
		return text
	}
	text = text[:limit]
	for !utf8.ValidString(text) && len(text) > 0 {
		text = text[:len(text)-1]
	}
	return text
}

func PlatformForModule(module string) string {
	module = strings.ToLower(strings.TrimSpace(module))
	mod, ok := def.GetModule(module)
	if !ok || mod == nil {
		return ""
	}
	return PlatformForManifest(mod)
}

func PlatformForManifest(mod *def.ModuleConfig) string {
	if mod == nil {
		return ""
	}
	switch strings.ToLower(strings.TrimSpace(mod.Platform)) {
	case PlatformLinux:
		return PlatformLinux
	case PlatformWindows:
		return PlatformWindows
	}
	return ""
}

const (
	ScoreModelFindingsDetection = "findings/detection"
	ScoreModelFindingsHygiene   = "findings/hygiene"
	ScoreModelFindingsMemory    = "findings/memory"
	ScoreModelFindingsLow       = "findings/low"

	ScoreTierClean      = 0
	ScoreTierLow        = 1
	ScoreTierHygiene    = 2
	ScoreTierMemory     = 3
	ScoreTierDetection  = 4
	ScoreTierEndpointML = 5

	ExecutionVerified   = "verified"
	ExecutionBlocked    = "blocked"
	ExecutionStatic     = "static"
	ExecutionOffline    = "offline"
	ExecutionUnverified = "unverified"
)

func ScoreTier(model string) int {
	switch strings.TrimSpace(model) {
	case "", "clean":
		return ScoreTierClean
	case ScoreModelFindingsLow:
		return ScoreTierLow
	case ScoreModelFindingsMemory:
		return ScoreTierMemory
	case ScoreModelFindingsHygiene:
		return ScoreTierHygiene
	case ScoreModelFindingsDetection:
		return ScoreTierDetection
	default:
		return ScoreTierEndpointML
	}
}

// IsEndpointMLScoreModel reports whether model names an endpoint ML classifier
// (tier ScoreTierEndpointML) rather than a findings/* or clean model.
func IsEndpointMLScoreModel(model string) bool {
	return ScoreTier(model) == ScoreTierEndpointML
}

func ExecutionRank(execution string) int {
	switch execution {
	case ExecutionVerified:
		return 5
	case ExecutionBlocked:
		return 4
	case ExecutionStatic:
		return 3
	case ExecutionOffline:
		return 2
	case ExecutionUnverified:
		return 1
	default:
		return 0
	}
}

// ReplicateExecutionPreferred reports whether next is the conservative
// candidate outcome over current. A blocked or failed replay outranks one
// verified sibling, so one clean run cannot hide a detected or crashed replay.
func ReplicateExecutionPreferred(next, current string) bool {
	return replicateExecutionPriority(next) >= replicateExecutionPriority(current)
}

func replicateExecutionPriority(execution string) int {
	switch execution {
	case ExecutionBlocked:
		return 5
	case ExecutionOffline:
		return 4
	case ExecutionUnverified:
		return 3
	case ExecutionVerified:
		return 2
	case ExecutionStatic:
		return 1
	default:
		return 0
	}
}

func CanonicalStringMap(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for key, value := range in {
		out[key] = value
	}
	return out
}

func OptionsEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for key, value := range a {
		if b[key] != value {
			return false
		}
	}
	return true
}

// FileShapeBuildOptions returns the effective build options that can alter
// the artifact's pre-execution shape. Runtime-only knobs are dropped, and the
// apc/ct remote-injection modes collapse to one shape because both build the
// same staged remote-injection container; self is a distinct in-process
// container.
func FileShapeBuildOptions(opts map[string]string) map[string]string {
	out := make(map[string]string, len(opts))
	for key, value := range opts {
		name := strings.ToLower(strings.TrimSpace(key))
		switch name {
		case "process", "process-args", "smw", "debug", "verify-ms":
			continue
		case "inject":
			if v := strings.ToLower(strings.TrimSpace(value)); v == "apc" || v == "ct" {
				out[name] = "remote"
				continue
			}
		}
		out[name] = value
	}
	return out
}

// SameFileShape reports whether two build-option sets have the same
// pre-execution file-shape effect.
func SameFileShape(a, b map[string]string) bool {
	return OptionsEqual(FileShapeBuildOptions(a), FileShapeBuildOptions(b))
}

func BaselineComparable(champion ChampionState, baseline Candidate) bool {
	champCommit := strings.TrimSpace(champion.CommitSHA)
	baseCommit := strings.TrimSpace(baseline.BaseCommit)
	if champCommit != "" && baseCommit != "" && champCommit != baseCommit {
		return false
	}
	return !champion.Measured ||
		(OptionsEqual(champion.BuildOptions, baseline.BuildOptions) &&
			OptionsEqual(champion.ProducerOptions, baseline.ProducerOptions))
}

func BoolInt(value bool) int {
	if value {
		return 1
	}
	return 0
}

func FileDigest(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = file.Close() }()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

const MaxEvolveIterations = 1 << 16

func LogicalAttempt(base, loopID string) int {
	if loopID == base {
		return 1
	}
	prefix := base + "-r"
	if !strings.HasPrefix(loopID, prefix) {
		return 1
	}
	value, err := strconv.ParseUint(strings.TrimPrefix(loopID, prefix), 10, 32)
	if err != nil || value < 1 {
		return 1
	}
	if value > MaxEvolveIterations {
		return MaxEvolveIterations
	}
	return int(value)
}
