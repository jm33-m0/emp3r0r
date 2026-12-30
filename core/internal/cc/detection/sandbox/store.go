package sandbox

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

var safeID = regexp.MustCompile(`^[A-Za-z0-9._-]{1,160}$`)

// Store persists detection runs under one operator workspace directory.
type Store struct {
	Root string
}

// NewStore returns a store rooted at dir.
func NewStore(dir string) *Store { return &Store{Root: strings.TrimSpace(dir)} }

func (s *Store) runsDir() string   { return filepath.Join(s.Root, "runs") }
func (s *Store) latestDir() string { return filepath.Join(s.Root, "latest") }

// Save writes a run atomically and updates the module's latest pointer.
func (s *Store) Save(run model.Run) (model.Run, error) {
	if s.Root == "" {
		return run, fmt.Errorf("detection store root is not configured")
	}
	if run.ID == "" {
		run.ID = newRunID(run.Module, run.Plan.Artifact.SHA256)
	}
	if !safeID.MatchString(run.ID) {
		return run, fmt.Errorf("invalid run id %q", run.ID)
	}
	if err := os.MkdirAll(s.runsDir(), 0o700); err != nil {
		return run, fmt.Errorf("create run directory: %w", err)
	}
	if err := writeJSONAtomic(filepath.Join(s.runsDir(), run.ID+".json"), run); err != nil {
		return run, err
	}
	if run.Module != "" {
		if err := os.MkdirAll(s.latestDir(), 0o700); err != nil {
			return run, fmt.Errorf("create latest directory: %w", err)
		}
		if err := writeJSONAtomic(filepath.Join(s.latestDir(), model.SanitizeName(run.Module)+".json"), run.Summary()); err != nil {
			return run, err
		}
	}
	return run, nil
}

// Load reads one run by ID.
func (s *Store) Load(id string) (model.Run, error) {
	if !safeID.MatchString(id) {
		return model.Run{}, fmt.Errorf("invalid run id %q", id)
	}
	if s.Root == "" {
		return model.Run{}, fmt.Errorf("detection store root is not configured")
	}
	data, err := os.ReadFile(filepath.Join(s.runsDir(), id+".json"))
	if err != nil {
		return model.Run{}, fmt.Errorf("read detection run %s: %w", id, err)
	}
	var run model.Run
	if err := json.Unmarshal(data, &run); err != nil {
		return model.Run{}, fmt.Errorf("decode detection run %s: %w", id, err)
	}
	return run, nil
}

// Latest returns the newest run recorded for a module.
func (s *Store) Latest(module string) (model.Run, bool, error) {
	if s.Root == "" {
		return model.Run{}, false, nil
	}
	data, err := os.ReadFile(filepath.Join(s.latestDir(), model.SanitizeName(module)+".json"))
	if os.IsNotExist(err) {
		return model.Run{}, false, nil
	}
	if err != nil {
		return model.Run{}, false, fmt.Errorf("read latest detection run: %w", err)
	}
	var summary model.RunSummary
	if err := json.Unmarshal(data, &summary); err != nil {
		return model.Run{}, false, fmt.Errorf("decode latest detection run: %w", err)
	}
	run, err := s.Load(summary.ID)
	if err != nil {
		return model.Run{}, false, err
	}
	return run, true, nil
}

// List returns the run summaries, newest first.
func (s *Store) List() ([]model.RunSummary, error) {
	if s.Root == "" {
		return nil, nil
	}
	entries, err := os.ReadDir(s.runsDir())
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("list detection runs: %w", err)
	}
	out := make([]model.RunSummary, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		id := strings.TrimSuffix(entry.Name(), ".json")
		run, err := s.Load(id)
		if err != nil {
			continue
		}
		out = append(out, run.Summary())
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].StartedAt.After(out[j].StartedAt)
	})
	return out, nil
}

func NewRunID(module, sha string) string { return newRunID(module, sha) }

func newRunID(module, sha string) string {
	short := sha
	if len(short) > 10 {
		short = short[:10]
	}
	if short == "" {
		short = "unknown"
	}
	return model.SanitizeName(module) + "-" + short
}

func writeJSONAtomic(path string, value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return fmt.Errorf("encode %s: %w", filepath.Base(path), err)
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".detection-*")
	if err != nil {
		return fmt.Errorf("create temp file for %s: %w", filepath.Base(path), err)
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod %s: %w", tmpName, err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write %s: %w", tmpName, err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync %s: %w", tmpName, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close %s: %w", tmpName, err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("replace %s: %w", path, err)
	}
	return nil
}

// RecordArtifact remembers one artifact produced by a module build. The MCP
// detection tools only detonate artifacts recorded here, so a caller cannot
// point the sandbox at an arbitrary operator file. Each artifact is an
// immutable file, so concurrent builds need no lock around the registry.
func (s *Store) RecordArtifact(module string, artifact model.Artifact) error {
	if s.Root == "" {
		return fmt.Errorf("detection store root is not configured")
	}
	dir := filepath.Join(s.Root, "artifacts", model.SanitizeName(module))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create artifact directory: %w", err)
	}
	path := filepath.Join(dir, artifactFile(artifact.Path))
	if err := writeJSONAtomic(path, artifact); err != nil {
		return err
	}
	s.pruneArtifacts(dir, 50)
	return nil
}

// KnownArtifact returns a recorded artifact by path.
func (s *Store) KnownArtifact(module, path string) (model.Artifact, bool) {
	if s.Root == "" {
		return model.Artifact{}, false
	}
	file := filepath.Join(s.Root, "artifacts", model.SanitizeName(module), artifactFile(path))
	data, err := os.ReadFile(file)
	if err == nil {
		var artifact model.Artifact
		if json.Unmarshal(data, &artifact) == nil && artifact.Path == path {
			return artifact, true
		}
	}
	return model.Artifact{}, false
}

// LatestArtifact returns the newest recorded artifact for a module.
func (s *Store) LatestArtifact(module string) (model.Artifact, bool) {
	if s.Root == "" {
		return model.Artifact{}, false
	}
	dir := filepath.Join(s.Root, "artifacts", model.SanitizeName(module))
	entries, err := os.ReadDir(dir)
	if err == nil {
		var newest os.FileInfo
		var newestPath string
		for _, entry := range entries {
			if entry.IsDir() || filepath.Ext(entry.Name()) != ".json" {
				continue
			}
			info, infoErr := entry.Info()
			if infoErr != nil {
				continue
			}
			if newest == nil || info.ModTime().After(newest.ModTime()) {
				newest, newestPath = info, filepath.Join(dir, entry.Name())
			}
		}
		if newestPath != "" {
			data, readErr := os.ReadFile(newestPath)
			if readErr == nil {
				var artifact model.Artifact
				if json.Unmarshal(data, &artifact) == nil {
					return artifact, true
				}
			}
		}
	}
	return model.Artifact{}, false
}

func artifactFile(path string) string {
	sum := sha256.Sum256([]byte(path))
	return hex.EncodeToString(sum[:]) + ".json"
}

func (s *Store) PruneArtifacts(dir string, limit int) {
	s.pruneArtifacts(dir, limit)
}

func (s *Store) pruneArtifacts(dir string, limit int) {
	if limit < 0 {
		limit = 0
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) <= limit {
		return
	}
	type artifactEntry struct {
		path string
		mod  time.Time
	}
	items := make([]artifactEntry, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".json" {
			continue
		}
		info, infoErr := entry.Info()
		if infoErr != nil {
			continue
		}
		items = append(items, artifactEntry{path: filepath.Join(dir, entry.Name()), mod: info.ModTime()})
	}
	if len(items) <= limit {
		return
	}
	sort.Slice(items, func(i, j int) bool { return items[i].mod.After(items[j].mod) })
	for _, item := range items[limit:] {
		_ = os.Remove(item.path)
	}
}
