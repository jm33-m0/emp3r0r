package store

import (
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/pathutil"
)

type (
	Run        = model.Run
	RunSummary = model.RunSummary
	Artifact   = model.Artifact
)

func NewRunID(module, sha string) string { return newRunID(module, sha) }
func SanitizeName(name string) string    { return pathutil.SanitizeName(name) }
func sanitizeName(name string) string    { return pathutil.SanitizeName(name) }
func WriteJSONAtomic(path string, value any) error {
	return writeJSONAtomic(path, value)
}
func ArtifactFile(path string) string { return artifactFile(path) }
