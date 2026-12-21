package artifacts

import (
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
)

// InspectArtifact hashes one built payload and classifies its container.
func InspectArtifact(path string) (model.Artifact, error) {
	info, err := os.Stat(path)
	if err != nil {
		return model.Artifact{}, fmt.Errorf("stat artifact: %w", err)
	}
	if !info.Mode().IsRegular() {
		return model.Artifact{}, fmt.Errorf("artifact is not a regular file")
	}
	file, err := os.Open(path)
	if err != nil {
		return model.Artifact{}, fmt.Errorf("open artifact: %w", err)
	}
	defer func() { _ = file.Close() }()
	md5Hash := md5.New()
	sha256Hash := sha256.New()
	head := make([]byte, 4)
	n, err := io.ReadFull(file, head)
	if err != nil && err != io.ErrUnexpectedEOF {
		return model.Artifact{}, fmt.Errorf("read artifact header: %w", err)
	}
	head = head[:n]
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return model.Artifact{}, fmt.Errorf("rewind artifact: %w", err)
	}
	if _, err := io.Copy(io.MultiWriter(md5Hash, sha256Hash), file); err != nil {
		return model.Artifact{}, fmt.Errorf("hash artifact: %w", err)
	}
	return model.Artifact{
		Path: path, Name: filepath.Base(path), Size: info.Size(),
		SHA256: hex.EncodeToString(sha256Hash.Sum(nil)),
		MD5:    hex.EncodeToString(md5Hash.Sum(nil)),
		Kind:   artifactKind(head),
	}, nil
}

func artifactKind(head []byte) string {
	switch {
	case len(head) >= 2 && head[0] == 'M' && head[1] == 'Z':
		return "pe"
	case len(head) >= 4 && head[0] == 0x7f && head[1] == 'E' && head[2] == 'L' && head[3] == 'F':
		return "elf"
	default:
		return "raw"
	}
}
