package model

import (
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// InspectArtifact hashes one built payload and classifies its container.
func InspectArtifact(path string) (Artifact, error) {
	info, err := os.Stat(path)
	if err != nil {
		return Artifact{}, fmt.Errorf("stat artifact: %w", err)
	}
	if !info.Mode().IsRegular() {
		return Artifact{}, fmt.Errorf("artifact is not a regular file")
	}
	file, err := os.Open(path)
	if err != nil {
		return Artifact{}, fmt.Errorf("open artifact: %w", err)
	}
	defer func() { _ = file.Close() }()
	md5Hash := md5.New()
	sha256Hash := sha256.New()
	head := make([]byte, 4)
	n, err := io.ReadFull(file, head)
	if err != nil && err != io.ErrUnexpectedEOF {
		return Artifact{}, fmt.Errorf("read artifact header: %w", err)
	}
	head = head[:n]
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return Artifact{}, fmt.Errorf("rewind artifact: %w", err)
	}
	if _, err := io.Copy(io.MultiWriter(md5Hash, sha256Hash), file); err != nil {
		return Artifact{}, fmt.Errorf("hash artifact: %w", err)
	}
	return Artifact{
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

// generatedPayloadMarker is the line module build scripts print for each
// artifact they produce.
const GeneratedPayloadMarker = "[+] generated payload: "

// GeneratedPayload is one artifact reported by a module build.
type GeneratedPayload struct {
	Path string
	Size int64
}

// ParseGeneratedPayloads extracts the artifacts from a module build log.
// The expected line is:
//
//	[+] generated payload: <path> (<n> bytes)
func ParseGeneratedPayloads(buildLog string) []GeneratedPayload {
	var out []GeneratedPayload
	for _, line := range strings.Split(buildLog, "\n") {
		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		payload, ok := strings.CutPrefix(line, GeneratedPayloadMarker)
		if !ok {
			continue
		}
		open := strings.LastIndex(payload, " (")
		close := strings.LastIndex(payload, " bytes)")
		if open < 0 || close < open {
			continue
		}
		path := strings.TrimSpace(payload[:open])
		size, err := strconv.ParseInt(strings.TrimSpace(payload[open+2:close]), 10, 64)
		if err != nil || path == "" || size <= 0 {
			continue
		}
		out = append(out, GeneratedPayload{Path: path, Size: size})
	}
	return out
}
