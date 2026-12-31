package util

import (
	"archive/tar"
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jm33-m0/emp3r0r/core/lib/crypto"
	"github.com/jm33-m0/emp3r0r/core/lib/logging"
	"github.com/jm33-m0/emp3r0r/core/lib/sysinfo"
	"github.com/jm33-m0/emp3r0r/core/lib/uring"
)

// memfsPrefix is the only scheme for the in-memory filesystem. All memfs keys
// are stored in strict memfs:/// form (flat namespace: a key is a name, not a
// real directory hierarchy).
const memfsPrefix = "memfs://"

// isMemPath reports whether path targets the in-memory filesystem.
func isMemPath(path string) bool {
	return strings.HasPrefix(path, memfsPrefix)
}

// IsMemPath is the exported form of isMemPath for callers outside this
// package that need to branch on memfs vs disk targets.
func IsMemPath(path string) bool {
	return isMemPath(path)
}

// lsMemDir lists all entries in the in-memory filesystem (MemFileMap).
// memfs is a flat key-value store — paths are just names, not real directories.
// When targetPath is the root ("memfs:///"), all keys are listed.
// When targetPath is a prefix, only keys under that prefix are listed.
func lsMemDir(targetPath string) []Dentry {
	var dents []Dentry

	// Normalize the requested path; root is memfs:///.
	targetPath = NormalizeMemPath(targetPath)
	isRoot := targetPath == memfsPrefix+"/"

	// For sub-path queries, ensure prefix ends with "/"
	prefix := targetPath
	if !strings.HasSuffix(prefix, "/") {
		prefix += "/"
	}

	MemFileLock.RLock()
	defer MemFileLock.RUnlock()

	for memPath := range MemFileMap {
		if !isMemPath(memPath) {
			continue
		}
		// Root listing: include every key
		// Prefix listing: include only keys that start with the given prefix
		if !isRoot && !strings.HasPrefix(memPath, prefix) {
			continue
		}
		dents = append(dents, Dentry{
			Name:       memPath, // show full memfs:/// path so users know exactly where it lives
			Ftype:      "file (mem)",
			Size:       fmt.Sprintf("%d bytes", memBytesFor(memPath)),
			Date:       "N/A",
			Permission: "-rw-------",
		})
	}

	return dents
}

// NormalizeMemPath canonicalizes a memfs path into strict memfs:/// form,
// e.g. "memfs:///foo" -> "memfs:///foo", "memfs:/foo" -> "memfs:///foo",
// "memfs://foo" -> "memfs:///foo". Paths without the memfs scheme are
// returned unchanged (assumed disk paths).
func NormalizeMemPath(path string) string {
	if !isMemPath(path) {
		return path
	}
	rest := strings.TrimPrefix(path, memfsPrefix)
	rest = strings.TrimLeft(rest, "/")
	return memfsPrefix + "/" + rest
}

// MkdirAgent creates a directory. memfs has no real directories (it is a flat
// key space under memfs:///; path-like names are only visual grouping), so
// mkdir on a memfs path is rejected instead of silently succeeding.
func MkdirAgent(path string, perm os.FileMode) error {
	if isMemPath(path) {
		return fmt.Errorf("mkdir %s: memfs has no directories (only files under memfs:///)", path)
	}
	return os.MkdirAll(path, perm)
}

// RemoveFileAgent removes a file or directory. For memfs it removes the key
// (and any spilled backing file). Removing a path that looks like a container
// (e.g. memfs:///sub or memfs:///sub/) removes every key under that prefix,
// which is how recursive delete works in the flat namespace.
func RemoveFileAgent(path string) error {
	path = ApplyFilePattern(path)

	if isMemPath(path) {
		norm := NormalizeMemPath(path)
		if norm == memfsPrefix+"/" {
			return fmt.Errorf("rm %s: refusing to remove the memfs root", path)
		}
		// Remove the key itself plus, when it names a container prefix, every
		// key stored under that prefix.
		prefix := norm
		if !strings.HasSuffix(prefix, "/") {
			prefix += "/"
		}
		var toRemove []string
		MemFileLock.Lock()
		for k := range MemFileMap {
			if k == norm || strings.HasPrefix(k, prefix) {
				toRemove = append(toRemove, k)
			}
		}
		if len(toRemove) == 0 {
			MemFileLock.Unlock()
			return fmt.Errorf("rm %s: no such memfs file", path)
		}
		// Drop namespace entries and spill metadata under the lock; delete the
		// backing files after unlock.
		var stalePaths []string
		for _, k := range toRemove {
			if old := MemFileMap[k]; old != nil {
				memTotalBytes -= int64(len(old))
			}
			delete(MemFileMap, k)
			delete(memSpilled, k)
			if p := memSpillPaths[k]; p != "" {
				stalePaths = append(stalePaths, p)
			}
			delete(memSpillPaths, k)
		}
		MemFileLock.Unlock()
		for _, p := range stalePaths {
			_ = os.Remove(p)
		}
		NotifyMemFSChanged()
		logging.Debugf("Agent: Removed %d memfs entrie(s) under %s", len(toRemove), norm)
		return nil
	}

	logging.Debugf("Agent: Removing file %s", path)
	return os.RemoveAll(path)
}

// CopyAgent copy file or directory from src to dst (Agent specific)
func CopyAgent(src, dst string) error {
	src = ApplyFilePattern(src)

	// Check exist
	if !IsExist(src) {
		return fmt.Errorf("CopyAgent: %s does not exist", src)
	}

	if isMemPath(src) {
		return copyFileAgent(src, dst)
	}

	srcInfo, err := os.Stat(src)
	if err != nil {
		return copyFileAgent(src, dst)
	}

	if srcInfo.IsDir() {
		return copyDirAgent(src, dst)
	}
	return copyFileAgent(src, dst)
}

func copyFileAgent(src, dst string) error {
	in, err := ReadFileAgent(src)
	if err != nil {
		return err
	}

	if !isMemPath(dst) {
		f, err := os.Stat(dst)
		if err == nil && f.IsDir() {
			dst = filepath.Join(dst, FileBaseName(src))
		}
	}

	return WriteFileAgent(dst, in, 0o755)
}

func copyDirAgent(src, dst string) error {
	return filepath.WalkDir(src, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}

		relPath, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}

		targetPath := filepath.Join(dst, relPath)

		if d.IsDir() {
			targetPath = ApplyFilePattern(targetPath)
			return MkdirAgent(targetPath, d.Type().Perm())
		}

		return copyFileAgent(path, targetPath)
	})
}

// fileCryptoKey is the AES-GCM key used to encrypt agent file storage. An
// empty key disables encryption; it is set once by SetFileCryptoKey from the
// runtime config password.
var fileCryptoKey []byte

// MemFileMap is the flat memfs namespace. For entries that live in RAM the
// value holds the (possibly encrypted) bytes; for entries that have spilled to
// the on-disk backing store the value is nil and the bytes live in an unmarked
// temp file (see memSpillPaths). It is exported because memfs helpers and their
// tests inspect it directly; production callers should use the locking
// ReadFileAgent/WriteFileAgent/RemoveFileAgent wrappers instead of this map.
//
// MemFileMap doubles as the namespace index: keys are never deleted on spill,
// only on RemoveFileAgent, so listing/existence queries stay simple.
var (
	MemFileMap     = make(map[string][]byte)
	MemFileLock    sync.RWMutex
	memSpilled     = make(map[string]struct{}) // keys whose content is on the spill disk
	memSpillPaths  = make(map[string]string)   // spilled key -> unmarked temp backing file
	memTotalBytes  int64                       // current in-RAM memfs bytes (encrypted)
	OnMemFSChanged func()

	// memfsBudgetCache caches the most recently computed RAM budget, refreshed
	// lazily on writes at most every memfsBudgetCacheIntv.
	memfsBudgetCache     int64
	memfsBudgetCachedAt  time.Time
	memfsBudgetCacheMu   sync.Mutex
	memfsBudgetCacheIntv = 5 * time.Second

	// memfsLowMemWarned gates the (rate-limited) operator warning printed
	// when free memory is so small that large memfs writes would thrash.
	memfsLowMemWarnedMu sync.Mutex
	memfsLowMemWarnedAt time.Time
)

// memSpillNewFile creates a temporary backing file for spilled memfs content.
func memSpillNewFile() (string, error) {
	d := os.TempDir()
	if d == "" {
		d = "."
	}
	f, err := os.CreateTemp(d, "")
	if err != nil {
		return "", err
	}
	name := f.Name()
	if err := f.Close(); err != nil {
		_ = os.Remove(name)
		return "", err
	}
	return name, nil
}

// memSpillPathLocked returns the backing file path for a spilled memfs key, or
// "" if the key is not spilled. Callers must hold MemFileLock (read is fine).
func memSpillPathLocked(key string) string {
	if _, ok := memSpilled[key]; !ok {
		return ""
	}
	return memSpillPaths[key]
}

// memSpillPath is the externally visible variant for callers that do not hold
// the lock (tests, diagnostics). It takes the lock itself.
func memSpillPath(key string) string {
	MemFileLock.RLock()
	defer MemFileLock.RUnlock()
	return memSpillPathLocked(key)
}

// memfsBudgetBytes returns the maximum bytes memfs may keep in RAM at the time
// of a write.
//
// The budget is derived lazily on the first write (and refreshed every few
// seconds) from currently available memory. An explicit EMP3R0R_MEMFS_LIMIT
// (bytes) overrides the heuristic, and memfsBudgetHardMax caps the result.
func memfsBudgetBytes() int64 {
	if v := os.Getenv("EMP3R0R_MEMFS_LIMIT"); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
			return n
		}
	}

	memfsBudgetCacheMu.Lock()
	now := time.Now()
	if memfsBudgetCachedAt.IsZero() || now.Sub(memfsBudgetCachedAt) > memfsBudgetCacheIntv {
		memfsBudgetCache = computeMemfsBudget(now)
		memfsBudgetCachedAt = now
	}
	budget := memfsBudgetCache
	memfsBudgetCacheMu.Unlock()
	return budget
}

// memfsBudgetHardMax is the ceiling for in-RAM memfs bytes.
const memfsBudgetHardMax = 512 * 1024 * 1024 // 512 MiB

// memfsBudgetMin is the floor: even a nearly-OOM target keeps enough headroom
// for small module payloads to stay in RAM instead of churning the disk.
const memfsBudgetMin = 16 * 1024 * 1024 // 16 MiB

func computeMemfsBudget(now time.Time) int64 {
	const (
		memFraction = 4 // keep at most 1/4 of AVAILABLE memory for memfs
		minAvailMB  = 128
	)
	avail := GetMemAvailable() // bytes; -1 when the platform cannot report it

	if avail < 0 {
		// Platform gives no availability data: fall back to a conservative
		// fraction of total RAM, never exceeding the hard ceiling.
		memMB := int64(sysinfo.GetMemSize()) // MB; -1 when unavailable
		if memMB <= 0 {
			return memfsBudgetMin
		}
		budget := (memMB * 1024 * 1024) / 64 // ~1.5% of physical RAM
		if budget < memfsBudgetMin {
			budget = memfsBudgetMin
		}
		if budget > memfsBudgetHardMax {
			budget = memfsBudgetHardMax
		}
		return budget
	}

	// Warn (rate-limited, once per minute) when free memory is so small that
	// large in-RAM memfs writes would push the target into swap/OOM. The user
	// can then avoid uploading big files to memory or raise the explicit limit.
	availMB := avail / (1024 * 1024)
	if availMB < minAvailMB {
		memfsLowMemWarnedMu.Lock()
		shouldWarn := memfsLowMemWarnedAt.IsZero() || now.Sub(memfsLowMemWarnedAt) > time.Minute
		if shouldWarn {
			memfsLowMemWarnedAt = now
		}
		memfsLowMemWarnedMu.Unlock()
		if shouldWarn {
			logging.Warningf("memfs: only ~%d MB of memory is free; in-RAM memfs budget is limited to %d MiB. Large memory writes will spill to disk (encrypted) — avoid uploading very large files to memory on this target.", availMB, memfsBudgetMin/1024/1024)
		}
	}

	budget := avail / memFraction
	// Under memory pressure shrink the floor too: reserving the full 16 MiB
	// floor on a host with only a few dozen MB free would itself be a large
	// fraction of available RAM. Small payloads still stay in RAM; anything
	// bigger spills.
	var floor int64 = memfsBudgetMin
	if availMB < minAvailMB {
		floor = avail / 8
		if floor < 4*1024*1024 {
			floor = 4 * 1024 * 1024
		}
	}
	if budget > memfsBudgetHardMax {
		budget = memfsBudgetHardMax
	}
	if budget < floor {
		budget = floor
	}
	return budget
}

// memBytesFor returns the raw stored length of key (encrypted when a crypto key
// is set): RAM bytes from the map, or on-disk file size when spilled.
// Callers must hold MemFileLock (read is fine).
func memBytesFor(key string) int64 {
	if p := memSpillPathLocked(key); p != "" {
		if fi, err := os.Stat(p); err == nil {
			return fi.Size()
		}
	}
	if d := MemFileMap[key]; d != nil {
		return int64(len(d))
	}
	return 0
}

// spillMemfsFile moves the in-RAM content of key to an unmarked temp backing
// file so the RAM budget is respected. Callers must hold MemFileLock.
func spillMemfsFile(key string) {
	data := MemFileMap[key]
	if data == nil {
		return
	}
	path, err := memSpillNewFile()
	if err != nil {
		logging.Warningf("memfs: cannot create spill file for %s (%v); keeping in RAM", key, err)
		return
	}
	if err := uring.WriteFile(path, data, 0o600); err != nil {
		logging.Warningf("memfs: spill of %s failed (%v); keeping in RAM", key, err)
		_ = os.Remove(path)
		return
	}
	// Keep the namespace entry (nil marker) so existence/listing queries still
	// see the file; its bytes now live on the unmarked backing file.
	MemFileMap[key] = nil
	memSpilled[key] = struct{}{}
	memSpillPaths[key] = path
	memTotalBytes -= int64(len(data))
	logging.Debugf("memfs: spilled %s to %s", key, path)
}

// memfsEnforceBudget evicts the least-recently-written in-RAM entries until the
// budget is satisfied. Callers must hold MemFileLock.
func memfsEnforceBudget() {
	budget := memfsBudgetBytes()
	if memTotalBytes <= budget {
		return
	}
	// Iterate in insertion order (Go maps do not preserve order; repeat until
	// under budget or nothing left to spill). LRU precision is not required,
	// only termination.
	for memTotalBytes > budget {
		spilled := false
		for key, data := range MemFileMap {
			if data == nil {
				continue
			}
			spillMemfsFile(key)
			spilled = true
			if memTotalBytes <= budget {
				break
			}
		}
		if !spilled {
			break
		}
	}
}

// NotifyMemFSChanged triggers the OnMemFSChanged callback if registered
func NotifyMemFSChanged() {
	if OnMemFSChanged != nil {
		OnMemFSChanged()
	}
}

// ListMemFiles returns all keys in MemFileMap (both RAM and spilled tiers).
func ListMemFiles() []string {
	MemFileLock.RLock()
	defer MemFileLock.RUnlock()
	keys := make([]string, 0, len(MemFileMap))
	for k := range MemFileMap {
		if isMemPath(k) {
			keys = append(keys, k)
		}
	}
	return keys
}

// StorageStrategy defines where to store the file
type StorageStrategy int

const (
	// StorageAuto decided by agent based on file size
	StorageAuto StorageStrategy = iota
	// StorageMemory force memory storage
	StorageMemory
	// StorageDisk force disk storage
	StorageDisk
)

// SetFileCryptoKey sets the key for file encryption
func SetFileCryptoKey(key []byte) {
	fileCryptoKey = key
}

// WriteFileAgent is a centralized file writing function for agent operations.
// This function wraps all file writing operations to allow for future modifications
// such as encryption, steganography, or other security enhancements.
func WriteFileAgent(filename string, data []byte, perm os.FileMode) error {
	return SaveFileAgent(filename, data, perm, StorageAuto)
}

// SaveFileAgent saves file with specific storage strategy
func SaveFileAgent(filename string, data []byte, perm os.FileMode, strategy StorageStrategy) error {
	filename = ApplyFilePattern(filename)

	if isMemPath(filename) || strategy == StorageMemory {
		filename = NormalizeMemPath(filename)

		if len(fileCryptoKey) > 0 {
			var err error
			data, err = crypto.AES_GCM_Encrypt(fileCryptoKey, data)
			if err != nil {
				return fmt.Errorf("WriteFileAgent encrypt: %v", err)
			}
		}

		var staleSpillPath string
		MemFileLock.Lock()
		// Remove any previous spill marker/path for this key first; the
		// backing file is removed after unlock.
		staleSpillPath = memSpillPaths[filename]
		delete(memSpilled, filename)
		delete(memSpillPaths, filename)
		// Account for the previous in-RAM footprint of this key before
		// replacing it. A nil entry means it was spilled; the RAM cost was
		// already released.
		if old := MemFileMap[filename]; old != nil {
			memTotalBytes -= int64(len(old))
		}
		dataCopy := make([]byte, len(data))
		copy(dataCopy, data)
		MemFileMap[filename] = dataCopy
		memTotalBytes += int64(len(data))
		// Never reject oversized content: spill older entries (and, if needed,
		// this very entry) to the backing disk until the RAM budget holds.
		// The budget probe (/proc/meminfo) happened in memfsBudgetBytes via the
		// 5s cache; enforcement itself only walks entries while under the
		// write lock, which is correct (no reader can see a half-spilled key)
		// and rare (only when the budget is exceeded).
		memfsEnforceBudget()
		MemFileLock.Unlock()
		if staleSpillPath != "" {
			_ = os.Remove(staleSpillPath)
		}

		NotifyMemFSChanged()
		logging.Debugf("Agent: Wrote %d bytes (encrypted) to memfs memory: %s", len(data), filename)
		return nil
	}

	// For disk storage
	if len(fileCryptoKey) > 0 {
		var err error
		data, err = crypto.AES_GCM_Encrypt(fileCryptoKey, data)
		if err != nil {
			return fmt.Errorf("WriteFileAgent encrypt: %v", err)
		}
	}

	MemFileLock.Lock()
	delete(MemFileMap, filename)
	MemFileLock.Unlock()

	logging.Debugf("Agent: Writing %d bytes (encrypted) to %s with permissions %o", len(data), filename, perm)

	if err := os.MkdirAll(filepath.Dir(filename), 0o700); err != nil {
		return fmt.Errorf("WriteFileAgent mkdir %s: %v", filepath.Dir(filename), err)
	}

	// io_uring keeps the content write off the __x64_sys_write entry point;
	// uring.WriteFile falls back to os when unavailable.
	return uring.WriteFile(filename, data, perm)
}

// ReadFileAgent reads a file from the agent's filesystem
func ReadFileAgent(filename string) ([]byte, error) {
	filename = ApplyFilePattern(filename)

	logging.Debugf("Agent: Reading file %s", filename)

	var data []byte
	var err error

	if isMemPath(filename) {
		filename = NormalizeMemPath(filename)
		MemFileLock.RLock()
		_, isSpilled := memSpilled[filename]
		memData, inRAM := MemFileMap[filename]
		// Resolve the backing path while still holding the lock so a
		// concurrent Remove/Save cannot swap it out from under us.
		spillPath := memSpillPathLocked(filename)
		MemFileLock.RUnlock()

		if !inRAM && !isSpilled {
			return nil, fmt.Errorf("memfs: %s: file not found", filename)
		}

		if isSpilled {
			data, err = uring.ReadFile(spillPath)
			if err != nil {
				return nil, fmt.Errorf("memfs: read spill for %s: %v", filename, err)
			}
		} else {
			data = make([]byte, len(memData))
			copy(data, memData)
		}

		if len(fileCryptoKey) > 0 {
			decrypted, err := crypto.AES_GCM_Decrypt(fileCryptoKey, data)
			if err == nil {
				data = decrypted
			}
		}
		return data, nil
	}

	data, err = uring.ReadFile(filename)
	if err != nil {
		return nil, err
	}

	if len(fileCryptoKey) > 0 {
		decrypted, err := crypto.AES_GCM_Decrypt(fileCryptoKey, data)
		if err == nil {
			data = decrypted
		}
	}
	return data, nil
}

// CreateFileAgent is a centralized file creation function for agent operations.
// This function wraps file creation operations to allow for future modifications.
// Note: CreateFileAgent returns a raw os.File, so it DOES NOT support transparent encryption.
// Use WriteFileAgent for encryption.
func CreateFileAgent(filename string) (*os.File, error) {
	// Apply pattern
	filename = ApplyFilePattern(filename)

	logging.Debugf("Agent: Creating file %s", filename)

	// Future enhancements can be added here:
	// - Hidden file attributes
	// - Special file creation flags
	// - Anti-forensics techniques

	// ensure the directory exists
	if err := os.MkdirAll(filepath.Dir(filename), 0o700); err != nil {
		return nil, fmt.Errorf("CreateFileAgent mkdir %s: %v", filepath.Dir(filename), err)
	}

	return os.Create(filename)
}

// AppendToFileAgent is a centralized file appending function for agent operations.
// This function wraps file appending operations to allow for future modifications.
func AppendToFileAgent(filename string, data []byte) error {
	logging.Debugf("Agent: Appending %d bytes to %s", len(data), filename)

	// A memfs target always goes through ReadFileAgent/WriteFileAgent, even
	// without an encryption key: appendPlainAgent would otherwise treat the
	// "memfs:///" key as an on-disk path, so the appended file could never be
	// read back from memfs.
	if isMemPath(filename) || len(fileCryptoKey) > 0 {
		// Read, decrypt, append, encrypt, write
		existing, err := ReadFileAgent(filename)
		if err != nil && !os.IsNotExist(err) {
			// A fresh memfs file reports a plain not-found error rather than
			// os.ErrNotExist; treat it as empty so the first encrypted append
			// works there too.
			if !isMemPath(filename) || !strings.Contains(err.Error(), "not found") {
				return fmt.Errorf("AppendToFileAgent read: %v", err)
			}
			existing = nil
		}
		// if os.IsNotExist, existing is nil/empty

		newData := append(existing, data...)
		return WriteFileAgent(filename, newData, 0o600)
	}

	return appendPlainAgent(filename, data)
}

// appendPlainAgent appends plaintext through the io_uring path, preserving the
// directory-preparation and pattern-expansion behaviour of OpenFileAgent.
func appendPlainAgent(filename string, data []byte) error {
	filename = ApplyFilePattern(filename)
	if err := os.MkdirAll(filepath.Dir(filename), 0o700); err != nil {
		return fmt.Errorf("AppendToFileAgent mkdir %s: %v", filepath.Dir(filename), err)
	}
	return uring.AppendFile(filename, data)
}

// AppendTextToFileAgent is a centralized text appending function for agent operations.
// This function wraps text appending operations to allow for future modifications.
func AppendTextToFileAgent(filename, text string) error {
	return AppendToFileAgent(filename, []byte(text))
}

// UnarchiveAgent unarchives a tarball (which might be encrypted) to a directory
// It ensures that extracted files are also written using WriteFileAgent (blocking plaintext on disk)
func UnarchiveAgent(tarball, dst string) error {
	if err := os.MkdirAll(dst, 0o700); err != nil {
		return fmt.Errorf("create destination directory: %w", err)
	}

	// 1. Read (and decrypt) tarball
	data, err := ReadFileAgent(tarball)
	if err != nil {
		return fmt.Errorf("read tarball: %v", err)
	}

	// 2. Decompress XZ (using arc library)
	tarData, err := Decompress(data)
	if err != nil {
		return fmt.Errorf("decompress xz: %v", err)
	}

	// 3. Untar to dst using WriteFileAgent
	tr := tar.NewReader(bytes.NewReader(tarData))
	for {
		header, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("next tar header: %v", err)
		}

		localName, err := SecureLocalPath(header.Name)
		if err != nil {
			return fmt.Errorf("unsafe tar header name %s: %w", header.Name, err)
		}
		targetPath := filepath.Join(dst, localName)
		info := header.FileInfo()

		switch header.Typeflag {
		case tar.TypeDir:
			if err = os.MkdirAll(targetPath, info.Mode()); err != nil {
				return err
			}
		case tar.TypeReg:
			// Read content
			content, err := io.ReadAll(tr)
			if err != nil {
				return fmt.Errorf("read tar content: %v", err)
			}
			// Write with encryption
			if err = WriteFileAgent(targetPath, content, info.Mode()); err != nil {
				return err
			}
		default:
			logging.Debugf("UnarchiveAgent: skipping unknown type %c for %s", header.Typeflag, header.Name)
		}
	}
	return nil
}
