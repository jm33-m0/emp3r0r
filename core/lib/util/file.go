package util

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/fxamacker/cbor/v2"
	"github.com/jm33-m0/emp3r0r/core/lib/logging"
)

// Dentry Directory entry
type Dentry struct {
	Name       string `json:"name" cbor:"1,keyasint"`  // filename
	Ftype      string `json:"ftype" cbor:"2,keyasint"` // file/dir
	Size       string `json:"size" cbor:"3,keyasint"`  // 100
	Date       string `json:"date" cbor:"4,keyasint"`  // 2021-01-01
	Owner      string `json:"owner" cbor:"5,keyasint"` // jm33
	Permission string `json:"perm" cbor:"6,keyasint"`  // -rwxr-xr-x
}

// FileStat stat info of a file
type FileStat struct {
	Name       string `json:"name" cbor:"1,keyasint"`
	Permission string `json:"permission" cbor:"2,keyasint"`
	Checksum   string `json:"checksum" cbor:"3,keyasint"`
	Size       int64  `json:"size" cbor:"4,keyasint"`
}

// LsPath ls path and return cbor data
func LsPath(path string) ([]byte, error) {
	if isMemPath(path) {
		dents := lsMemDir(path)
		return cbor.Marshal(dents)
	}

	parse_fileInfo := func(info os.FileInfo) (dent Dentry) {
		dent.Name = info.Name()
		dent.Date = info.ModTime().String()
		dent.Ftype = "file"
		if info.IsDir() {
			dent.Ftype = "dir"
		}
		dent.Permission = info.Mode().String()
		dent.Size = fmt.Sprintf("%d bytes", info.Size())
		return dent
	}

	// if it's a file, return its info
	if IsFileExist(path) && !isMemPath(path) {
		info, statErr := os.Stat(path)
		if statErr == nil && !info.IsDir() {
			dents := []Dentry{parse_fileInfo(info)}
			return cbor.Marshal(dents)
		}
	}

	// parse disk files
	files, err := os.ReadDir(path)
	if err != nil {
		logging.Debugf("LsPath: %v", err)
		return nil, err
	}

	var dents []Dentry
	for _, f := range files {
		info, statErr := f.Info()
		if statErr != nil {
			logging.Debugf("LsPath: %v", statErr)
			continue
		}
		dents = append(dents, parse_fileInfo(info))
	}

	return cbor.Marshal(dents)
}

// IsCommandExist check if an executable is in $PATH
func IsCommandExist(exe string) bool {
	_, err := exec.LookPath(exe)
	return err == nil
}

// IsFileExist check if a file exists
func IsFileExist(path string) bool {
	if isMemPath(path) {
		norm := NormalizeMemPath(path)
		MemFileLock.RLock()
		_, ok := MemFileMap[norm]
		MemFileLock.RUnlock()
		return ok
	}

	f, err := os.Stat(path)
	if os.IsNotExist(err) {
		return false
	}
	if err == nil {
		return !f.IsDir()
	}

	return true
}

// IsExist check if a path exists
func IsExist(path string) bool {
	if isMemPath(path) {
		norm := NormalizeMemPath(path)
		if norm == memfsPrefix+"/" {
			return true
		}
		MemFileLock.RLock()
		_, ok := MemFileMap[norm]
		MemFileLock.RUnlock()
		return ok
	}

	_, statErr := os.Stat(path)
	return !os.IsNotExist(statErr)
}

// IsDirExist check if a directory exists
func IsDirExist(path string) bool {
	if isMemPath(path) {
		norm := NormalizeMemPath(path)
		if norm == memfsPrefix+"/" {
			return true
		}
		prefix := norm
		if !strings.HasSuffix(prefix, "/") {
			prefix += "/"
		}
		MemFileLock.RLock()
		defer MemFileLock.RUnlock()
		for k := range MemFileMap {
			if strings.HasPrefix(k, prefix) || k == norm {
				return true
			}
		}
		return false
	}

	f, err := os.Stat(path)
	if os.IsNotExist(err) {
		return false
	}
	if err == nil {
		return f.IsDir()
	}

	return false
}

// RemoveDupsFromArray remove duplicated string/int from slice
func RemoveDupsFromArray[T string | int](sliceList []T) []T {
	allKeys := make(map[T]bool)
	list := []T{}
	for _, item := range sliceList {
		if _, value := allKeys[item]; !value {
			allKeys[item] = true
			list = append(list, item)
		}
	}
	return list
}

// Copy copy file or directory from src to dst
func Copy(src, dst string) error {
	srcInfo, err := os.Stat(src)
	if err != nil {
		return err
	}

	if srcInfo.IsDir() {
		return copyDir(src, dst)
	}
	return copyFile(src, dst)
}

func copyFile(src, dst string) error {
	in, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	srcInfo, err := os.Stat(src)
	if err != nil {
		return err
	}

	// if destination is a directory
	f, err := os.Stat(dst)
	if err == nil {
		if f.IsDir() {
			dst = filepath.Join(dst, filepath.Base(src))
		}
	}

	// if dst is a file and exists
	if IsFileExist(dst) {
		err = os.RemoveAll(dst)
		if err != nil {
			logging.Debugf("Copy: %s exists and cannot be removed: %v", dst, err)
		}
	}

	if err := os.WriteFile(dst, in, 0o755); err != nil {
		return err
	}
	// Preserve the source timestamp so a copied module tree keeps its build
	// order: copied payloads must not look older than copied sources.
	_ = os.Chtimes(dst, srcInfo.ModTime(), srcInfo.ModTime())
	return nil
}

func copyDir(src, dst string) error {
	return filepath.WalkDir(src, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}

		relPath, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}

		// Skip test, .cache, and .git directories to avoid permission/OPSEC issues
		if d.IsDir() && (d.Name() == "test" || d.Name() == ".cache" || d.Name() == ".git") {
			return filepath.SkipDir
		}

		targetPath := filepath.Join(dst, relPath)

		if d.IsDir() {
			info, err := d.Info()
			if err != nil {
				return err
			}
			return os.MkdirAll(targetPath, info.Mode().Perm())
		}

		return copyFile(path, targetPath)
	})
}

// SecureLocalPath normalizes a path and rejects ones that are not local to avoid traversal.
// It supports both '/' and OS-specific separators (like '\' on Windows).
func SecureLocalPath(path string) (string, error) {
	if path == "" {
		return "", fmt.Errorf("empty path")
	}

	// filepath.IsLocal expects '/' as a separator and will reject backslashes.
	// We convert it to slash-separated format for the safety check.
	slashedPath := filepath.ToSlash(path)
	if !filepath.IsLocal(slashedPath) {
		return "", fmt.Errorf("unsafe path %q", path)
	}

	localized, err := filepath.Localize(slashedPath)
	if err != nil {
		return "", fmt.Errorf("localize %q: %w", path, err)
	}

	return localized, nil
}

// FileBaseName extracts the base name of the file from a given path while enforcing locality.
func FileBaseName(path string) string {
	if isMemPath(path) {
		norm := NormalizeMemPath(path)
		return filepath.Base(norm)
	}
	sanitized, err := SecureLocalPath(path)
	if err != nil || sanitized == "." {
		logging.Debugf("FileBaseName: %v", err)
		return ""
	}
	return filepath.Base(sanitized)
}

// MaxFileAllocateBytes bounds the maximum sparse/preallocated file size accepted from remote metadata (10 GiB).
const MaxFileAllocateBytes int64 = 10 << 30

// FileAllocate allocate n bytes for a file, will delete the target file if already exists
func FileAllocate(filepath string, n int64) (err error) {
	if n < 0 {
		return fmt.Errorf("negative file allocation size: %d", n)
	}
	if n > MaxFileAllocateBytes {
		return fmt.Errorf("file allocation size %d exceeds limit %d", n, MaxFileAllocateBytes)
	}
	if fi, statErr := os.Stat(filepath); statErr == nil {
		if fi.IsDir() {
			return fmt.Errorf("refusing to overwrite directory %s", filepath)
		}
		if err = os.Remove(filepath); err != nil {
			return fmt.Errorf("remove existing file: %w", err)
		}
	}
	f, err := os.Create(filepath)
	if err != nil {
		return err
	}
	defer f.Close()
	if err = f.Truncate(n); err != nil {
		_ = os.Remove(filepath)
		return fmt.Errorf("truncate file to %d bytes: %w", n, err)
	}

	return nil
}

// FileSize calc file size
func FileSize(path string) (size int64) {
	if isMemPath(path) {
		norm := NormalizeMemPath(path)
		MemFileLock.RLock()
		_, ok := MemFileMap[norm]
		if !ok {
			MemFileLock.RUnlock()
			return 0
		}
		// memBytesFor reads the map and spill metadata; caller holds the lock
		// so recursion is safe.
		size = memBytesFor(norm)
		MemFileLock.RUnlock()
		return size
	}

	fi, err := os.Stat(path)
	if err != nil {
		return 0
	}
	size = fi.Size()
	return size
}

// IsDirWritable check if a directory is writable
func IsDirWritable(path string) bool {
	info, err := os.Stat(path)
	if err != nil {
		return false
	}
	if !info.IsDir() {
		return false
	}
	// Check if the current user can write to the directory
	testFile := filepath.Join(path, RandHexString())
	file, err := os.Create(testFile)
	if err != nil {
		return false
	}
	file.Close()
	os.Remove(testFile)
	return true
}

// GetWritablePaths get all writable paths in a directory up to a given depth
func GetWritablePaths(root_path string, depth, max int) ([]string, error) {
	if depth < 0 {
		return nil, fmt.Errorf("invalid depth: %d", depth)
	}

	var writablePaths []string
	var searchPaths func(path string, currentDepth int) error

	searchPaths = func(path string, currentDepth int) error {
		if currentDepth > depth {
			return nil
		}

		files, err := os.ReadDir(path)
		if err != nil {
			logging.Debugf("Skipping unreadable directory %s: %v", path, err)
			return nil
		}

		for _, file := range files {
			fullPath := filepath.Join(path, file.Name())
			if file.IsDir() {
				if IsDirWritable(fullPath) {
					writablePaths = append(writablePaths, fullPath)
				}
				if len(writablePaths) >= max {
					return nil
				}
				TakeABlink() // avoid being too fast and causing high CPU usage
				if err := searchPaths(fullPath, currentDepth+1); err != nil {
					return err
				}
			}
		}
		return nil
	}

	if err := searchPaths(root_path, 0); err != nil {
		return nil, err
	}

	if len(writablePaths) == 0 {
		return nil, fmt.Errorf("no writable paths found in %s", root_path)
	}

	return writablePaths, nil
}

// ApplyFilePattern applies a naming pattern to files created/accessed by the agent.
func ApplyFilePattern(path string) string {
	return path
}

// Agent-specific file operations for centralized control
