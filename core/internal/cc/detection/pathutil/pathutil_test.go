package pathutil

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSkipSourceDirAndEnsureWithin(t *testing.T) {
	for _, skip := range []string{".git", "build", "vendor", "node_modules", "OUT"} {
		if !SkipSourceDir(skip) {
			t.Fatalf("SkipSourceDir(%q) = false, want true", skip)
		}
	}
	for _, keep := range []string{"src", "include", "engine", "rounds"} {
		if SkipSourceDir(keep) {
			t.Fatalf("SkipSourceDir(%q) = true, want false", keep)
		}
	}

	root := t.TempDir()
	outside := t.TempDir()
	inside := filepath.Join(root, "main.c")
	escape := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(inside, []byte("int main(void){return 0;}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(escape, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := EnsureWithin(root, inside); err != nil {
		t.Fatalf("EnsureWithin rejected valid path: %v", err)
	}
	if err := EnsureWithin(root, escape); err == nil {
		t.Fatal("EnsureWithin accepted path outside root")
	}
	link := filepath.Join(root, "escape-link")
	if err := os.Symlink(escape, link); err == nil {
		if err := EnsureWithin(root, link); err == nil {
			t.Fatal("EnsureWithin accepted symlink escaping root")
		}
	}
}
