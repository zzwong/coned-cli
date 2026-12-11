package outputpath

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestCheckParent(t *testing.T) {
	t.Run("matching parent", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "file")
		if err := CheckParent(path); err != nil {
			t.Fatalf("CheckParent = %v", err)
		}
	})
	t.Run("current directory", func(t *testing.T) {
		if err := CheckParent("file"); err != nil {
			t.Fatalf("CheckParent = %v", err)
		}
	})
	t.Run("missing parent", func(t *testing.T) {
		err := CheckParent(filepath.Join(t.TempDir(), "missing", "file"))
		if err == nil || errors.Is(err, ErrAmbiguousFolder) {
			t.Fatalf("CheckParent = %v, want a stat failure", err)
		}
	})
	t.Run("symlink with dot dot", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			// Symlink creation needs a privilege there, and link/.. resolves differently.
			t.Skip("ambiguous parent folders need Unix symlink resolution")
		}
		root := t.TempDir()
		if err := os.MkdirAll(filepath.Join(root, "other", "nested"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(root, "other", "actual"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(filepath.Join(root, "actual"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(root, "other", "nested"), filepath.Join(root, "link")); err != nil {
			t.Fatal(err)
		}
		// link/.. resolves to root/other, while filepath.Dir clears it away.
		path := filepath.Join(root, "link") + "/../actual/file"
		err := CheckParent(path)
		if !errors.Is(err, ErrAmbiguousFolder) {
			t.Fatalf("CheckParent = %v, want an ambiguous folder", err)
		}
	})
}
