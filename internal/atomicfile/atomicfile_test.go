package atomicfile

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestWriteFileAtomicReplaces(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "output")
	if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomic(path, []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	assertContents(t, path, "new")
	assertEntries(t, dir, "output")
}

func TestWriteFileAtomicRenameFailure(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "output")
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomic(path, []byte("new"), 0o600); err == nil {
		t.Fatal("renaming a file over a directory succeeded")
	}
	assertEntries(t, dir, "output")
	assertEntries(t, path)
}

func TestWriteFileExclusivePublishes(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "output")
	if err := WriteFileExclusive(path, writeString("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	assertContents(t, path, "new")
	assertEntries(t, dir, "output")
}

func TestWriteFileExclusiveExisting(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "output")
	if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WriteFileExclusive(path, writeString("new"), 0o600); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("error = %v, want fs.ErrExist", err)
	}
	assertContents(t, path, "old")
	assertEntries(t, dir, "output")
}

func TestWriteFileExclusiveDestinationAppearsDuringWrite(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "output")
	err := WriteFileExclusive(path, func(w io.Writer) error {
		if err := os.WriteFile(path, []byte("other writer"), 0o600); err != nil {
			return err
		}
		return writeString("new")(w)
	}, 0o600)
	if !errors.Is(err, fs.ErrExist) {
		t.Fatalf("error = %v, want fs.ErrExist", err)
	}
	assertContents(t, path, "other writer")
	assertEntries(t, dir, "output")
}

func TestWriteFileExclusiveCallbackError(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "output")
	want := errors.New("interrupted write")
	err := WriteFileExclusive(path, func(w io.Writer) error {
		if _, err := io.WriteString(w, "partial"); err != nil {
			return err
		}
		return want
	}, 0o600)
	if !errors.Is(err, want) {
		t.Fatalf("error = %v, want %v", err, want)
	}
	assertEntries(t, dir)
}

func TestMissingParent(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "missing", "output")
	if err := WriteFileAtomic(path, nil, 0o600); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("atomic error = %v, want fs.ErrNotExist", err)
	}
	if err := WriteFileExclusive(path, writeString("new"), 0o600); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("exclusive error = %v, want fs.ErrNotExist", err)
	}
	assertEntries(t, dir)
}

func TestDestinationSymlinks(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "output")
	target := filepath.Join(dir, "target")
	if err := os.Symlink(target, path); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("cannot create a symlink: %v", err)
		}
		t.Fatal(err)
	}
	if err := WriteFileExclusive(path, writeString("new"), 0o600); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("exclusive error = %v, want fs.ErrExist", err)
	}
	if got, err := os.Readlink(path); err != nil || got != target {
		t.Fatalf("link = %q, %v; want %q", got, err, target)
	}
	assertEntries(t, dir, "output")
	if err := os.WriteFile(target, []byte("target data"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomic(path, []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		t.Fatalf("replacement is not a regular file: %v, %v", info, err)
	}
	assertContents(t, path, "new")
	assertContents(t, target, "target data")
	assertEntries(t, dir, "output", "target")
}

func TestWriteJSONAtomicFormat(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "output.json")
	if err := WriteJSONAtomic(path, map[string][]int{"a": {1, 2}}, 0o600); err != nil {
		t.Fatal(err)
	}
	assertContents(t, path, "{\n  \"a\": [\n    1,\n    2\n  ]\n}\n")
	assertEntries(t, dir, "output.json")
}

func TestConcurrentWriteFileAtomic(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "output")
	const writers = 16
	payloads := make(map[string]bool, writers)
	start := make(chan struct{})
	results := make(chan error, writers)
	for i := range writers {
		data := strings.Repeat(fmt.Sprintf("%02d\n", i), 4096)
		payloads[data] = true
		go func() {
			<-start
			results <- WriteFileAtomic(path, []byte(data), 0o600)
		}()
	}
	close(start)
	for range writers {
		if err := <-results; err != nil {
			t.Error(err)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !payloads[string(data)] {
		t.Fatalf("output is not a complete writer payload (%d bytes)", len(data))
	}
	assertEntries(t, dir, "output")
}

func writeString(s string) func(io.Writer) error {
	return func(w io.Writer) error {
		_, err := io.WriteString(w, s)
		return err
	}
}

func assertContents(t *testing.T, path, want string) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Fatalf("contents = %q, want %q", got, want)
	}
}

func assertEntries(t *testing.T, dir string, want ...string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	if strings.Join(names, ",") != strings.Join(want, ",") {
		t.Fatalf("directory entries = %q, want %q", names, want)
	}
}
