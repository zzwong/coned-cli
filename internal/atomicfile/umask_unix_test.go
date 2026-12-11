//go:build unix

package atomicfile

import (
	"io"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestExactPermissionsUnderUmask(t *testing.T) {
	for _, tc := range []struct {
		name string
		mask int
	}{
		{"restrictive", 0o777},
		{"permissive", 0o000},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			// Umask affects the whole process; do not run these in parallel.
			defer syscall.Umask(syscall.Umask(tc.mask))
			const perm = 0o640
			atomic := filepath.Join(dir, "atomic")
			if err := WriteFileAtomic(atomic, []byte("new"), perm); err != nil {
				t.Fatal(err)
			}
			if info, err := os.Stat(atomic); err != nil || info.Mode().Perm() != perm {
				t.Fatalf("atomic result = %v, %v; want mode %04o", info, err, perm)
			}

			exclusive := filepath.Join(dir, "exclusive")
			err := WriteFileExclusive(exclusive, func(w io.Writer) error {
				entries, err := os.ReadDir(dir)
				if err != nil {
					return err
				}
				if len(entries) != 2 || entries[1].Name() != "atomic" {
					t.Fatalf("expected only the staging file and atomic output; got %v", entries)
				}
				if info, err := entries[0].Info(); err != nil || info.Mode().Perm() != perm {
					t.Fatalf("staging file before writing = %v, %v; want mode %04o", info, err, perm)
				}
				return writeString("new")(w)
			}, perm)
			if err != nil {
				t.Fatal(err)
			}
			if info, err := os.Stat(exclusive); err != nil || info.Mode().Perm() != perm {
				t.Fatalf("exclusive result = %v, %v; want mode %04o", info, err, perm)
			}
			assertEntries(t, dir, "atomic", "exclusive")
		})
	}
}
