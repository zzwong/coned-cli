// Package outputpath checks destination paths before a shared writer stages a
// file. The writer stages in the raw parent of the destination string, so a
// caller must know that this parent is the directory it prepared.
package outputpath

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// ErrAmbiguousFolder reports a destination whose raw parent directory is not
// the directory that filepath.Dir reports.
var ErrAmbiguousFolder = errors.New("output path folder is ambiguous")

// CheckParent rejects path when the directory its raw parent resolves to is not
// the directory filepath.Dir reports. A symlink followed by ".." can make the
// two differ: the writer would stage and publish beside the symlink target
// instead of beside the prepared destination. The path is only read, never
// cleaned or rewritten, so the writer keeps the caller's spelling.
//
// The check is a snapshot. It observes both directories once and holds nothing
// open, so the parent and its ancestors must stay trusted and stable for the
// whole write. When that cannot be assumed, the caller has to hold the verified
// directory open and write relative to it; checking the path again does not
// close the gap.
func CheckParent(path string) error {
	parent, _ := filepath.Split(path)
	if parent == "" {
		// An empty parent means the current directory.
		parent = "."
	}
	staged, err := os.Stat(parent)
	if err != nil {
		return err
	}
	expected, err := os.Stat(filepath.Dir(path))
	if err != nil {
		return err
	}
	if !os.SameFile(staged, expected) {
		return fmt.Errorf("%w: %s", ErrAmbiguousFolder, path)
	}
	return nil
}
