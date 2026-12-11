// Package atomicfile stages complete files before publishing them in an
// existing directory. The caller must control who can change entries in that
// directory. A publication can succeed even if the subsequent directory sync
// reports an error. On Windows, perm does not set the file's ACL.
package atomicfile

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// WriteFileAtomic replaces path with data in a new file with permissions perm.
// Rename replaces a final symlink itself, not the file it points to. The
// replacement is only as atomic as the filesystem's rename operation.
func WriteFileAtomic(path string, data []byte, perm fs.FileMode) error {
	return writeFile(path, func(w io.Writer) error {
		_, err := w.Write(data)
		return err
	}, perm, false)
}

// WriteFileExclusive publishes the bytes written by write in a new file with
// permissions perm. The hard link fails with an error wrapping fs.ErrExist if
// path exists at publication time, including a dangling symlink. The callback
// may run even if path exists; the link, not a preflight check, decides.
func WriteFileExclusive(path string, write func(io.Writer) error, perm fs.FileMode) error {
	return writeFile(path, write, perm, true)
}

// WriteJSONAtomic replaces path with two-space-indented JSON followed by a newline.
// Its destination handling is the same as WriteFileAtomic.
func WriteJSONAtomic(path string, v any, perm fs.FileMode) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal json: %w", err)
	}
	return WriteFileAtomic(path, append(data, '\n'), perm)
}

func writeFile(path string, write func(io.Writer) error, perm fs.FileMode, exclusive bool) (err error) {
	// Cleaning the parent could change its meaning if a symlink precedes "..".
	dir, base := filepath.Split(path)
	f, err := createTemp(dir, base, perm)
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() {
		if f != nil {
			_ = f.Close()
		}
		if tmp != "" {
			if removeErr := os.Remove(tmp); removeErr != nil && !errors.Is(removeErr, fs.ErrNotExist) {
				err = errors.Join(err, removeErr)
			}
		}
	}()

	// Restore bits masked by umask before any content is exposed.
	if err := f.Chmod(perm); err != nil {
		return err
	}
	if err := write(f); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	closeErr := f.Close()
	f = nil
	if closeErr != nil {
		return closeErr
	}

	if exclusive {
		if err := os.Link(tmp, path); err != nil {
			return err
		}
		if err := os.Remove(tmp); err != nil {
			return err
		}
	} else if err := os.Rename(tmp, path); err != nil {
		return err
	}
	// The staging name is gone; cleanup must not touch a new entry there.
	tmp = ""
	return syncDirectory(dir)
}

func createTemp(dir, base string, perm fs.FileMode) (*os.File, error) {
	// CreateTemp always starts at 0600. O_EXCL lets us use perm without
	// opening an existing file, even if a staging name collides.
	for {
		name := ".atomicfile-" + rand.Text()
		if strings.EqualFold(name, base) {
			continue
		}
		f, err := os.OpenFile(dir+name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
		if !errors.Is(err, fs.ErrExist) {
			return f, err
		}
	}
}

func syncDirectory(dir string) error {
	if runtime.GOOS == "windows" {
		// File.Sync uses FlushFileBuffers, which does not support directory handles.
		return nil
	}
	if dir == "" {
		dir = "."
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	syncErr := d.Sync()
	closeErr := d.Close()
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}
