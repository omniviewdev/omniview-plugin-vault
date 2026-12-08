// Package safefile reads the small files that the plugin's settings name (a Vault token, a file of certificate authorities)
// without trusting what the name leads to: it is read only when it is a regular file, never past a limit, and without ever
// waiting for a writer.
package safefile

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"syscall"
)

var (
	// ErrNotRegular is the answer for a name that leads to something other than a regular file: a pipe, a device, a directory.
	ErrNotRegular = errors.New("safefile: not a regular file")
	// ErrTooLarge is the answer for a file that is longer than the limit.
	ErrTooLarge = errors.New("safefile: the file is larger than the limit")
)

// Read returns what the regular file at path holds, which is at most limit bytes, and the permission bits of the file. The name is
// followed if it is a symbolic link, and what it leads to is what is checked.
//
// A pipe is refused before it is opened, because opening one for reading waits until something opens it for writing: and the file
// is opened without blocking as well, so that a name that is replaced by a pipe between the check and the open cannot make the call
// wait either. What was opened is checked again, so that it is the file that was opened that is known to be a regular one. No more
// than limit+1 bytes are read, whatever the size of the file claims, so that a file that grows or is endless costs no more.
func Read(path string, limit int64) ([]byte, fs.FileMode, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, 0, err
	}
	if !info.Mode().IsRegular() {
		return nil, 0, ErrNotRegular
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	return readOpened(f, limit)
}

// readOpened reads the file that was opened, after checking that it is a regular one: what is read is what was checked, and not a
// name that has been made to lead somewhere else since.
func readOpened(f *os.File, limit int64) ([]byte, fs.FileMode, error) {
	info, err := f.Stat()
	if err != nil {
		return nil, 0, err
	}
	if !info.Mode().IsRegular() {
		return nil, 0, ErrNotRegular
	}
	content, err := readAtMost(f, limit)
	if err != nil {
		return nil, 0, err
	}
	return content, info.Mode().Perm(), nil
}

// readAtMost reads the whole of r, which must be no longer than limit bytes. It stops reading one byte after the limit.
func readAtMost(r io.Reader, limit int64) ([]byte, error) {
	content, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		clear(content)
		return nil, err
	}
	if int64(len(content)) > limit {
		clear(content) // It may be a secret that was never meant to be this long.
		return nil, ErrTooLarge
	}
	return content, nil
}
