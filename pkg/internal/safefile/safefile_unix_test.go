//go:build unix

package safefile

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// returnsSoon runs the read and fails the test if it does not return: a pipe with no writer is what makes a read wait for good.
func returnsSoon(t *testing.T, path string) error {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		_, _, err := Read(path, 4096)
		done <- err
	}()
	select {
	case err := <-done:
		return err
	case <-time.After(5 * time.Second):
		// Let the reader go, so that the test ends.
		if w, err := os.OpenFile(path, os.O_WRONLY, 0); err == nil {
			_ = w.Close()
		}
		t.Fatalf("reading %s did not return: it waits for a writer", filepath.Base(path))
		return nil
	}
}

func TestAPipeIsRefusedAtOnceWhetherItIsNamedOrLinkedTo(t *testing.T) {
	dir := t.TempDir()
	pipe := filepath.Join(dir, "token-pipe")
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Skipf("named pipes: %v", err)
	}
	link := filepath.Join(dir, "token-link")
	if err := os.Symlink(pipe, link); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{pipe, link} {
		if err := returnsSoon(t, path); !errors.Is(err, ErrNotRegular) {
			t.Errorf("%s: %v", filepath.Base(path), err)
		}
	}
}

func TestWhatWasOpenedIsCheckedAgainSoThatAPipeThatTookTheNamesPlaceIsNotRead(t *testing.T) {
	pipe := filepath.Join(t.TempDir(), "token")
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Skipf("named pipes: %v", err)
	}
	// This is what the open of a name that was a regular file a moment ago gives, if a pipe has been put there since: with no
	// writer, an open that does not block succeeds, and a read of it would wait.
	f, err := os.OpenFile(pipe, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, _, err = readOpened(f, 4096); !errors.Is(err, ErrNotRegular) {
		t.Errorf("an opened pipe: %v", err)
	}
}
