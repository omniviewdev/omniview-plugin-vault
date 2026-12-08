package safefile

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// endless is a reader that never ends and counts what is taken of it.
type endless struct{ taken int64 }

func (e *endless) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 'x'
	}
	e.taken += int64(len(p))
	return len(p), nil
}

func TestNoMoreThanOneByteBeyondTheLimitIsReadOfAnEndlessSource(t *testing.T) {
	source := &endless{}
	if _, err := readAtMost(source, 4096); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("an endless source: %v", err)
	}
	if source.taken != 4097 {
		t.Errorf("%d bytes were taken of an endless source, want exactly the limit and one more", source.taken)
	}
}

func TestAFileOfExactlyTheLimitIsReadAndOneByteMoreIsRefused(t *testing.T) {
	dir := t.TempDir()
	for size, wantErr := range map[int]error{0: nil, 1: nil, 4096: nil, 4097: ErrTooLarge, 1 << 20: ErrTooLarge} {
		path := filepath.Join(dir, "token")
		if err := os.WriteFile(path, bytes.Repeat([]byte{'a'}, size), 0o600); err != nil {
			t.Fatal(err)
		}
		content, mode, err := Read(path, 4096)
		if !errors.Is(err, wantErr) || (wantErr == nil && (len(content) != size || mode != 0o600)) || (wantErr != nil && content != nil) {
			t.Errorf("a file of %d bytes: %d bytes, mode %v, %v", size, len(content), mode, err)
		}
	}
}

func TestAFileThatIsAnythingButARegularFileIsRefused(t *testing.T) {
	dir := t.TempDir()
	if _, _, err := Read(dir, 4096); !errors.Is(err, ErrNotRegular) {
		t.Errorf("a directory: %v", err)
	}
	if _, _, err := Read(filepath.Join(dir, "missing"), 4096); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a file that is not there: %v", err)
	}
}

func TestASymbolicLinkToARegularFileIsFollowed(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("hvs.token"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symbolic links: %v", err)
	}
	// Orchestrators mount secrets as links, so a link is followed, and what it leads to is what is checked.
	content, _, err := Read(link, 4096)
	if err != nil || string(content) != "hvs.token" {
		t.Errorf("%q, %v", content, err)
	}
}
