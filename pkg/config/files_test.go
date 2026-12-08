package config_test

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/omniviewdev/omniview-plugin-vault/pkg/config"
	"github.com/omniviewdev/omniview-plugin-vault/pkg/vault"
)

// withToken is the settings of a plugin whose token is read from the file.
func withToken(file string) config.Settings {
	s := config.Defaults()
	s.Address, s.TokenFile = "https://vault.example.com:8200", file
	return s
}

// clientReturnsSoon asks for a client and fails the test if the answer does not come: a read that waits for a writer never ends.
func clientReturnsSoon(t *testing.T, c *config.Connector, s config.Settings) error {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		_, err := c.Client(s)
		done <- err
	}()
	select {
	case err := <-done:
		return err
	case <-time.After(5 * time.Second):
		// Let the reader go, so that the test can end.
		if w, err := os.OpenFile(s.TokenFile, os.O_WRONLY, 0); err == nil {
			_ = w.Close()
		}
		t.Fatalf("the client was not made: the token file is waited for")
		return nil
	}
}

func TestATokenFileThatIsLargerThanATokenIsRefusedWithoutReadingItAll(t *testing.T) {
	// A sparse file of a gibibyte: a read of all of it would take a gibibyte of memory, and the answer comes at once from a bounded one.
	huge := filepath.Join(t.TempDir(), "huge")
	f, err := os.OpenFile(huge, os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err = f.Truncate(1 << 30); err != nil {
		t.Skipf("a file of that size cannot be made here: %v", err)
	}
	_ = f.Close()
	c := &config.Connector{Env: environment(nil)}

	started := time.Now()
	_, err = c.Client(withToken(huge))
	var bad *vault.ConfigError
	if !errors.As(err, &bad) || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("a file of a gibibyte: %v", err)
	}
	if took := time.Since(started); took > 2*time.Second {
		t.Errorf("refusing it took %v: it was read", took)
	}

	// The limit is a few kibibytes: a file of exactly the limit is a token, and one byte more is not.
	for size, ok := range map[int]bool{4096: true, 4097: false} {
		file := write(t, "edge", strings.Repeat("a", size))
		if _, err = c.Client(withToken(file)); (err == nil) != ok {
			t.Errorf("a token file of %d bytes: %v", size, err)
		}
	}
}

func TestATokenFileThatIsNotARegularFileIsRefused(t *testing.T) {
	c := &config.Connector{Env: environment(nil)}
	var bad *vault.ConfigError
	if _, err := c.Client(withToken(t.TempDir())); !errors.As(err, &bad) || !strings.Contains(err.Error(), "not a regular file") {
		t.Errorf("a directory: %v", err)
	}
	if _, err := c.Client(withToken(filepath.Join(t.TempDir(), "missing"))); !errors.As(err, &bad) || !strings.Contains(err.Error(), "cannot be read") {
		t.Errorf("a file that is not there: %v", err)
	}
}

func TestATokenFileThatIsALinkToARegularFileIsRead(t *testing.T) {
	file := write(t, "token", "hvs.linked")
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(file, link); err != nil {
		t.Skipf("symbolic links: %v", err)
	}
	// Orchestrators mount secrets as links.
	if _, err := (&config.Connector{Env: environment(nil)}).Client(withToken(link)); err != nil {
		t.Errorf("a link to a regular file: %v", err)
	}
}

func TestATokenFileThatOthersCanReadIsUsedAndTheOwnerIsToldOnceForEachFileAndMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a mode says nothing of who can read a file there")
	}
	open := write(t, "open", "hvs.secret-token")
	if err := os.Chmod(open, 0o644); err != nil {
		t.Fatal(err)
	}
	closed := write(t, "closed", "hvs.secret-token")

	var told []string
	c := &config.Connector{Env: environment(nil), Warn: func(message string, keyValues ...any) { told = append(told, message+" "+fmt.Sprint(keyValues...)) }}
	for range 3 {
		for _, file := range []string{open, closed} {
			if _, err := c.Client(withToken(file)); err != nil {
				t.Fatalf("%s: %v", filepath.Base(file), err)
			}
		}
	}
	if len(told) != 1 || !strings.Contains(told[0], open) || strings.Contains(told[0], closed) {
		t.Fatalf("the owner was told %d times: %q", len(told), told)
	}

	// Another mode of the same file is told again, and what is told is never the token.
	if err := os.Chmod(open, 0o666); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Client(withToken(open)); err != nil {
		t.Fatal(err)
	}
	if len(told) != 2 || strings.Contains(strings.Join(told, "\n"), "hvs.secret-token") {
		t.Errorf("after a change of mode: %q", told)
	}
}

func TestACertificateAuthorityFileThatIsNotWhatItShouldBeIsRefusedAtOnce(t *testing.T) {
	file := write(t, "token", "hvs.t")
	huge := filepath.Join(t.TempDir(), "ca.pem")
	f, err := os.OpenFile(huge, os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err = f.Truncate(1 << 30); err != nil {
		t.Skipf("a file of that size cannot be made here: %v", err)
	}
	_ = f.Close()
	c := &config.Connector{Env: environment(nil)}
	for name, authority := range map[string]string{"a file of a gibibyte": huge, "a directory": t.TempDir()} {
		s := withToken(file)
		s.CACert = authority
		started := time.Now()
		var bad *vault.ConfigError
		if _, err = c.Client(s); !errors.As(err, &bad) {
			t.Errorf("%s: %v", name, err)
		}
		if took := time.Since(started); took > 2*time.Second {
			t.Errorf("%s: refusing it took %v", name, took)
		}
	}
}
