//go:build unix

package config_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/omniviewdev/omniview-plugin-vault/pkg/config"
	"github.com/omniviewdev/omniview-plugin-vault/pkg/vault"
)

func TestATokenFileThatIsAPipeIsRefusedAtOnceInsteadOfWaitedFor(t *testing.T) {
	dir := t.TempDir()
	pipe := filepath.Join(dir, "token-pipe")
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Skipf("named pipes: %v", err)
	}
	link := filepath.Join(dir, "token-link")
	if err := os.Symlink(pipe, link); err != nil {
		t.Fatal(err)
	}
	c := &config.Connector{Env: environment(nil)}
	for _, file := range []string{pipe, link} {
		// The token is read each time that a client is asked for, so a read that waits would be repeated for each request.
		err := clientReturnsSoon(t, c, withToken(file))
		var bad *vault.ConfigError
		if !errors.As(err, &bad) || !strings.Contains(err.Error(), "not a regular file") {
			t.Errorf("%s: %v", filepath.Base(file), err)
		}
	}
}

func TestACertificateAuthorityFileThatIsAPipeIsRefusedAtOnceInsteadOfWaitedFor(t *testing.T) {
	pipe := filepath.Join(t.TempDir(), "ca-pipe")
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Skipf("named pipes: %v", err)
	}
	s := withToken(write(t, "token", "hvs.t"))
	s.CACert = pipe
	c := &config.Connector{Env: environment(nil)}
	done := make(chan error, 1)
	go func() {
		_, err := c.Client(s)
		done <- err
	}()
	select {
	case err := <-done:
		var bad *vault.ConfigError
		if !errors.As(err, &bad) {
			t.Errorf("a pipe of authorities: %v", err)
		}
	case <-time.After(5 * time.Second):
		if w, err := os.OpenFile(pipe, os.O_WRONLY, 0); err == nil {
			_ = w.Close()
		}
		t.Fatal("the client was not made: the file of authorities is waited for")
	}
}
