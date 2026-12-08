package vault_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/omniviewdev/omniview-plugin-vault/pkg/vault"
	"github.com/omniviewdev/omniview-plugin-vault/pkg/vault/vaulttest"
)

func TestAFileOfAuthoritiesIsReadOnlyUpToItsLimitEvenIfItHoldsACertificate(t *testing.T) {
	server := vaulttest.New(t, time.Now)
	certificate, err := os.ReadFile(server.CAFile())
	if err != nil {
		t.Fatal(err)
	}
	// PEM skips what is not a block, so a certificate followed by blank lines is a good file until it is longer than the limit.
	for size, ok := range map[int]bool{vault.MaxAuthorityFileBytes: true, vault.MaxAuthorityFileBytes + 1: false} {
		padded := string(certificate) + strings.Repeat("\n", size-len(certificate))
		path := filepath.Join(t.TempDir(), "ca.pem")
		if err = os.WriteFile(path, []byte(padded), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err = vault.New(vault.Config{Address: server.URL(), CACert: path}, goodToken)
		var bad *vault.ConfigError
		if ok && err != nil {
			t.Errorf("a file of %d bytes, the limit: %v", size, err)
		}
		if !ok && !errors.As(err, &bad) {
			t.Errorf("a file of %d bytes, one over the limit: %v", size, err)
		}
	}
}
