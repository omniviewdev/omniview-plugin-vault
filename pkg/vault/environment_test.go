package vault_test

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/omniviewdev/omniview-plugin-vault/pkg/vault"
)

// TestMain clears the VAULT_* variables of the environment that runs the tests: what a test needs of them, it sets itself.
func TestMain(m *testing.M) {
	for _, entry := range os.Environ() {
		if name, _, _ := strings.Cut(entry, "="); strings.HasPrefix(name, "VAULT_") {
			_ = os.Unsetenv(name)
		}
	}
	os.Exit(m.Run())
}

func TestAnEnvironmentThatTheOfficialClientRefusesIsSaidToBeTheCause(t *testing.T) {
	t.Setenv("VAULT_MAX_RETRIES", "many")
	_, err := vault.New(vault.Config{Address: "https://vault.example.com"}, goodToken)
	var bad *vault.ConfigError
	if !errors.As(err, &bad) || !strings.Contains(err.Error(), "VAULT_* environment") {
		t.Fatalf("a variable that is not a number: %v", err)
	}
	if strings.Contains(err.Error(), goodToken) {
		t.Fatal("the error holds the token")
	}
}
