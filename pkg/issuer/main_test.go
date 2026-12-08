package issuer_test

import (
	"os"
	"strings"
	"testing"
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
