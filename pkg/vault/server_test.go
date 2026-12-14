package vault_test

import (
	"testing"
	"time"

	"github.com/omniviewdev/omniview-plugin-vault/pkg/vault"
)

func TestTheSpellingsOfOneAddressComeToTheSameServerAndAnotherServerDoesNot(t *testing.T) {
	for want, spellings := range map[string][]string{
		"https://vault.example.com:8200": {"https://vault.example.com:8200", "HTTPS://Vault.Example.com:8200", "https://vault.example.com:8200/"},
		"https://vault.example.com":      {"https://vault.example.com", "https://vault.example.com:443", "https://VAULT.example.com:443/"},
		"http://127.0.0.1:8200":          {"http://127.0.0.1:8200", "http://127.0.0.1:8200/"},
		"http://127.0.0.1":               {"http://127.0.0.1", "http://127.0.0.1:80/"},
		"https://[::1]:8200":             {"https://[::1]:8200", "https://[::1]:8200/"},
		"https://[::1]":                  {"https://[::1]", "https://[::1]:443"},
	} {
		for _, spelling := range spellings {
			if got, err := vault.CanonicalAddress(spelling); err != nil || got != want {
				t.Errorf("CanonicalAddress(%q) = %q, %v; want %q", spelling, got, err, want)
			}
		}
	}

	// Two addresses that are not spellings of one are two servers, whatever else they have in common: the same machine at another port or
	// by another name is not known to be the one that made a lease.
	for _, pair := range [][2]string{
		{"https://vault.example.com:8200", "https://vault.example.com:8201"},
		{"https://vault.example.com:8200", "https://vault2.example.com:8200"},
		{"https://127.0.0.1:8200", "https://localhost:8200"},
		{"http://127.0.0.1:8200", "https://127.0.0.1:8200"},
		{"https://vault.example.com:443", "https://vault.example.com:80"},
	} {
		a, errA := vault.CanonicalAddress(pair[0])
		b, errB := vault.CanonicalAddress(pair[1])
		if errA != nil || errB != nil || a == b {
			t.Errorf("%q and %q are taken for one server: %q, %q (%v, %v)", pair[0], pair[1], a, b, errA, errB)
		}
	}

	// What a client is not made for is not an address of a server, here as it is for New.
	for _, address := range []string{"", "vault", "http://vault.example.com:8200", "https://user:secret@vault.example.com", "https://vault.example.com/v1", "ftp://vault.example.com", "https://vault.example.com?x=1"} {
		if got, err := vault.CanonicalAddress(address); err == nil {
			t.Errorf("CanonicalAddress(%q) = %q", address, got)
		}
	}
}

func TestAClientSaysWhichServerAndNamespaceItIsFor(t *testing.T) {
	for name, tc := range map[string]struct {
		address, namespace  string
		server, wantInSpace string
	}{
		"a server and no namespace":       {"https://Vault.example.com:443/", "", "https://vault.example.com", ""},
		"a namespace":                     {"https://vault.example.com:8200", "team/a", "https://vault.example.com:8200", "team/a"},
		"a namespace with slashes around": {"https://vault.example.com:8200", "/team/a/", "https://vault.example.com:8200", "team/a"},
	} {
		c, err := vault.New(vault.Config{Address: tc.address, Namespace: tc.namespace, Timeout: time.Second}, "hvs.token")
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if c.Server() != tc.server || c.Namespace() != tc.wantInSpace {
			t.Errorf("%s: the client is for %q in %q, want %q in %q", name, c.Server(), c.Namespace(), tc.server, tc.wantInSpace)
		}
	}
}
