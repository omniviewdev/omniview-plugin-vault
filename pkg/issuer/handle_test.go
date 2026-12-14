package issuer_test

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/omniviewdev/plugin-sdk/pkg/credential"
	"github.com/omniviewdev/plugin-sdk/pkg/credential/credentialtest"

	"github.com/omniviewdev/omniview-plugin-vault/pkg/config"
	"github.com/omniviewdev/omniview-plugin-vault/pkg/issuer"
	"github.com/omniviewdev/omniview-plugin-vault/pkg/vault"
	"github.com/omniviewdev/omniview-plugin-vault/pkg/vault/vaulttest"
)

// What the plugin tells a host that negotiated credential.revocation-handle.v1 of how each lease is revoked: a revocation handle, which the host keeps in a
// durable record and revokes by, or that nothing can end the lease early. The SDK holds the plugin to it (a lease with neither, or with
// both, is not delivered), so every test of the Standard profile that issues or renews through the default rig also shows that each lease
// says one or the other.

func TestTheHandleThatTheHostKeepsIsOnlyTheLeaseAndWhereItWasMadeAndNeverWhatCouldServeTheCredentialAgain(t *testing.T) {
	atTeamA := func(r *rig) map[string]credential.Lease {
		return map[string]credential.Lease{issuer.InputName: loginLease(r.vault.URL(), issuerToken, "team/a")}
	}
	for name, tc := range map[string]struct {
		rig       func(t *testing.T) *rig
		issue     func(r *rig) (credentialtest.IssuerResult, credential.Lease, error)
		namespace string // the namespace of the login: the handle holds it, and holds no more of the login
		renewable bool   // the state then holds the credential, which the handle never does
	}{
		"a service account token, in a namespace of Vault": {
			func(t *testing.T) *rig { return newRig(t, issuer.Standard) },
			func(r *rig) (credentialtest.IssuerResult, credential.Lease, error) {
				return r.issueRole("view", credentialtest.Attempt{MaxTTL: time.Hour, Inputs: atTeamA(r)})
			},
			"team/a", false,
		},
		"a service account token, of a lease that Vault makes renewable": {
			func(t *testing.T) *rig { r := newRig(t, issuer.Standard); r.vault.Renewable(true); return r },
			func(r *rig) (credentialtest.IssuerResult, credential.Lease, error) {
				return r.issueRole("view", credentialtest.Attempt{MaxTTL: time.Hour})
			},
			"", true,
		},
		"the key of an IAM user": {
			func(t *testing.T) *rig { return newAWSRig(t) },
			func(r *rig) (credentialtest.IssuerResult, credential.Lease, error) {
				return r.issueAWSRole("iam", credentialtest.Attempt{MaxTTL: time.Hour})
			},
			"", true,
		},
	} {
		r := tc.rig(t)
		result, lease, err := tc.issue(r)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		handle, state := r.h.RevocationHandle(result), r.state()
		if len(handle) == 0 || len(handle) > 512 || r.h.Unrevocable(result) || !slices.Equal(handle, r.handle()) {
			t.Fatalf("%s: the host holds a handle of %d bytes, and was told that the lease is unrevocable: %v", name, len(handle), r.h.Unrevocable(result))
		}

		// The lease and the server (and the namespace of the login, which is where the lease was made) and nothing more.
		server, err := vault.CanonicalAddress(r.vault.URL())
		if err != nil {
			t.Fatal(err)
		}
		want := map[string]any{"v": float64(1), "lease": r.vault.Leases()[0].ID, "server": server}
		if tc.namespace != "" {
			want["ns"] = tc.namespace
		}
		var fields map[string]any
		if err = json.Unmarshal(handle, &fields); err != nil {
			t.Fatalf("%s: the handle is not what the plugin made: %q", name, handle)
		}
		if len(fields) != len(want) {
			t.Errorf("%s: the handle is %s, want the fields %v", name, handle, want)
		}
		for field, value := range want {
			if fields[field] != value {
				t.Errorf("%s: the handle is %s, want %s %v", name, handle, field, value)
			}
		}

		// Nothing that could serve the credential again, whether or not the state that renews the lease holds it, and nothing of the login.
		for _, secret := range append(materialOf(lease), issuerToken) {
			if secret != "" && bytes.Contains(handle, []byte(secret)) {
				t.Errorf("%s: the handle holds %q", name, secret)
			}
		}
		if len(state) == 0 || slices.Equal(state, handle) || bytes.Contains(state, handle) {
			t.Errorf("%s: the state is %q: it is a value of its own, and not the handle or a slice of it", name, state)
		}
		holds := false
		for _, secret := range materialOf(lease) {
			holds = holds || (secret != "" && bytes.Contains(state, []byte(secret)))
		}
		if holds != tc.renewable {
			t.Errorf("%s: the state that renews the lease holds the credential: %v, want %v", name, holds, tc.renewable)
		}
	}
}

// materialOf is the secrets of a lease that the host is given.
func materialOf(lease credential.Lease) []string {
	var out []string
	for _, value := range lease.Material {
		out = append(out, string(value))
	}
	return out
}

func TestALeaseThatCannotBeNamedToTheHostInAHandleIsEndedAtOnceAndRefused(t *testing.T) {
	// The longest names that a mount and a role may have and the longest namespace that a login may hold are not all of them within the
	// 512 bytes that the SDK takes of a handle. A lease that the host could not revoke is not handed over: it is ended, and refused as
	// parameters that cannot be served, which a person changes.
	longMount, longRole, longNamespace := strings.Repeat("m", 120), strings.Repeat("r", 100), strings.Repeat("n", 256)
	for name, tc := range map[string]struct {
		rig   func(t *testing.T) *rig
		issue func(r *rig, namespace string) (credentialtest.IssuerResult, credential.Lease, error)
	}{
		"a service account token": {
			func(t *testing.T) *rig {
				r := newRig(t, issuer.Standard)
				r.vault.Mount(longMount, clusterOrigin)
				r.vault.SetRole(longMount, longRole, vaulttest.Role{Type: "ClusterRole", RoleName: "view", Namespaces: []string{"*"}, DefaultTTL: time.Hour, MaxTTL: 8 * time.Hour})
				r.set(func(s *config.Settings) { s.Mounts = append(s.Mounts, longMount) })
				return r
			},
			func(r *rig, namespace string) (credentialtest.IssuerResult, credential.Lease, error) {
				return r.issue(longMount, credentialtest.Attempt{
					MaxTTL: time.Hour, Parameters: map[string]string{"role": longRole},
					Inputs: map[string]credential.Lease{issuer.InputName: loginLease(r.vault.URL(), issuerToken, namespace)},
				})
			},
		},
		"the key of an IAM user": {
			func(t *testing.T) *rig {
				r := newAWSRig(t)
				r.vault.MountAWS(longMount, 30*time.Minute)
				r.vault.SetAWSRole(longMount, longRole, vaulttest.AWSRole{CredentialType: "iam_user"})
				r.set(func(s *config.Settings) { s.AWSMounts = append(s.AWSMounts, longMount) })
				return r
			},
			func(r *rig, namespace string) (credentialtest.IssuerResult, credential.Lease, error) {
				return r.issueAWS(longMount, credentialtest.Attempt{
					MaxTTL: time.Hour, Parameters: map[string]string{"role": longRole},
					Inputs: map[string]credential.Lease{issuer.InputName: loginLease(r.vault.URL(), issuerToken, namespace)},
				})
			},
		},
	} {
		r := tc.rig(t)

		_, _, err := tc.issue(r, longNamespace)

		if got := seen(err); got != "refused for good" {
			t.Errorf("%s: the host sees %q (%v)", name, got, err)
		}
		if made := r.vault.Leases(); len(made) != 1 || !made[0].Revoked {
			t.Errorf("%s: the lease that could not be named to the host was left to expire: %+v", name, made)
		}
		if strings.Contains(r.log.text(), r.vault.Leases()[0].ID) {
			t.Errorf("%s: the log holds the ID of a lease", name)
		}

		// The same names, in the root namespace, are within the limit: it is the size, and not the names, that refused the lease.
		result, _, err := tc.issue(r, "")
		if err != nil || len(r.h.RevocationHandle(result)) == 0 || len(r.h.RevocationHandle(result)) > 512 {
			t.Errorf("%s: the same names in the root namespace: %v, and a handle of %d bytes", name, err, len(r.h.RevocationHandle(result)))
		}
		if made := r.vault.Leases(); len(made) != 2 || made[1].Revoked {
			t.Errorf("%s: leases: %+v", name, made)
		}
	}
}

func TestTheBasicProfileStatesNothingOfHowItsLeasesAreRevokedToAHostThatNegotiatedTheHandle(t *testing.T) {
	// Its leases end of themselves (the issuer is TTL-bound). A host that negotiated the handle refuses a lease of such an issuer that states
	// a handle, or that it is unrevocable, so the SDK would fail the issue.
	r := newRig(t, issuer.Basic, onNewHost)
	for _, key := range []string{"kubernetes/creds/view", "kubernetes/creds/existing"} {
		result, _, err := r.issue(key, credentialtest.Attempt{MaxTTL: time.Hour})
		if err != nil {
			t.Fatalf("%s: the host sees %q (%v)", key, seen(err), err)
		}
		if len(r.h.RevocationHandle(result)) != 0 || r.h.Unrevocable(result) {
			t.Errorf("%s: the host holds a handle of %d bytes, or was told that the lease is unrevocable: %v", key, len(r.h.RevocationHandle(result)), r.h.Unrevocable(result))
		}
	}
}
