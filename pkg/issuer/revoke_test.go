package issuer_test

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/omniviewdev/plugin-sdk/pkg/credential"
	"github.com/omniviewdev/plugin-sdk/pkg/credential/credentialtest"

	"github.com/omniviewdev/omniview-plugin-vault/pkg/config"
	"github.com/omniviewdev/omniview-plugin-vault/pkg/issuer"
	"github.com/omniviewdev/omniview-plugin-vault/pkg/vault/vaulttest"
)

// The issuers of the standard profile revoke the leases that they made: when Omniview stops using one, the host gives the issuer the
// revocation handle that came with the lease (or, if it was built before the handle, the state that came with it) and the Vault login that
// the recipe signs in with, and the issuer ends the lease in Vault. These tests make the leases through the SDK's transports. The SDK's test
// host calls a Revoke with no input, so the rig makes the revocation of an issuer that it reaches with the login of the rig, as a host
// would give it (see rig.recording), and the tests that need a login of their own call the issuer's Revoke as the host does
// (issuer.RevokeWith).

func TestRevokingALeaseEndsItInVaultWithTheLoginAndAsksVaultNothingElse(t *testing.T) {
	onEachHost(t, func(t *testing.T, host ...rigOption) {
		r := newRig(t, issuer.Standard, host...)
		result, _, err := r.issueRole("view", credentialtest.Attempt{MaxTTL: time.Hour})
		if err != nil {
			t.Fatal(err)
		}
		asked := len(r.vault.Requests())

		observed, err := r.h.Revoke(t.Context(), result)

		if got := revocation(observed, err); got != "revoked" || observed.ObservedAt.IsZero() {
			t.Fatalf("Revoke = %+v, %v: the host sees %q", observed, err, got)
		}
		// The host named the lease as it does: by the handle and no state, or by the state and no handle.
		if calls := r.revokeCalls(); len(calls) != 1 {
			t.Fatalf("the issuer was sent %d revocations", len(calls))
		} else {
			r.assertNamedAsThisHostDoes(calls[0])
		}
		made := r.vault.Leases()
		if len(made) != 1 || !made[0].Revoked {
			t.Fatalf("the lease is not revoked: %+v", made)
		}
		requests := r.vault.Requests()[asked:]
		if len(requests) != 1 {
			t.Fatalf("a revocation asks Vault for the revocation and for nothing else (not the life of the token): %d requests", len(requests))
		}
		revoke := requests[0]
		if revoke.Method != "PUT" || revoke.Path != "sys/leases/revoke" || revoke.Body["lease_id"] != made[0].ID || revoke.Body["sync"] != true {
			t.Errorf("the request: %+v: Vault is asked to finish the revocation before it answers, so that what is returned is true", revoke)
		}
		if revoke.Token != issuerToken {
			t.Error("the revocation is signed in with the login that the host gave")
		}
		r.assertNoTokens()
	})
}

func TestARevocationIsSignedInWithTheLoginAndNeverWithTheSettings(t *testing.T) {
	r := newRig(t, issuer.Standard)
	if _, _, err := r.issueRole("view", credentialtest.Attempt{MaxTTL: time.Hour}); err != nil {
		t.Fatal(err)
	}
	by := r.held()
	// What the settings name is another token, and another namespace, and another server that is not there.
	r.vault.Token("hvs.the-login-at-revocation")
	if err := os.WriteFile(r.tokenFile, []byte("hvs.not-the-login\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r.set(func(s *config.Settings) {
		s.TokenEnv, s.VaultNamespace, s.Address = "SOME_TOKEN_VARIABLE", "of-the-settings", "https://127.0.0.1:1"
	})

	observed, err := r.revokeAs(by, func() credential.Lease { return loginLease(r.vault.URL(), "hvs.the-login-at-revocation", "") })

	if got := revocation(observed, err); got != "revoked" {
		t.Fatalf("Revoke = %+v, %v: the host sees %q", observed, err, got)
	}
	last := r.vault.Requests()[len(r.vault.Requests())-1]
	if last.Path != "sys/leases/revoke" || last.Token != "hvs.the-login-at-revocation" || last.Namespace != "" {
		t.Errorf("the revocation was signed in with %q in the namespace %q: not the login's", last.Token, last.Namespace)
	}
}

func TestALoginWithSecondsLeftRevokesAsWellAsOneWithHours(t *testing.T) {
	r := newRig(t, issuer.Standard)
	if _, _, err := r.issueRole("view", credentialtest.Attempt{MaxTTL: time.Hour}); err != nil {
		t.Fatal(err)
	}
	by := r.held()
	asked := len(r.vault.Requests())
	// A token that ends in seconds is one that no lease would be asked of, but it ends one that was made. And a token made without
	// Vault's default policy, which may do only what its policy says, may revoke and not look itself up.
	r.vault.TokenWithoutDefaultPolicy("hvs.revoker", "sys/leases/revoke")
	r.vault.TokenLife("hvs.revoker", 3*time.Second)

	observed, err := r.revokeAs(by, func() credential.Lease { return loginLease(r.vault.URL(), "hvs.revoker", "") })

	if got := revocation(observed, err); got != "revoked" {
		t.Fatalf("Revoke = %+v, %v: the host sees %q", observed, err, got)
	}
	for _, request := range r.vault.Requests()[asked:] {
		if request.Path == "auth/token/lookup-self" {
			t.Error("a revocation asks how long the token has to live")
		}
	}
	if made := r.vault.Leases(); len(made) != 1 || !made[0].Revoked {
		t.Errorf("the lease is not revoked: %+v", made)
	}
}

func TestARevocationThatIsRepeatedIsAsGoodAsTheFirstAndALeaseThatIsGoneIsRevoked(t *testing.T) {
	r := newRig(t, issuer.Standard)
	if _, _, err := r.issueRole("view", credentialtest.Attempt{MaxTTL: time.Hour}); err != nil {
		t.Fatal(err)
	}
	by := r.held()

	// The host repeats a revocation after an answer that it did not receive, and Vault answers it as it did the first time.
	for attempt := 1; attempt <= 2; attempt++ {
		if observed, err := r.revoke(by); revocation(observed, err) != "revoked" {
			t.Fatalf("attempt %d: Revoke = %+v, %v", attempt, observed, err)
		}
	}
	if n := r.vault.Count("PUT", "sys/leases/revoke"); n != 2 {
		t.Errorf("Vault was asked %d times", n)
	}

	// A lease that Vault no longer holds (it expired, and its engine deleted what it made) is answered with success, and is revoked.
	if _, _, err := r.issueRoleOffered("view", credentialtest.Attempt{MaxTTL: time.Hour}); err != nil {
		t.Fatal(err)
	}
	gone := r.held()
	leases := r.vault.Leases()
	if !r.vault.Expire(leases[len(leases)-1].ID) || len(r.vault.Leases()) != len(leases)-1 {
		t.Fatal("the lease is still in Vault")
	}
	if observed, err := r.revoke(gone); revocation(observed, err) != "revoked" {
		t.Errorf("a lease that Vault does not hold: Revoke = %+v, %v", observed, err)
	}
	if n := r.vault.Count("PUT", "sys/leases/revoke"); n != 3 {
		t.Errorf("Vault was asked %d times: the plugin does not look the lease up first", n)
	}

	// The same for the key of an IAM user.
	aws := newAWSRig(t)
	if _, _, err := aws.issueAWSRole("iam", credentialtest.Attempt{MaxTTL: time.Hour}); err != nil {
		t.Fatal(err)
	}
	aws.vault.Expire(aws.vault.Leases()[0].ID)
	if observed, err := aws.revoke(aws.held()); revocation(observed, err) != "revoked" {
		t.Errorf("an IAM user's key that Vault does not hold: Revoke = %+v, %v", observed, err)
	}
}

func TestACredentialThatRevokingItsLeaseDoesNotEndIsStatedUnrevocableAndIsNeverClaimedAsRevoked(t *testing.T) {
	onEachHost(t, func(t *testing.T, host ...rigOption) {
		for name, tc := range map[string]struct {
			arrange func(r *rig)
			issue   func(r *rig) (credentialtest.IssuerResult, credential.Lease, error)
		}{
			"a role for an existing service account: nothing is deleted and the token lives on": {
				nil, func(r *rig) (credentialtest.IssuerResult, credential.Lease, error) {
					return r.issueRole("existing", credentialtest.Attempt{MaxTTL: time.Hour})
				},
			},
			"a role that cannot be read: which of the two it is cannot be told": {
				func(r *rig) { r.vault.Fail("kubernetes/roles/view", 403, 0, "permission denied") },
				func(r *rig) (credentialtest.IssuerResult, credential.Lease, error) {
					return r.issueRole("view", credentialtest.Attempt{MaxTTL: time.Hour})
				},
			},
			"a role for an existing service account, whose lease Vault makes renewable": {
				func(r *rig) { r.vault.Renewable(true) },
				func(r *rig) (credentialtest.IssuerResult, credential.Lease, error) {
					return r.issueRole("existing", credentialtest.Attempt{MaxTTL: time.Hour})
				},
			},
			"STS credentials: AWS ends them and revoking the lease does not": {
				func(r *rig) {},
				func(r *rig) (credentialtest.IssuerResult, credential.Lease, error) {
					return r.issueAWSRole("deploy", credentialtest.Attempt{MaxTTL: time.Hour})
				},
			},
			"the credentials of a federated user": {
				func(r *rig) {},
				func(r *rig) (credentialtest.IssuerResult, credential.Lease, error) {
					return r.issueAWSRole("federate", credentialtest.Attempt{MaxTTL: time.Hour})
				},
			},
		} {
			r := newAWSRig(t, host...)
			if tc.arrange != nil {
				tc.arrange(r)
			}
			result, lease, err := tc.issue(r)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			// The issuer gives no state and no handle, says that the lease is unrevocable, and the lease cannot be renewed. The SDK tells that
			// to a host that negotiated the handle, and omits it toward one that did not.
			if given := r.latest(); len(given.state) != 0 || len(given.handle) != 0 || !given.unrevocable || lease.Renewable {
				t.Errorf("%s: the host was given %d bytes of state and %d of handle, unrevocable %v, and the lease is renewable: %v", name, len(given.state), len(given.handle), given.unrevocable, lease.Renewable)
			}
			if r.h.Unrevocable(result) != r.handles || len(r.h.RevocationHandle(result)) != 0 {
				t.Errorf("%s: the host was told that the lease is unrevocable: %v, and holds a handle of %d bytes", name, r.h.Unrevocable(result), len(r.h.RevocationHandle(result)))
			}
			asked := len(r.vault.Requests())

			// The host that negotiated the handle settles the lease as unknown without calling the issuer. A host that did not has nothing to
			// name the lease by, and if it asks the issuer all the same, the issuer says that it cannot tell, and does not ask Vault.
			if observed, err := r.revoke(held{}); revocation(observed, err) != "unknown" || observed.ObservedAt.IsZero() {
				t.Errorf("%s: Revoke = %+v, %v", name, observed, err)
			}
			if observed, err := r.h.Revoke(t.Context(), result); revocation(observed, err) != "unknown" {
				t.Errorf("%s: Revoke through the SDK = %+v, %v", name, observed, err)
			}
			if calls := r.revokeCalls(); (r.handles && len(calls) != 0) || (!r.handles && len(calls) != 1) {
				t.Errorf("%s: the issuer was sent %d revocations", name, len(calls))
			}
			if n := len(r.vault.Requests()) - asked; n != 0 {
				t.Errorf("%s: Vault was asked %d times", name, n)
			}
			if got := r.revocations(); len(got) != 0 {
				t.Errorf("%s: revoked %q", name, got)
			}
			r.assertNoTokens()
		}
	})
}

func TestALoginForAnotherVaultIsNotUsedToRevokeALeaseAndVaultIsNeverToldTheLease(t *testing.T) {
	onEachHost(t, func(t *testing.T, host ...rigOption) {
		r := newRig(t, issuer.Standard, host...)
		if _, _, err := r.issueRole("view", credentialtest.Attempt{MaxTTL: time.Hour}); err != nil {
			t.Fatal(err)
		}
		by := r.held()
		asked := len(r.vault.Requests())

		// Another server, which answers success to the revocation of a lease that it does not know, as every Vault does: it must not be asked.
		other := vaulttest.New(t, r.clock.Now)
		other.Token(issuerToken)
		observed, err := r.revokeAs(by, func() credential.Lease { return loginLease(other.URL(), issuerToken, "") })

		if got := revocation(observed, err); got != "sign-in" || slotOf(err) != issuer.InputName {
			t.Fatalf("Revoke = %+v, %v: the host sees %q, and the failure names the input %q", observed, err, got, slotOf(err))
		}
		if n := len(other.Requests()); n != 0 {
			t.Errorf("the other server was asked %d times: the lease is not its own", n)
		}
		if n := len(r.vault.Requests()) - asked; n != 0 {
			t.Errorf("the server that made the lease was asked %d times", n)
		}
		if made := r.vault.Leases(); len(made) != 1 || made[0].Revoked {
			t.Errorf("the lease: %+v", made)
		}
		if strings.Contains(r.log.text(), r.vault.Leases()[0].ID) {
			t.Error("the log holds the ID of the lease")
		}

		// A person replaces the login with one for the server that made the lease, and the next attempt revokes it.
		if observed, err = r.revoke(by); revocation(observed, err) != "revoked" {
			t.Fatalf("Revoke = %+v, %v", observed, err)
		}
		if made := r.vault.Leases(); len(made) != 1 || !made[0].Revoked {
			t.Errorf("the lease is not revoked: %+v", made)
		}
	})
}

func TestALoginIsForTheServerAndTheNamespaceThatMadeTheLeaseAndHowItsAddressIsWrittenDoesNotMatter(t *testing.T) {
	onEachHost(t, func(t *testing.T, host ...rigOption) {
		r := newRig(t, issuer.Standard, host...)
		atTeamA := map[string]credential.Lease{issuer.InputName: loginLease(r.vault.URL(), issuerToken, "team/a")}
		if _, _, err := r.issueRole("view", credentialtest.Attempt{MaxTTL: time.Hour, Inputs: atTeamA}); err != nil {
			t.Fatal(err)
		}
		by := r.held()

		for name, tc := range map[string]struct {
			address, namespace string
			want               string
		}{
			"the namespace that made it":                  {r.vault.URL(), "team/a", "revoked"},
			"the same one with slashes around it":         {r.vault.URL(), "/team/a/", "revoked"},
			"the same server with a slash at its end":     {r.vault.URL() + "/", "team/a", "revoked"},
			"the same server with its scheme in capitals": {"HTTPS" + strings.TrimPrefix(r.vault.URL(), "https"), "team/a", "revoked"},
			"another namespace":                           {r.vault.URL(), "team/b", "sign-in"},
			"a namespace that contains it":                {r.vault.URL(), "team", "sign-in"},
			"the root namespace":                          {r.vault.URL(), "", "sign-in"},
			"another port of the same machine":            {"https://127.0.0.1:1", "team/a", "sign-in"},
			"the same machine by another name":            {strings.Replace(r.vault.URL(), "127.0.0.1", "localhost", 1), "team/a", "sign-in"},
		} {
			before := len(r.revocations())
			observed, err := r.revokeAs(by, func() credential.Lease { return loginLease(tc.address, issuerToken, tc.namespace) })
			if got := revocation(observed, err); got != tc.want {
				t.Errorf("%s: Revoke = %+v, %v: the host sees %q, want %q", name, observed, err, got, tc.want)
			}
			if asked := len(r.revocations()) - before; (tc.want == "revoked") != (asked == 1) {
				t.Errorf("%s: Vault was asked to revoke %d times", name, asked)
			}
		}
		for _, request := range r.vault.Requests() {
			if request.Path == "sys/leases/revoke" && strings.Trim(request.Namespace, "/") != "team/a" {
				t.Errorf("a lease of the namespace team/a was revoked in %q", request.Namespace)
			}
		}
	})
}

func TestALoginForAnotherVaultIsNotUsedToRenewALeaseEither(t *testing.T) {
	kube := newRig(t, issuer.Standard)
	kube.vault.Renewable(true)
	other := vaulttest.New(t, kube.clock.Now)
	other.Token(issuerToken)
	elsewhere := map[string]credential.Lease{issuer.InputName: loginLease(other.URL(), issuerToken, "")}

	result, _, err := kube.issueRole("view", credentialtest.Attempt{MaxTTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = kube.renew(result, credentialtest.Attempt{MaxTTL: time.Hour, Inputs: elsewhere}); seen(err) != "unavailable" || errors.Is(err, credential.ErrInteractionRequired) {
		t.Errorf("the host sees %q (%v): it asks again, and issues", seen(err), err)
	}
	aws := newAWSRig(t)
	other2 := vaulttest.New(t, aws.clock.Now)
	other2.Token(issuerToken)
	result, _, err = aws.issueAWSRole("iam", credentialtest.Attempt{MaxTTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = aws.renewAWS(result, credentialtest.Attempt{MaxTTL: time.Hour, Inputs: map[string]credential.Lease{issuer.InputName: loginLease(other2.URL(), issuerToken, "")}}); seen(err) != "unavailable" {
		t.Errorf("the host sees %q (%v)", seen(err), err)
	}
	// The login's own server is asked about its token (what it is for), and about nothing of the lease, whose ID it is never told.
	if n := other.Count("PUT", "sys/leases/renew") + other2.Count("PUT", "sys/leases/renew"); n != 0 {
		t.Errorf("the servers that did not make the leases were asked to renew them %d times", n)
	}
	if kube.vault.Count("PUT", "sys/leases/renew") != 0 || aws.vault.Count("PUT", "sys/leases/renew") != 0 {
		t.Error("a lease was renewed with a login for another server")
	}
}

func TestTheFailuresOfRevokingReachTheHostAsTheClassOfTheirCause(t *testing.T) {
	for name, tc := range map[string]struct {
		arrange func(r *rig)
		login   func(r *rig) credential.Lease // the login, which is the rig's when it is nil
		want    string
		slot    string // the input that the failure names
	}{
		"Vault does not know the token of the login": {nil, func(r *rig) credential.Lease { return loginLease(r.vault.URL(), "hvs.expired", "") }, "sign-in", issuer.InputName},
		"the policy of the login does not allow revoking": {
			func(r *rig) { r.vault.Token("hvs.narrow", "kubernetes/") },
			func(r *rig) credential.Lease { return loginLease(r.vault.URL(), "hvs.narrow", "") }, "access", issuer.InputName,
		},
		"a token made without the default policy that may not revoke": {
			func(r *rig) { r.vault.TokenWithoutDefaultPolicy("hvs.nodefault", "kubernetes/") },
			func(r *rig) credential.Lease { return loginLease(r.vault.URL(), "hvs.nodefault", "") }, "access", issuer.InputName,
		},
		// Vault answers every failure of a synchronous revocation with a 400, as it does for a request that is invalid, whatever failed: its
		// engine that cannot reach what it made, and its storage that cannot give the lease. Vault keeps the lease, so the host is told that
		// the issuer is unavailable (it asks again) and not that the request is refused (it would stop after three tries).
		"Vault's engine cannot reach the cluster": {func(r *rig) { r.vault.Fail("sys/leases/revoke", 400, 0, vaulttest.RevokeFailsKubernetes) }, nil, "again", ""},
		"Vault's storage cannot give the lease": {func(r *rig) {
			r.vault.Fail("sys/leases/revoke", 400, 0, vaulttest.RevokeFailsToRead(r.vault.Leases()[0].ID))
		}, nil, "again", ""},
		"a storage that is read-only": {func(r *rig) {
			r.vault.Fail("sys/leases/revoke", 500, 0, "operation could not be completed as storage is read-only")
		}, nil, "again", ""},
		"a sealed vault":    {func(r *rig) { r.vault.Fail("sys/leases/revoke", 503, 0, "Vault is sealed") }, nil, "again", ""},
		"too many requests": {func(r *rig) { r.vault.Fail("sys/leases/revoke", 429, 0, "rate limit quota exceeded") }, nil, "again", ""},
		"a standby":         {func(r *rig) { r.vault.Fail("sys/leases/revoke", 307, 0) }, nil, "again", ""},
		"a timeout": {func(r *rig) {
			r.vault.Delay("sys/leases/revoke", 5*time.Second)
			r.set(func(s *config.Settings) { s.RequestTimeout = 300 * time.Millisecond })
		}, nil, "again", ""},
		"an answer that is nothing like Vault's": {func(r *rig) { r.vault.Answer("sys/leases/revoke", 200, 0, "<html>a proxy</html>") }, nil, "refused", ""},
		// Vault answers success for a lease that it does not know, so this is not a lease that is gone: a route that is not there is not
		// Vault, and nothing is claimed of the lease.
		"a route that is not there": {func(r *rig) { r.vault.Fail("sys/leases/revoke", 404, 0) }, nil, "unknown", ""},
		"a login that is not one":   {nil, func(r *rig) credential.Lease { return loginLease("http://vault.example.com:8200", issuerToken, "") }, "refused", ""},
	} {
		r := newRig(t, issuer.Standard)
		if _, _, err := r.issueRole("view", credentialtest.Attempt{MaxTTL: time.Hour}); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		by := r.held()
		if tc.arrange != nil {
			tc.arrange(r)
		}
		login := func() credential.Lease { return loginLease(r.vault.URL(), issuerToken, "") }
		if tc.login != nil {
			login = func() credential.Lease { return tc.login(r) }
		}
		observed, err := r.revokeAs(by, login)
		if got := revocation(observed, err); got != tc.want || slotOf(err) != tc.slot {
			t.Errorf("%s: Revoke = %+v, %v: the host sees %q and the failure names the input %q, want %q and %q", name, observed, err, got, slotOf(err), tc.want, tc.slot)
		}
		if made := r.vault.Leases(); len(made) != 1 || made[0].Revoked {
			t.Errorf("%s: a lease that was not revoked was taken for revoked: %+v", name, made)
		}
		r.assertNoTokens()
	}
}

// A revocation that Vault's engine cannot carry out (the cluster or the cloud cannot be reached) leaves the lease with Vault, and Vault
// answers it with a 400. The host holds a refusal against the issuer three times and then gives up on the lease, where an issuer that is
// unavailable is asked again for as long as the lease may be alive: so the answer is the second, however often the engine fails, and the
// same lease is revoked when it is back.
func TestARevocationThatVaultsEngineCannotCarryOutIsAskedAgainAndIsMadeWhenTheEngineCan(t *testing.T) {
	kube := newRig(t, issuer.Standard)
	if _, _, err := kube.issueRole("view", credentialtest.Attempt{MaxTTL: time.Hour}); err != nil {
		t.Fatal(err)
	}
	aws := newAWSRig(t)
	if _, _, err := aws.issueAWSRole("iam", credentialtest.Attempt{MaxTTL: time.Hour}); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		r    *rig
		text string
	}{
		"the Kubernetes engine, whose cluster cannot be reached": {kube, vaulttest.RevokeFailsKubernetes},
		"the AWS engine, whose emulator is stopped":              {aws, vaulttest.RevokeFailsAWS},
	} {
		by := tc.r.held()
		const outage = 5 // More than the three that the host holds a refusal against the issuer.
		tc.r.vault.Fail("sys/leases/revoke", 400, outage, tc.text)
		for attempt := 1; attempt <= outage; attempt++ {
			observed, err := tc.r.revoke(by)
			if got := revocation(observed, err); got != "again" {
				t.Fatalf("%s, attempt %d: Revoke = %+v, %v: the host sees %q", name, attempt, observed, err, got)
			}
			if made := tc.r.vault.Leases(); len(made) != 1 || made[0].Revoked {
				t.Fatalf("%s: a lease that Vault could not revoke was taken for revoked: %+v", name, made)
			}
		}

		observed, err := tc.r.revoke(by)

		if got := revocation(observed, err); got != "revoked" {
			t.Errorf("%s, with the engine back: Revoke = %+v, %v: the host sees %q", name, observed, err, got)
		}
		if made := tc.r.vault.Leases(); len(made) != 1 || !made[0].Revoked {
			t.Errorf("%s: the lease is not revoked: %+v", name, made)
		}
		tc.r.assertNoTokens()
	}
}

func TestARevocationWhoseLoginIsNotGivenIsToldAsTheInputThatIsRequired(t *testing.T) {
	onEachHost(t, func(t *testing.T, host ...rigOption) {
		r := newRig(t, issuer.Standard, host...)
		result, _, err := r.issueRole("view", credentialtest.Attempt{MaxTTL: time.Hour})
		if err != nil {
			t.Fatal(err)
		}
		asked := len(r.vault.Requests())

		// Through the SDK's transports, which give the issuer no input (and the issuer is asked all the same, because it declares one): the
		// issuer's own Revoke is what reads the input, so the rig does not make the revocation with the login for it.
		r.noInput.Store(true)
		_, err = r.h.Revoke(t.Context(), result)
		if got := revocation(credential.Observation{}, err); got != "not now" || slotOf(err) != issuer.InputName || !errors.Is(err, credential.ErrCredentialRequired) {
			t.Errorf("Revoke through the SDK: the host sees %q (%v), and the failure names the input %q", got, err, slotOf(err))
		}
		if calls := r.revokeCalls(); len(calls) != 1 {
			t.Errorf("the issuer was sent %d revocations", len(calls))
		} else {
			r.assertNamedAsThisHostDoes(calls[0])
		}
		// And as the issuer sees a host that gave none.
		by := r.held()
		_, err = issuer.RevokeWith(t.Context(), r.deps, by.handle, by.state, func(_ context.Context, name string) (credential.Lease, error) {
			return credential.Lease{}, &credential.FailureError{Kind: credential.ErrCredentialRequired, Slot: name}
		})
		if got := revocation(credential.Observation{}, err); got != "not now" || slotOf(err) != issuer.InputName {
			t.Errorf("the host sees %q (%v)", got, err)
		}
		if n := len(r.vault.Requests()) - asked; n != 0 {
			t.Errorf("Vault was asked %d times, and the issuer has no login", n)
		}
		if made := r.vault.Leases(); len(made) != 1 || made[0].Revoked {
			t.Errorf("the lease: %+v", made)
		}
	})
}

func TestAHandleOrAStateThatThePluginDidNotMakeIsNotRevokedByAndTheLoginIsNotEvenRead(t *testing.T) {
	r := newRig(t, issuer.Standard)
	if _, _, err := r.issueRole("view", credentialtest.Attempt{MaxTTL: time.Hour}); err != nil {
		t.Fatal(err)
	}
	made := r.vault.Leases()[0]
	read := 0
	input := func(context.Context, string) (credential.Lease, error) {
		read++
		return loginLease(r.vault.URL(), issuerToken, ""), nil
	}
	for name, by := range map[string]held{
		"a handle that is text":                      {handle: []byte(made.ID)},
		"a state that is text":                       {state: []byte(made.ID)},
		"the layout of a plugin that kept no server": {state: []byte(`{"v":1,"lease":"` + made.ID + `","ends":true}`)},
		"a state layout to come":                     {state: []byte(`{"v":3,"lease":"` + made.ID + `","server":"` + r.vault.URL() + `"}`)},
		"a state with a lease and no server":         {state: []byte(`{"v":2,"lease":"` + made.ID + `"}`)},
		"a state with a server and no lease":         {state: []byte(`{"v":2,"server":"` + r.vault.URL() + `"}`)},
		"a handle layout to come":                    {handle: []byte(`{"v":2,"lease":"` + made.ID + `","server":"` + r.vault.URL() + `"}`)},
		"a handle with a lease and no server":        {handle: []byte(`{"v":1,"lease":"` + made.ID + `"}`)},
		"a handle with a server and no lease":        {handle: []byte(`{"v":1,"server":"` + r.vault.URL() + `"}`)},
		"a state that was sent as the handle":        {handle: r.state()},
		"a handle that was sent as the state":        {state: r.handle()},
	} {
		observed, err := issuer.RevokeWith(t.Context(), r.deps, by.handle, by.state, input)
		// The host asks again after a wait, which works when the plugin that made the handle or the state is the one that is asked.
		if got := revocation(observed, err); got != "not now" {
			t.Errorf("%s: Revoke = %+v, %v: the host sees %q", name, observed, err, got)
		}
	}
	if read != 0 {
		t.Errorf("the login was read %d times for a handle or a state that is not the plugin's", read)
	}
	if n := r.vault.Count("PUT", "sys/leases/revoke"); n != 0 {
		t.Errorf("Vault was asked to revoke %d times", n)
	}
}

func TestARevokedLeaseOfARenewedKeyIsTheOneThatTheLastRenewalGave(t *testing.T) {
	onEachHost(t, func(t *testing.T, host ...rigOption) {
		for name, tc := range map[string]struct {
			rig   func(t *testing.T) *rig
			issue func(r *rig) (credentialtest.IssuerResult, credential.Lease, error)
			renew func(r *rig, result credentialtest.IssuerResult) (credentialtest.IssuerResult, credential.Lease, error)
		}{
			"a service account token": {
				func(t *testing.T) *rig { r := newRig(t, issuer.Standard, host...); r.vault.Renewable(true); return r },
				func(r *rig) (credentialtest.IssuerResult, credential.Lease, error) {
					return r.issueRole("view", credentialtest.Attempt{MaxTTL: time.Hour})
				},
				func(r *rig, result credentialtest.IssuerResult) (credentialtest.IssuerResult, credential.Lease, error) {
					return r.renew(result, credentialtest.Attempt{MaxTTL: time.Hour})
				},
			},
			"the key of an IAM user": {
				func(t *testing.T) *rig { return newAWSRig(t, host...) },
				func(r *rig) (credentialtest.IssuerResult, credential.Lease, error) {
					return r.issueAWSRole("iam", credentialtest.Attempt{MaxTTL: time.Hour})
				},
				func(r *rig, result credentialtest.IssuerResult) (credentialtest.IssuerResult, credential.Lease, error) {
					return r.renewAWS(result, credentialtest.Attempt{MaxTTL: time.Hour})
				},
			},
		} {
			r := tc.rig(t)
			result, lease, err := tc.issue(r)
			if err != nil || !lease.Renewable {
				t.Fatalf("%s: renewable %v, %v", name, lease.Renewable, err)
			}
			r.h.Advance(10 * time.Minute)
			for range 2 {
				var renewed credential.Lease
				if result, renewed, err = tc.renew(r, result); err != nil || !renewed.Renewable {
					t.Fatalf("%s: renewable %v, %v", name, renewed.Renewable, err)
				}
				if r.handles && (len(r.h.RevocationHandle(result)) == 0 || !slices.Equal(r.h.RevocationHandle(result), r.handle())) {
					t.Errorf("%s: a renewal did not state the handle again: the host holds %d bytes", name, len(r.h.RevocationHandle(result)))
				}
				r.h.Advance(10 * time.Minute)
			}
			// Each renewal gives the host the handle that revokes the lease (and the state that renews it), with the server that made it
			// kept: what the host holds after the last revokes the lease.
			if observed, err := r.h.Revoke(t.Context(), result); revocation(observed, err) != "revoked" {
				t.Errorf("%s: Revoke after the renewals = %+v, %v", name, observed, err)
			}
			if calls := r.revokeCalls(); len(calls) != 1 {
				t.Errorf("%s: the issuer was sent %d revocations", name, len(calls))
			} else {
				r.assertNamedAsThisHostDoes(calls[0])
			}
			if made := r.vault.Leases(); len(made) != 1 || !made[0].Revoked || made[0].Renewals != 2 {
				t.Errorf("%s: leases: %+v", name, made)
			}
			if got := r.revocations(); !slices.Equal(got, []string{r.vault.Leases()[0].ID}) {
				t.Errorf("%s: revoked %q", name, got)
			}
		}
	})
}
