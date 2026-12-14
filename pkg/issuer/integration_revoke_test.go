//go:build integration

package issuer_test

// The revocation against the real stack (see integration_test.go and integration_aws_test.go): a real Vault, whose Kubernetes engine is
// attached to a real kind cluster and whose AWS engine is attached to LocalStack. A lease is made through the plugin and the SDK's
// transports, as the host asks for it, and ended by the plugin's Revoke with the login that the host gives it as the input (the SDK's
// test host cannot give a Revoke an input: see issuer.RevokeWith), and what is looked at is what became of what Vault made: the service
// account in the cluster, the IAM user in the emulator, the lease in Vault.

import (
	"net/http"
	"strings"
	"testing"
	"time"

	vaultapi "github.com/hashicorp/vault/api"

	"github.com/omniviewdev/plugin-sdk/pkg/credential"
	"github.com/omniviewdev/plugin-sdk/pkg/credential/credentialtest"

	"github.com/omniviewdev/omniview-plugin-vault/pkg/config"
	"github.com/omniviewdev/omniview-plugin-vault/pkg/issuer"
	"github.com/omniviewdev/omniview-plugin-vault/pkg/vault"
)

// issueView issues a token of the role view in the namespace default, and gives back the receipt that the host holds and what the host is
// given.
func (r *real) issueView() (credentialtest.IssuerResult, credential.Lease) {
	r.t.Helper()
	if _, err := r.h.Discover(r.t.Context(), issuer.KubernetesID); err != nil {
		r.t.Fatal(err)
	}
	var lease credential.Lease
	result, err := r.h.Issue(r.t.Context(), issuer.KubernetesID, r.env.mount, credentialtest.Attempt{
		Inputs: r.login(), MaxTTL: time.Hour, Parameters: map[string]string{"role": "view", "namespace": "default"}, Lease: &lease,
	})
	if err != nil {
		r.t.Fatal(err)
	}
	r.t.Cleanup(lease.Wipe)
	return result, lease
}

func TestIntegrationRevokingTheLeaseOfAServiceAccountThatVaultMadeDeletesTheAccountAndTheClusterRejectsTheToken(t *testing.T) {
	onEachRealHost(t, func(t *testing.T, host ...realHost) {
		r := newReal(t, issuer.Standard, host...)
		ctx := t.Context()
		result, lease := r.issueView()
		token := tokenOf(lease)
		account := serviceAccountOf(t, token)
		if !strings.HasPrefix(account, "v-token-") || !r.serviceAccountExists(account) {
			t.Fatalf("the token is for %q, which Vault made in the cluster: %v", account, r.serviceAccountExists(account))
		}
		if user, status := r.whoami(token); status != http.StatusCreated || user != "system:serviceaccount:default:"+account {
			t.Fatalf("the cluster says %q (%d)", user, status)
		}
		leases := leasesOf(t, r, "view")
		by := r.held()
		named := string(by.handle) + string(by.state)
		if len(leases) != 1 || !strings.Contains(named, leases[0]) || !strings.Contains(named, r.env.address) {
			t.Fatalf("the host was given what names the lease %q in Vault and the server %q: %s", leases, r.env.address, named)
		}
		if r.handles && strings.Contains(named, token) {
			t.Fatal("the handle that the host keeps holds the token")
		}

		// The host revokes the lease as it holds it: by the handle that came with it, or by the state.
		observed, err := r.h.Revoke(ctx, result)

		if got := revocation(observed, err); got != "revoked" {
			t.Fatalf("Revoke = %+v, %v: the host sees %q", observed, err, got)
		}
		if calls := r.revokeCalls(); len(calls) != 1 {
			t.Fatalf("the issuer was sent %d revocations", len(calls))
		} else {
			r.assertNamedAsThisHostDoes(calls[0])
		}
		// Vault finished before it answered: it holds no lease, and the service account that it made is gone from the cluster.
		if _, err = r.admin.Sys().LookupWithContext(ctx, leases[0]); err == nil {
			t.Error("Vault still knows the lease it revoked")
		}
		if left := leasesOf(t, r, "view"); len(left) != 0 {
			t.Errorf("Vault holds leases: %q", left)
		}
		if r.serviceAccountExists(account) {
			t.Errorf("the service account %s is still in the cluster", account)
		}
		eventually(t, 30*time.Second, "the cluster still accepts a token that Vault revoked", func() bool {
			_, status := r.whoami(token)
			return status == http.StatusUnauthorized
		})
		// What is repeated is as good as the first: Vault answers it as it answered the first.
		if observed, err = r.revoke(by); revocation(observed, err) != "revoked" {
			t.Errorf("a second Revoke = %+v, %v", observed, err)
		}
		r.noTokensInTheLog(token)
		if strings.Contains(r.log.text(), leases[0]) {
			t.Error("the log holds the ID of a lease")
		}
	})
}

func TestIntegrationRevokingTheLeaseOfAnIAMUsersKeyDeletesTheUser(t *testing.T) {
	onEachRealHost(t, func(t *testing.T, host ...realHost) {
		r, e := newRealAWS(t, host...)
		ctx := t.Context()
		if _, err := r.h.Discover(ctx, issuer.AWSID); err != nil {
			t.Fatal(err)
		}
		result, lease, err := r.issueAWS(e, "iam-demo", nil, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		accessKey, secretKey, _ := material(lease)
		arn := e.callerARN(t, accessKey, "")
		user := arn[strings.LastIndex(arn, "/")+1:]
		if !strings.Contains(arn, ":user/vault-") || !e.userExists(t, user) {
			t.Fatalf("the emulator says the key is %s, and the user exists: %v", arn, e.userExists(t, user))
		}
		leases := r.iamLeases(e)
		if len(leases) != 1 {
			t.Fatalf("Vault holds %d leases: %q", len(leases), leases)
		}

		// The key is renewed once, as the host renews it: what the host holds from then on is the renewal's, and it revokes as well.
		r.h.Advance(2 * time.Minute)
		var renewed credential.Lease
		again, err := r.h.Renew(ctx, result, credentialtest.Attempt{Inputs: r.login(), MaxTTL: time.Hour, Lease: &renewed})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(renewed.Wipe)
		by := r.held()
		named := string(by.handle) + string(by.state)
		if !strings.Contains(named, leases[0]) {
			t.Fatalf("what the host holds of the renewed lease does not name the lease %q", leases[0])
		}
		// The key is in the state that renews the lease, and never in the handle that the host keeps to revoke it by.
		if r.handles && (strings.Contains(string(by.handle), secretKey) || strings.Contains(string(by.handle), accessKey) || len(r.h.RevocationHandle(again)) == 0) {
			t.Fatalf("the handle that the host keeps holds the key, or the host holds none: %d bytes", len(r.h.RevocationHandle(again)))
		}

		observed, err := r.h.Revoke(ctx, again)

		if got := revocation(observed, err); got != "revoked" {
			t.Fatalf("Revoke = %+v, %v: the host sees %q", observed, err, got)
		}
		if calls := r.revokeCalls(); len(calls) != 1 {
			t.Fatalf("the issuer was sent %d revocations", len(calls))
		} else {
			r.assertNamedAsThisHostDoes(calls[0])
		}
		if e.userExists(t, user) {
			t.Error("the IAM user is still there after the revocation")
		}
		if after := e.callerARN(t, accessKey, ""); after == arn {
			t.Errorf("the emulator still knows the key as %s", after)
		} else {
			t.Logf("after the revocation the emulator answers %s for the key: it does not refuse a key that it does not know", after)
		}
		if _, err = r.admin.Sys().LookupWithContext(ctx, leases[0]); err == nil {
			t.Error("Vault still knows the lease")
		}
		if left := r.iamLeases(e); len(left) != 0 {
			t.Errorf("leases left in Vault: %q", left)
		}
		r.noTokensInTheLogOnly()
		if strings.Contains(r.log.text(), leases[0]) {
			t.Error("the log holds the ID of a lease")
		}
	})
}

// Vault's engine cannot always carry out a revocation. With the emulator that the AWS engine is attached to stopped, Vault answers the
// revocation with a 400, as it does for a request that is invalid, and keeps the lease. The host has to be told that the issuer is
// unavailable, which it answers by asking again for as long as the lease may live, and not that the request is refused, which it holds
// against the issuer three times and then gives up on the lease. When the emulator is back, the same lease is revoked.
func TestIntegrationARevocationThatVaultCannotCarryOutWhileTheEmulatorIsStoppedIsAskedAgainAndMadeWhenItIsBack(t *testing.T) {
	r, e := newRealAWS(t)
	container := e.container(t)
	ctx := t.Context()
	if _, err := r.h.Discover(ctx, issuer.AWSID); err != nil {
		t.Fatal(err)
	}
	_, lease, err := r.issueAWS(e, "iam-demo", nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	accessKey, _, _ := material(lease)
	arn := e.callerARN(t, accessKey, "")
	user := arn[strings.LastIndex(arn, "/")+1:]
	leases := r.iamLeases(e)
	if len(leases) != 1 || !e.userExists(t, user) {
		t.Fatalf("Vault holds the leases %q, and the user %s is in the emulator: %v", leases, user, e.userExists(t, user))
	}
	by := r.held()
	// Should the test fail before the lease is revoked, the user that it made is gone from the emulator and Vault could never revoke the
	// lease: it is forgotten, so that no later test finds it.
	t.Cleanup(func() { _ = r.admin.Sys().RevokeForce(leases[0]) })

	e.stop(t, container)

	for attempt := 1; attempt <= 4; attempt++ { // The host asks again, and more often than it holds a refusal against an issuer.
		observed, err := r.revoke(by)
		if got := revocation(observed, err); got != "again" {
			t.Fatalf("attempt %d, with the emulator stopped: Revoke = %+v, %v: the host sees %q", attempt, observed, err, got)
		}
	}
	if _, err = r.admin.Sys().LookupWithContext(ctx, leases[0]); err != nil {
		t.Errorf("Vault does not hold the lease that it could not revoke: %v", err)
	}

	e.start(t, container)
	e.remake(t, user)
	deadline := time.Now().Add(30 * time.Second) // Vault's engine may take a connection that the stop broke for the first one that it makes.
	for {
		observed, err := r.revoke(by)
		got := revocation(observed, err)
		if got == "revoked" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the emulator is back, and Revoke = %+v, %v: the host sees %q", observed, err, got)
		}
		time.Sleep(time.Second)
	}

	if e.userExists(t, user) {
		t.Error("the IAM user is still there after the revocation")
	}
	if _, err = r.admin.Sys().LookupWithContext(ctx, leases[0]); err == nil {
		t.Error("Vault still knows the lease")
	}
	if left := r.iamLeases(e); len(left) != 0 {
		t.Errorf("leases left in Vault: %q", left)
	}
	r.noTokensInTheLogOnly()
	if strings.Contains(r.log.text(), leases[0]) {
		t.Error("the log holds the ID of a lease")
	}
}

// The same for the Kubernetes engine, when Vault cannot reach the cluster: the address that the engine has for it is made one that nothing
// listens at, and put back. Vault cannot delete the service account that it made, answers the revocation with a 400, and keeps the lease.
func TestIntegrationARevocationThatVaultCannotCarryOutWhileTheClusterIsOutOfReachIsAskedAgainAndMadeWhenItIsBack(t *testing.T) {
	r := newReal(t, issuer.Standard)
	ctx := t.Context()
	_, lease := r.issueView()
	token := tokenOf(lease)
	account := serviceAccountOf(t, token)
	leases := leasesOf(t, r, "view")
	by := r.held()
	if len(leases) != 1 || !r.serviceAccountExists(account) {
		t.Fatalf("Vault holds the leases %q, and the service account %s is in the cluster: %v", leases, account, r.serviceAccountExists(account))
	}

	engine, err := r.admin.Logical().ReadWithContext(ctx, r.env.mount+"/config")
	if err != nil || engine == nil {
		t.Fatalf("the configuration of the engine: %v", err)
	}
	host, _ := engine.Data["kubernetes_host"].(string)
	if host == "" {
		t.Fatal("the engine has no address for its cluster")
	}
	point := func(host string) error {
		_, err := r.admin.Logical().Write(r.env.mount+"/config", map[string]any{"kubernetes_host": host})
		return err
	}
	t.Cleanup(func() {
		if err := point(host); err != nil {
			t.Errorf("the address of the cluster was not put back in the engine: %v", err)
		}
	})
	if err = point("https://127.0.0.1:1"); err != nil {
		t.Fatal(err)
	}

	for attempt := 1; attempt <= 4; attempt++ { // The host asks again, and more often than it holds a refusal against an issuer.
		observed, err := r.revoke(by)
		if got := revocation(observed, err); got != "again" {
			t.Fatalf("attempt %d, with the cluster out of reach: Revoke = %+v, %v: the host sees %q", attempt, observed, err, got)
		}
	}
	if _, err = r.admin.Sys().LookupWithContext(ctx, leases[0]); err != nil {
		t.Errorf("Vault does not hold the lease that it could not revoke: %v", err)
	}
	if !r.serviceAccountExists(account) {
		t.Error("the service account is gone from the cluster, though Vault could not reach it")
	}

	if err = point(host); err != nil {
		t.Fatal(err)
	}
	observed, err := r.revoke(by)

	if got := revocation(observed, err); got != "revoked" {
		t.Fatalf("the cluster is back, and Revoke = %+v, %v: the host sees %q", observed, err, got)
	}
	if _, err = r.admin.Sys().LookupWithContext(ctx, leases[0]); err == nil {
		t.Error("Vault still knows the lease")
	}
	if r.serviceAccountExists(account) {
		t.Errorf("the service account %s is still in the cluster", account)
	}
	eventually(t, 30*time.Second, "the cluster still accepts a token that Vault revoked", func() bool {
		_, status := r.whoami(token)
		return status == http.StatusUnauthorized
	})
	r.noTokensInTheLog(token)
	if strings.Contains(r.log.text(), leases[0]) {
		t.Error("the log holds the ID of a lease")
	}
}

// What revoking the lease does not end is stated unrevocable, with no handle and no state to revoke it by, and what the issuer is asked of it
// all the same (by a host that has no handle to say that it is unrevocable) is answered as the truth: that it cannot tell. The credential
// goes on working, as it would whatever was done to its lease.
func TestIntegrationACredentialThatRevokingItsLeaseDoesNotEndIsStatedUnrevocableAndIsNotClaimedAsRevoked(t *testing.T) {
	// check is what the host sees of a lease that is stated unrevocable, on the host of the rig.
	check := func(t *testing.T, r *real, result credentialtest.IssuerResult) {
		t.Helper()
		if given := r.latest(); len(given.state) != 0 || len(given.handle) != 0 || !given.unrevocable {
			t.Fatalf("the host was given %d bytes of state and %d of handle, unrevocable %v", len(given.state), len(given.handle), given.unrevocable)
		}
		if r.h.Unrevocable(result) != r.handles || len(r.h.RevocationHandle(result)) != 0 {
			t.Fatalf("the host was told that the lease is unrevocable: %v, and holds a handle of %d bytes", r.h.Unrevocable(result), len(r.h.RevocationHandle(result)))
		}
		for name, revoke := range map[string]func() (credential.Observation, error){
			"as a host asks it that has nothing to name the lease by": func() (credential.Observation, error) { return r.revoke(held{}) },
			"through the SDK": func() (credential.Observation, error) { return r.h.Revoke(r.t.Context(), result) },
		} {
			if observed, err := revoke(); revocation(observed, err) != "unknown" {
				t.Errorf("%s: Revoke = %+v, %v", name, observed, err)
			}
		}
		// A host that negotiated the handle settles the lease without calling the issuer.
		if calls := r.revokeCalls(); (r.handles && len(calls) != 0) || (!r.handles && len(calls) != 1) {
			t.Errorf("the issuer was sent %d revocations", len(calls))
		}
	}

	onEachRealHost(t, func(t *testing.T, host ...realHost) {
		t.Run("the token of a service account that existed", func(t *testing.T) {
			r := newReal(t, issuer.Standard, host...)
			ctx := t.Context()
			if _, err := r.h.Discover(ctx, issuer.KubernetesID); err != nil {
				t.Fatal(err)
			}
			var lease credential.Lease
			result, err := r.h.Issue(ctx, issuer.KubernetesID, r.env.mount, credentialtest.Attempt{
				Inputs: r.login(), MaxTTL: time.Hour, Parameters: map[string]string{"role": "existing"}, Lease: &lease,
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(lease.Wipe)
			token := tokenOf(lease)
			if user, status := r.whoami(token); status != http.StatusCreated || user != "system:serviceaccount:default:ci" {
				t.Fatalf("the cluster says %q (%d)", user, status)
			}
			leases := leasesOf(t, r, "existing")
			if len(leases) != 1 {
				t.Fatalf("Vault holds %d leases for the role: %q", len(leases), leases)
			}

			check(t, r, result)

			// Vault was asked nothing: it holds the lease still, and the account is there.
			if _, err = r.admin.Sys().LookupWithContext(ctx, leases[0]); err != nil {
				t.Errorf("Vault does not hold the lease that nothing asked it to revoke: %v", err)
			}
			if !r.serviceAccountExists("ci") {
				t.Error("the service account that existed is gone")
			}
			if _, status := r.whoami(token); status != http.StatusCreated {
				t.Errorf("the token stopped working: %d", status)
			}
		})

		t.Run("STS credentials", func(t *testing.T) {
			r, e := newRealAWS(t, host...)
			ctx := t.Context()
			if _, err := r.h.Discover(ctx, issuer.AWSID); err != nil {
				t.Fatal(err)
			}
			result, lease, err := r.issueAWS(e, "assume-demo", map[string]string{"role_session_name": "omniview-revoke"}, time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			accessKey, _, session := material(lease)

			check(t, r, result)

			if arn := e.callerARN(t, accessKey, session); !strings.Contains(arn, ":assumed-role/") {
				t.Errorf("the credentials stopped working: %s", arn)
			}
		})
	})
}

// A login that reaches the same Vault by another address is for another server as far as the lease is concerned: Vault answers success
// to the revocation of a lease that it does not know in the namespace of the request, and would not say the difference, so the plugin does not
// ask. (The address is the loopback name of the same server, which the certificate of the development Vault names and which a person
// can put in a login: a login that works, and that is refused all the same.)
func TestIntegrationALoginForAnotherAddressIsNotUsedToRevokeALeaseAndTheLeaseIsLeftAlone(t *testing.T) {
	r := newReal(t, issuer.Standard)
	ctx := t.Context()
	_, lease := r.issueView()
	token := tokenOf(lease)
	account := serviceAccountOf(t, token)
	by := r.held()
	leases := leasesOf(t, r, "view")
	if len(leases) != 1 {
		t.Fatalf("Vault holds %d leases: %q", len(leases), leases)
	}

	other := strings.Replace(r.env.address, "127.0.0.1", "localhost", 1)
	if other == r.env.address {
		t.Fatalf("the address of Vault, %s, is not a loopback address that has a name", r.env.address)
	}
	// The login works at that address: Vault accepts its token there.
	aliased, err := vault.New(vault.Config{Address: other, CACert: r.env.caCert}, strings.TrimSpace(readFile(t, r.env.tokenFile)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = aliased.TokenLife(ctx); err != nil {
		t.Fatalf("the login does not work at %s: %v", other, err)
	}

	observed, err := r.revokeAs(by, func() credential.Lease { return r.loginAt(other) })

	if got := revocation(observed, err); got != "sign-in" || slotOf(err) != issuer.InputName {
		t.Fatalf("Revoke = %+v, %v: the host sees %q, and the failure names the input %q", observed, err, got, slotOf(err))
	}
	if _, err = r.admin.Sys().LookupWithContext(ctx, leases[0]); err != nil {
		t.Errorf("the lease is not in Vault any more: %v", err)
	}
	if !r.serviceAccountExists(account) {
		t.Error("the service account is gone")
	}
	if _, status := r.whoami(token); status != http.StatusCreated {
		t.Errorf("the cluster stopped accepting the token: %d", status)
	}

	// With the login that is for the server that made the lease, the same lease is revoked by what the host holds.
	if observed, err = r.revoke(by); revocation(observed, err) != "revoked" {
		t.Fatalf("Revoke = %+v, %v", observed, err)
	}
	if r.serviceAccountExists(account) {
		t.Error("the service account is still in the cluster")
	}
}

func TestIntegrationALeaseThatVaultEndedItselfIsRevoked(t *testing.T) {
	t.Run("a service account that an administrator revoked", func(t *testing.T) {
		r := newReal(t, issuer.Standard)
		ctx := t.Context()
		_, lease := r.issueView()
		account := serviceAccountOf(t, tokenOf(lease))
		by := r.held()
		leases := leasesOf(t, r, "view")
		if len(leases) != 1 {
			t.Fatalf("Vault holds %d leases: %q", len(leases), leases)
		}
		if _, err := r.admin.Logical().WriteWithContext(ctx, "sys/leases/revoke", map[string]any{"lease_id": leases[0], "sync": true}); err != nil {
			t.Fatal(err)
		}
		if r.serviceAccountExists(account) {
			t.Fatal("the administrator's revocation left the service account")
		}

		// Vault holds no such lease now, and answers success to the revocation of it: the lease is revoked, and nothing is left to end.
		observed, err := r.revoke(by)
		if got := revocation(observed, err); got != "revoked" {
			t.Errorf("Revoke = %+v, %v: the host sees %q", observed, err, got)
		}
	})

	t.Run("a key that Vault expired", func(t *testing.T) {
		// The lease of the engine is 10 seconds, and Vault ends it of itself, which deletes the IAM user.
		r, e := leaseMaxStandardAWS(t, 10*time.Second, 10*time.Second)
		ctx := t.Context()
		_, lease := r.issueIAM(e, 12*time.Second)
		accessKey, _, _ := material(lease)
		arn := e.callerARN(t, accessKey, "")
		user := arn[strings.LastIndex(arn, "/")+1:]
		by := r.held()
		leases := r.iamLeases(e)
		if len(leases) != 1 || !strings.Contains(string(by.handle)+string(by.state), leases[0]) {
			t.Fatalf("Vault holds %d leases: %q", len(leases), leases)
		}

		eventually(t, 60*time.Second, "Vault to delete the IAM user of the lease that expired", func() bool { return !e.userExists(t, user) })
		eventually(t, 30*time.Second, "Vault to forget the lease that expired", func() bool {
			_, err := r.admin.Sys().LookupWithContext(ctx, leases[0])
			return err != nil
		})

		observed, err := r.revoke(by)
		if got := revocation(observed, err); got != "revoked" {
			t.Errorf("Revoke = %+v, %v: the host sees %q", observed, err, got)
		}
	})
}

// A login that Vault does not accept, or that may not revoke, is the failure of the input, as it is when the lease is made, and nothing of the
// lease is ended.
func TestIntegrationALoginThatVaultRefusesIsTheFailureOfTheInputAndTheLeaseIsLeftAlone(t *testing.T) {
	r := newReal(t, issuer.Standard)
	ctx := t.Context()
	_, lease := r.issueView()
	account := serviceAccountOf(t, tokenOf(lease))
	by := r.held()
	leases := leasesOf(t, r, "view")
	if len(leases) != 1 {
		t.Fatalf("Vault holds %d leases: %q", len(leases), leases)
	}
	// A token that may make credentials and look itself up, and may not revoke.
	r.madePolicy("omniview-test-cannot-revoke", `
path "auth/token/lookup-self" { capabilities = ["read"] }
path "`+r.env.mount+`/creds/*" { capabilities = ["create", "update"] }
`)
	cannot := r.madeToken(vaultapi.TokenCreateRequest{Policies: []string{"omniview-test-cannot-revoke"}, NoDefaultPolicy: true, TTL: "30m"})

	for name, tc := range map[string]struct {
		token string
		want  string
	}{
		"a token whose policy does not allow revoking": {cannot, "access"},
		"a token that Vault never made":                {"hvs.a-token-of-no-vault", "sign-in"},
		"the token of the denied login":                {strings.TrimSpace(readFile(t, r.env.deniedFile)), "access"},
	} {
		observed, err := r.revokeAs(by, func() credential.Lease { return loginLease(r.env.address, tc.token, "") })
		if got := revocation(observed, err); got != tc.want || slotOf(err) != issuer.InputName {
			t.Errorf("%s: Revoke = %+v, %v: the host sees %q and the failure names the input %q, want %q", name, observed, err, got, slotOf(err), tc.want)
		}
	}
	if _, err := r.admin.Sys().LookupWithContext(ctx, leases[0]); err != nil {
		t.Errorf("the lease is not in Vault any more: %v", err)
	}
	if !r.serviceAccountExists(account) {
		t.Error("the service account is gone")
	}
	if got := r.log.text(); strings.Contains(got, cannot) || strings.Contains(got, leases[0]) {
		t.Error("the log holds a token or the ID of a lease")
	}
	r.noTokensInTheLogOnly()
}

// A settings of the plugin that name another Vault are not what a revocation signs in with.
func TestIntegrationARevocationIsSignedInWithTheLoginAndNotWithTheSettings(t *testing.T) {
	r := newReal(t, issuer.Standard)
	_, lease := r.issueView()
	account := serviceAccountOf(t, tokenOf(lease))
	by := r.held()
	r.change(func(s *config.Settings) { s.Address, s.TokenFile = "https://127.0.0.1:1", "/nonexistent/token" })

	if observed, err := r.revoke(by); revocation(observed, err) != "revoked" {
		t.Fatalf("Revoke = %+v, %v", observed, err)
	}
	if r.serviceAccountExists(account) {
		t.Error("the service account is still in the cluster")
	}
}
