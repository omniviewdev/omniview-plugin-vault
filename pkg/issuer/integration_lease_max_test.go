//go:build integration

package issuer_test

// What the plugin does when a lease reaches the maximum that Vault allows it, against the real stack (see integration_test.go and
// integration_aws_test.go): at the end of a lease's renewable life the host has to get a new credential, with no person involved.
//
// The host (backend/pkg/plugin/credentialhost/lease_cache.go) renews a lease that the issuer says is renewable, and issues when the issuer
// says that it is not or when a renewal failed in a way that is not final. Data loss and invalid parameters are final: they park the recipe
// at "needs attention", and nothing issues again. These tests follow those rules (hostRenews, parked) against Vault's own answers, and
// ask what the plugin answers at the maximum, and whether a new key can be had after it.
//
// The clock of the test host stands still, so each wait is real time for Vault and the same time for the clock (elapse).

import (
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/omniviewdev/plugin-sdk/pkg/credential"
	"github.com/omniviewdev/plugin-sdk/pkg/credential/credentialtest"

	"github.com/omniviewdev/omniview-plugin-vault/pkg/config"
	"github.com/omniviewdev/omniview-plugin-vault/pkg/issuer"
)

// elapse lets time pass for Vault, which keeps real time, and for the clock that the plugin tells it by.
func (r *real) elapse(d time.Duration) {
	time.Sleep(d)
	r.h.Advance(d)
}

// parked says whether the host parks the recipe at this failure for good: what it makes of the class data loss, invalid parameters and
// a person that is needed (backend/pkg/plugin/credential_issued.go, issuerFailure; lease_cache.go, failLocked).
func parked(err error) bool {
	switch seen(err) {
	case "refused for good", "refused for good: invalid answer", "sign-in required":
		return true
	}
	return false
}

// leaseMaxStandardAWS is the Standard profile in front of the AWS engine of the real stack with a lease of leaseTTL that cannot be
// renewed past leaseMax, which is put back when the test ends.
func leaseMaxStandardAWS(t *testing.T, leaseTTL, leaseMax time.Duration) (*real, awsEmulator) {
	t.Helper()
	e := realAWS(t)
	r := newReal(t, issuer.Standard)
	r.change(func(s *config.Settings) { s.AWSMounts = []string{e.mount} })
	if _, err := r.admin.Logical().Write(e.mount+"/config/lease", map[string]any{"lease": leaseTTL.String(), "lease_max": leaseMax.String()}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = r.admin.Sys().RevokePrefix(e.mount + "/creds")
		_, _ = r.admin.Logical().Write(e.mount+"/config/lease", map[string]any{"lease": "30m", "lease_max": "1h"})
	})
	if _, err := r.h.Discover(t.Context(), issuer.AWSID); err != nil {
		t.Fatal(err)
	}
	return r, e
}

func (r *real) issueIAM(e awsEmulator, cap time.Duration) (credentialtest.IssuerResult, credential.Lease) {
	r.t.Helper()
	var lease credential.Lease
	result, err := r.h.Issue(r.t.Context(), issuer.AWSID, e.mount, credentialtest.Attempt{Inputs: r.login(), MaxTTL: cap, Parameters: map[string]string{"role": "iam-demo"}, Lease: &lease})
	if err != nil {
		r.t.Fatalf("the host sees %q (%v)", seen(err), err)
	}
	r.t.Cleanup(lease.Wipe)
	return result, lease
}

func TestIntegrationStandardAWSKeyAtLeaseMaxIsReplacedByTheHostAndNeverParked(t *testing.T) {
	// The role's lease is 10 seconds and Vault lets it last 25 in all; the host will not take a lease of more than 12.
	r, e := leaseMaxStandardAWS(t, 10*time.Second, 25*time.Second)
	ctx := t.Context()
	cap := 12 * time.Second

	issued := time.Now()
	result, first := r.issueIAM(e, cap)
	if !first.Renewable {
		t.Fatal("an IAM user's key is a lease that Vault renews")
	}
	firstKey, _, _ := material(first)

	// The host renews while the lease is renewable, about half way through its life. Vault grants what is asked for (11 seconds: the cap
	// less a little) until it would pass the maximum, and then what is left, which is the end of the renewable life: that answer is the
	// capped lease, not a failure, and the plugin says that it cannot be renewed again.
	var last credential.Lease
	renewals := 0
	for {
		if renewals == 6 {
			t.Fatal("Vault renewed the lease past its maximum")
		}
		r.elapse(5 * time.Second)
		var renewed credential.Lease
		again, err := r.h.Renew(ctx, result, credentialtest.Attempt{Inputs: r.login(), MaxTTL: cap, Lease: &renewed})
		t.Cleanup(renewed.Wipe)
		if parked(err) {
			t.Fatalf("renewal %d: the host parks the recipe at %q (%v), and no new key is asked for", renewals+1, seen(err), err)
		}
		if err != nil {
			t.Fatalf("renewal %d: %v", renewals+1, err)
		}
		renewals++
		result, last = again, renewed
		if key, _, _ := material(renewed); key != firstKey {
			t.Fatal("renewing a lease does not change the key")
		}
		if !renewed.Renewable {
			break
		}
	}
	if renewals != 3 {
		t.Errorf("%d renewals before the maximum: 5, 10 and 15 seconds in, of which the last is cut by the maximum at 25", renewals)
	}
	// The expiry is the maximum that Vault set, which is what it granted: no later (the key would be taken for good when it is not), and
	// not much earlier than that.
	if at := expiryOf(t, last); at.Before(issued.Add(23*time.Second)) || at.After(issued.Add(25*time.Second)) {
		t.Errorf("the capped lease ends %v: the maximum is 25 seconds after %v", at, issued)
	}

	// The host asks for a new key while the old one is good: a different user and lease, and no person was needed.
	_, second := r.issueIAM(e, cap)
	secondKey, _, _ := material(second)
	if secondKey == firstKey || !second.Renewable {
		t.Fatalf("the new key is %q, the old %q, renewable %v", secondKey, firstKey, second.Renewable)
	}
	oldUser := e.callerARN(t, firstKey, "")
	newUser := e.callerARN(t, secondKey, "")
	if oldUser == newUser || !strings.Contains(newUser, ":user/vault-") {
		t.Errorf("the old key is %s and the new %s", oldUser, newUser)
	}

	// The old key goes with its lease: Vault ends it at the maximum, which deletes its IAM user, and nothing of the new one.
	user := oldUser[strings.LastIndex(oldUser, "/")+1:]
	eventually(t, 40*time.Second, "Vault to delete the IAM user of the lease that reached its maximum", func() bool { return !e.userExists(t, user) })
}

// Renewing a lease whose maximum is as good as reached, which a host that is late to renew does. Vault answers the last second with
// an error ("past the max TTL, cannot renew"). The plugin does not answer data loss to it: the host asks again after a wait, and as a
// renewal has failed it issues.
func TestIntegrationStandardAWSRenewalPastTheMaximumIsNotRefusedForGood(t *testing.T) {
	r, e := leaseMaxStandardAWS(t, 10*time.Second, 10*time.Second) // The lease cannot be renewed past its first life.
	result, first := r.issueIAM(e, 12*time.Second)
	firstKey, _, _ := material(first)

	r.elapse(9500 * time.Millisecond)
	_, err := r.h.Renew(t.Context(), result, credentialtest.Attempt{Inputs: r.login(), MaxTTL: 12 * time.Second})
	if status.Code(err) != codes.FailedPrecondition || parked(err) {
		t.Fatalf("the host sees %q (%v)", seen(err), err)
	}
	if !strings.Contains(r.log.text(), "past the max TTL") {
		t.Errorf("Vault did not say that the lease is past its maximum: %s", r.log.text())
	}

	// The host issues: the old lease ends at its maximum, and the new one is a new key.
	_, second := r.issueIAM(e, 12*time.Second)
	if secondKey, _, _ := material(second); secondKey == firstKey {
		t.Error("the host was given the old key again")
	}
}

// Vault's Kubernetes engine makes no lease that can be renewed (it answers "lease is not renewable"), whatever its maximum is: the token
// of a role lives for the role's life, never longer than token_max_ttl, and then the host asks for another, as it does for a lease that
// the issuer says cannot be renewed.
func TestIntegrationStandardKubernetesTokenOfARoleWithAMaximumIsReplacedByTheHostAndNeverParked(t *testing.T) {
	r := newReal(t, issuer.Standard)
	ctx := t.Context()
	// The least token life that the Kubernetes API allows is 10 minutes.
	if _, err := r.admin.Logical().Write(r.env.mount+"/roles/lease-max", map[string]any{
		"allowed_kubernetes_namespaces": []string{"default"}, "kubernetes_role_name": "view", "kubernetes_role_type": "ClusterRole",
		"token_default_ttl": "10m", "token_max_ttl": "11m",
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = r.admin.Logical().Delete(r.env.mount + "/roles/lease-max") })
	if _, err := r.h.Discover(ctx, issuer.KubernetesID); err != nil {
		t.Fatal(err)
	}

	attempt := func(lease *credential.Lease) credentialtest.Attempt {
		return credentialtest.Attempt{Inputs: r.login(), MaxTTL: time.Hour, Parameters: map[string]string{"role": "lease-max", "namespace": "default"}, Lease: lease}
	}
	var first credential.Lease
	_, err := r.h.Issue(ctx, issuer.KubernetesID, r.env.mount, attempt(&first))
	if err != nil {
		t.Fatalf("the host sees %q (%v)", seen(err), err)
	}
	t.Cleanup(first.Wipe)
	if first.Renewable {
		t.Fatal("Vault's Kubernetes leases cannot be renewed")
	}
	if life := time.Until(expiryOf(t, first)); life < 9*time.Minute || life > 11*time.Minute {
		t.Errorf("the lease lasts %v: the role's 10 minutes, never more than its maximum of 11", life)
	}

	// The host issues the next token for the recipe: a different token, from a different lease, with no person involved.
	var second credential.Lease
	if _, err = r.h.Issue(ctx, issuer.KubernetesID, r.env.mount, attempt(&second)); err != nil {
		t.Fatalf("the host sees %q (%v)", seen(err), err)
	}
	t.Cleanup(second.Wipe)
	if tokenOf(second) == tokenOf(first) {
		t.Error("the new token is the old one")
	}
	if user, code := r.whoami(tokenOf(second)); code != 201 || !strings.HasPrefix(user, "system:serviceaccount:default:v-token-") {
		t.Errorf("the cluster says %q (%d)", user, code)
	}
}
