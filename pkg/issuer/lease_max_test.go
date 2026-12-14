package issuer_test

import (
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/omniviewdev/plugin-sdk/pkg/credential"
	"github.com/omniviewdev/plugin-sdk/pkg/credential/credentialtest"

	"github.com/omniviewdev/omniview-plugin-vault/pkg/issuer"
	"github.com/omniviewdev/omniview-plugin-vault/pkg/vault/vaulttest"
)

// The lease of an engine has a maximum that renewing cannot pass (lease_max of the AWS engine, token_max_ttl of a Kubernetes role). The
// host renews a lease that the issuer says is renewable, and asks for a new one when the issuer says that it is not or when a renewal
// failed in a way that is not final (backend/pkg/plugin/credentialhost/lease_cache.go: nextKind and failLocked). Only the classes data
// loss and invalid parameters are final: they park the recipe, which then needs a person, and nothing issues again. So at the maximum
// the plugin must never answer one of those.

// renewUntilCapped renews as the host does, a little before each lease ends, until the plugin delivers a lease that cannot be renewed
// again, which it gives back with how many renewals Vault granted before.
func renewUntilCapped(t *testing.T, r *rig, result credentialtest.IssuerResult, every time.Duration) (credentialtest.IssuerResult, credential.Lease, int) {
	t.Helper()
	for renewals := range 50 {
		r.h.Advance(every)
		again, renewed, err := r.renew(result, credentialtest.Attempt{MaxTTL: time.Hour})
		if err != nil {
			t.Fatalf("renewal %d: the host sees %q (%v): a lease that Vault renews until its maximum is not failed on the way", renewals+1, seen(err), err)
		}
		if !renewed.Renewable {
			return again, renewed, renewals + 1
		}
		result = again
	}
	t.Fatal("Vault renewed the lease again and again: its maximum was not reached")
	return result, credential.Lease{}, 0
}

func TestAnAWSLeaseThatReachesLeaseMaxIsDeliveredTruthfullyAsOneThatCannotBeRenewed(t *testing.T) {
	r := newAWSRig(t)
	r.vault.AWSLeaseMax(awsMount, 3*time.Hour)
	started := r.clock.Now()
	result, lease, err := r.issueAWSRole("iam", credentialtest.Attempt{MaxTTL: time.Hour})
	if err != nil || !lease.Renewable {
		t.Fatal(lease.Renewable, err)
	}
	accessKey, secretKey, _ := material(lease)

	_, last, renewals := renewUntilCapped(t, r, result, 25*time.Minute)
	if renewals < 4 {
		t.Errorf("the lease was renewed %d times before it reached its maximum, which it does not for a lease of half an hour in three hours", renewals)
	}
	// What Vault granted is what the host is told, and not an error: the lease ends where its maximum is, with the key that it had.
	if want := started.Add(3 * time.Hour); !expiryOf(t, last).Equal(want) {
		t.Errorf("the capped lease ends %v, want the maximum, %v", expiryOf(t, last), want)
	}
	if key, secret, _ := material(last); key != accessKey || secret != secretKey {
		t.Error("the key of a lease that is capped is the key that it had")
	}

	// It still revokes: the host retires it, and Vault deletes the IAM user, when its replacement is served. What the host holds of it to
	// revoke it by is the lease and the server, and the state that renews it no longer holds the key, which a lease that cannot be renewed
	// has no use for.
	state := r.state()
	if len(state) == 0 || strings.Contains(string(state), secretKey) || strings.Contains(string(r.handle()), secretKey) {
		t.Errorf("the state of the capped lease: %q", state)
	}
	observed, err := r.revoke(r.held())
	if got := revocation(observed, err); got != "revoked" {
		t.Fatalf("Revoke = %+v, %v: the host sees %q", observed, err, got)
	}
	if leases := r.vault.Leases(); len(leases) != 1 || !leases[0].Revoked || leases[0].Renewals != renewals {
		t.Errorf("leases: %+v", leases)
	}
	r.assertNoAWSKeys()
}

func TestAKubernetesLeaseThatReachesTheRolesMaximumIsDeliveredTruthfullyAsOneThatCannotBeRenewed(t *testing.T) {
	r := newRig(t, issuer.Standard)
	r.vault.Renewable(true)
	started := r.clock.Now()
	result, lease, err := r.issueRole("edit", credentialtest.Attempt{MaxTTL: time.Hour}) // Default 30 minutes, token_max_ttl 2 hours.
	if err != nil || !lease.Renewable {
		t.Fatal(lease.Renewable, err)
	}
	token := tokenOf(lease)

	final, last, renewals := renewUntilCapped(t, r, result, 20*time.Minute)
	if renewals < 3 {
		t.Errorf("the lease was renewed %d times before it reached its maximum", renewals)
	}
	if want := started.Add(2 * time.Hour); !expiryOf(t, last).Equal(want) {
		t.Errorf("the capped lease ends %v, want the role's maximum, %v", expiryOf(t, last), want)
	}
	if tokenOf(last) != token {
		t.Error("renewing a lease does not change what it delivers")
	}
	if audience := r.h.Audience(final); len(audience) != 1 {
		t.Errorf("a capped lease names its audience too: %v", audience)
	}
	r.assertNoTokens()
}

func TestWhatVaultSaysOfALeaseAtItsMaximumIsNeverRefusedForGood(t *testing.T) {
	for _, answer := range []string{"past the max TTL, cannot renew", "lease not found", "lease is not renewable"} {
		t.Run(answer, func(t *testing.T) {
			aws := newAWSRig(t)
			result, _, err := aws.issueAWSRole("iam", credentialtest.Attempt{MaxTTL: time.Hour})
			if err != nil {
				t.Fatal(err)
			}
			aws.vault.Fail("sys/leases/renew", 400, 0, answer)
			aws.h.Advance(20 * time.Minute)
			if _, _, err = aws.renewAWS(result, credentialtest.Attempt{MaxTTL: time.Hour}); status.Code(err) != codes.FailedPrecondition || seen(err) != "unavailable" {
				t.Errorf("AWS: the host sees %q (%v): it asks again after a wait, and issues", seen(err), err)
			}

			kube := newRig(t, issuer.Standard)
			kube.vault.Renewable(true)
			result, _, err = kube.issueRole("view", credentialtest.Attempt{MaxTTL: time.Hour})
			if err != nil {
				t.Fatal(err)
			}
			kube.vault.Fail("sys/leases/renew", 400, 0, answer)
			kube.h.Advance(20 * time.Minute)
			if _, _, err = kube.renew(result, credentialtest.Attempt{MaxTTL: time.Hour}); status.Code(err) != codes.FailedPrecondition || seen(err) != "unavailable" {
				t.Errorf("Kubernetes: the host sees %q (%v): it asks again after a wait, and issues", seen(err), err)
			}
		})
	}
}

// Vault grants what is left of the lease, in whole seconds, and refuses a renewal when less than a second is left. A renewal that is
// granted the last second or two answers with a lease that the SDK refuses as having ended already (it counts from before Vault was asked,
// and the plugin cuts the expiry to a whole second), which it reports as data loss: the one class, with invalid parameters, that
// parks a recipe for good. That is what parked the recipe of the demo at the maximum of its lease, with no new key.
func TestARenewalThatCanLeaveNothingToDeliverIsNotDataLoss(t *testing.T) {
	t.Run("AWS", func(t *testing.T) {
		r := newAWSRig(t)
		r.vault.AWSLeaseMax(awsMount, 30*time.Minute) // The lease ends at its maximum.
		result, _, err := r.issueAWSRole("iam", credentialtest.Attempt{MaxTTL: time.Hour})
		if err != nil {
			t.Fatal(err)
		}

		// Vault has 1.5 seconds left to give, and grants one; the answer takes more than that to reach the plugin's caller.
		r.h.Advance(30*time.Minute - 1500*time.Millisecond)
		r.vault.Latency("sys/leases/renew", 1100*time.Millisecond, r.h.Advance)
		if _, _, err = r.renewAWS(result, credentialtest.Attempt{MaxTTL: time.Hour}); status.Code(err) != codes.FailedPrecondition || seen(err) != "unavailable" {
			t.Errorf("the host sees %q (%v)", seen(err), err)
		}
		r.assertNoAWSKeys()
	})
	t.Run("Kubernetes", func(t *testing.T) {
		r := newRig(t, issuer.Standard)
		r.vault.Renewable(true)
		r.vault.SetRole(mount, "tiny", vaulttest.Role{Type: "ClusterRole", RoleName: "view", Namespaces: []string{"default"}, DefaultTTL: 10 * time.Minute, MaxTTL: 10 * time.Minute})
		result, _, err := r.issueRole("tiny", credentialtest.Attempt{MaxTTL: time.Hour})
		if err != nil {
			t.Fatal(err)
		}
		r.h.Advance(10*time.Minute - 1500*time.Millisecond)
		r.vault.Latency("sys/leases/renew", 1100*time.Millisecond, r.h.Advance)
		if _, _, err = r.renew(result, credentialtest.Attempt{MaxTTL: time.Hour}); status.Code(err) != codes.FailedPrecondition || seen(err) != "unavailable" {
			t.Errorf("the host sees %q (%v)", seen(err), err)
		}
		r.assertNoTokens()
	})
}
