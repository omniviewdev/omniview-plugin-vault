package issuer_test

import (
	"fmt"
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

const (
	awsMount    = "aws"
	awsDeployer = "arn:aws:iam::123456789012:role/deploy"
	awsAuditor  = "arn:aws:iam::123456789012:role/audit"
)

// newAWSRig is the standard profile in front of a fake Vault whose AWS engine has a role of each credential type: an IAM user (whose
// leases last half an hour), two that assume a role, and one that federates a user. It is mounted on the host that the options choose
// (by default the one that negotiated the revocation handle).
func newAWSRig(t *testing.T, host ...rigOption) *rig {
	t.Helper()
	r := newRig(t, issuer.Standard, host...)
	r.vault.MountAWS(awsMount, 30*time.Minute)
	r.vault.SetAWSRole(awsMount, "iam", vaulttest.AWSRole{CredentialType: "iam_user"})
	r.vault.SetAWSRole(awsMount, "deploy", vaulttest.AWSRole{CredentialType: "assumed_role", RoleARNs: []string{awsDeployer}, DefaultSTSTTL: time.Hour, MaxSTSTTL: 2 * time.Hour})
	r.vault.SetAWSRole(awsMount, "either", vaulttest.AWSRole{CredentialType: "assumed_role", RoleARNs: []string{awsDeployer, awsAuditor}})
	r.vault.SetAWSRole(awsMount, "federate", vaulttest.AWSRole{CredentialType: "federation_token", DefaultSTSTTL: time.Hour})
	r.set(func(s *config.Settings) { s.AWSMounts = []string{awsMount} })
	return r
}

func (r *rig) discoverAWS() ([]credential.Candidate, error) {
	r.t.Helper()
	return r.h.Discover(r.t.Context(), issuer.AWSID)
}

// issueAWS discovers and issues the key, and gives back the lease that the consumer would be given.
func (r *rig) issueAWS(key string, attempt credentialtest.Attempt) (credentialtest.IssuerResult, credential.Lease, error) {
	r.t.Helper()
	if _, err := r.discoverAWS(); err != nil {
		r.t.Fatalf("discovery: %v", err)
	}
	var lease credential.Lease
	attempt.Lease = &lease
	result, err := r.h.Issue(r.t.Context(), issuer.AWSID, key, r.signedIn(attempt))
	r.t.Cleanup(lease.Wipe)
	return result, lease, err
}

// issueAWSRole issues the credentials of a role of the engine, which the parameter of that name carries.
func (r *rig) issueAWSRole(role string, attempt credentialtest.Attempt) (credentialtest.IssuerResult, credential.Lease, error) {
	r.t.Helper()
	parameters := map[string]string{"role": role}
	for name, value := range attempt.Parameters {
		parameters[name] = value
	}
	attempt.Parameters = parameters
	return r.issueAWS(awsMount, attempt)
}

// renewAWS renews a lease of the AWS issuer through the SDK's transports, with the login that the host gives a renewal as it gives an issue.
func (r *rig) renewAWS(result credentialtest.IssuerResult, attempt credentialtest.Attempt) (credentialtest.IssuerResult, credential.Lease, error) {
	r.t.Helper()
	return r.renew(result, attempt)
}

// assertNoAWSKeys fails if the log holds what Vault made, or the token that the plugin signs in with, or the ID of a lease.
func (r *rig) assertNoAWSKeys() {
	r.t.Helper()
	logged := r.log.text()
	if strings.Contains(logged, issuerToken) {
		r.t.Error("the log holds the token that the plugin signs in to Vault with")
	}
	for _, made := range r.vault.AWSIssued() {
		for _, secret := range []string{made.AccessKey, made.SecretKey, made.SessionToken} {
			if secret != "" && strings.Contains(logged, secret) {
				r.t.Error("the log holds a credential that Vault made")
			}
		}
	}
	for _, lease := range r.vault.Leases() {
		if strings.Contains(logged, lease.ID) {
			r.t.Error("the log holds the ID of a lease")
		}
	}
}

// awsRequests counts the requests of the engine's paths that make credentials.
func awsRequests(r *rig, kind string) int {
	n := 0
	for _, request := range r.vault.Requests() {
		if strings.HasPrefix(request.Path, awsMount+"/"+kind+"/") {
			n++
		}
	}
	return n
}

func material(lease credential.Lease) (accessKey, secretKey, session string) {
	return string(lease.Material["access_key_id"]), string(lease.Material["secret_access_key"]), string(lease.Material["session_token"])
}

func TestOnlyTheStandardProfileDeclaresAWSAndItRevokes(t *testing.T) {
	basic := issuer.All(issuer.Deps{}, issuer.Basic)
	if len(basic) != 1 || basic[0].ID != issuer.KubernetesID {
		t.Errorf("a host that does not take the AWS type refuses a plugin that declares it, so the basic profile does not: %d issuers", len(basic))
	}
	standard := issuer.All(issuer.Deps{}, issuer.Standard)
	if len(standard) != 2 {
		t.Fatalf("the standard profile declares %d issuers", len(standard))
	}
	aws := standard[1]
	var names []string
	for _, p := range aws.Parameters {
		names = append(names, p.Name)
		if p.Secret || p.Multiline {
			t.Errorf("parameter %s is neither secret nor multiline", p.Name)
		}
	}
	if aws.ID != "aws" || aws.Produces != credential.TypeAWSCredentials || aws.Revocation != credential.Explicit ||
		aws.Discover == nil || aws.Issue == nil || aws.Renew == nil || aws.Revoke == nil || aws.Observe != nil || !slices.Equal(names, []string{"role", "role_arn", "role_session_name"}) {
		t.Errorf("the AWS issuer: %+v", aws)
	}
}

func TestAWSOffersNothingWhenNoMountIsConfiguredAndAsksVaultNothing(t *testing.T) {
	none := newRig(t, issuer.Standard)
	candidates, err := none.discoverAWS()
	if err != nil || len(candidates) != 0 {
		t.Errorf("without a mount: %q, %v", keys(candidates), err)
	}
	if n := len(none.vault.Requests()); n != 0 {
		t.Errorf("Vault was asked %d times", n)
	}
}

func TestSTSCredentialsAreAskedForWithinTheCapAndAreStatedUnrevocable(t *testing.T) {
	onEachHost(t, func(t *testing.T, host ...rigOption) {
		r := newAWSRig(t, host...)
		result, lease, err := r.issueAWSRole("deploy", credentialtest.Attempt{MaxTTL: time.Hour})
		if err != nil {
			t.Fatal(err)
		}
		made := r.vault.AWSIssued()
		if len(made) != 1 {
			t.Fatalf("Vault made %d credentials", len(made))
		}
		accessKey, secretKey, session := material(lease)
		if accessKey != made[0].AccessKey || secretKey != made[0].SecretKey || session != made[0].SessionToken || session == "" {
			t.Error("the lease does not hold what Vault made")
		}
		if want := r.clock.Now().Add(3599 * time.Second); !expiryOf(t, lease).Equal(want) {
			t.Errorf("expires %v, want %v: the role's hour, within a cap of an hour", expiryOf(t, lease), want)
		}
		if lease.Renewable {
			t.Error("STS credentials cannot be renewed")
		}
		if ttl := fmt.Sprint(r.vault.Requests()[len(r.vault.Requests())-1].Body["ttl"]); ttl != "3599" {
			t.Errorf("the life asked for is %v", ttl)
		}

		// Vault leases them, but revoking the lease would not end them (AWS does): the issuer states them unrevocable, with no handle and no
		// state to revoke them by, and a host that negotiated the handle says that the revocation is unknown without calling the issuer.
		// A host that did not is given neither the handle nor the statement, and no state; were it to ask the issuer all the same, the issuer
		// says that it cannot tell, and does not ask Vault.
		if given := r.latest(); len(given.state) != 0 || len(given.handle) != 0 || !given.unrevocable {
			t.Errorf("STS credentials were given a state of %d bytes or a handle of %d bytes, or were not stated unrevocable (%v)", len(given.state), len(given.handle), given.unrevocable)
		}
		if r.h.Unrevocable(result) != r.handles || len(r.h.RevocationHandle(result)) != 0 {
			t.Errorf("the host was told that the lease is unrevocable: %v, and was given a handle of %d bytes", r.h.Unrevocable(result), len(r.h.RevocationHandle(result)))
		}
		observed, err := r.h.Revoke(t.Context(), result)
		if got := revocation(observed, err); got != "unknown" {
			t.Fatalf("Revoke = %+v, %v: the host sees %q", observed, err, got)
		}
		calls := r.revokeCalls()
		switch {
		case r.handles && len(calls) != 0:
			t.Errorf("the issuer was called %d times for a lease that is unrevocable, which a host that negotiated the handle settles without a call", len(calls))
		case !r.handles && (len(calls) != 1 || len(calls[0].handle) != 0 || len(calls[0].state) != 0):
			t.Errorf("a host built before the handle has nothing to name the lease by, and asks all the same: %d calls %+v", len(calls), calls)
		}
		if n := r.vault.Count("PUT", "sys/leases/revoke"); n != 0 {
			t.Errorf("Vault was asked to revoke %d times", n)
		}
		r.assertNoAWSKeys()
	})
}

func TestAnIAMUsersKeyIsLeasedRenewedAndRevoked(t *testing.T) {
	onEachHost(t, func(t *testing.T, host ...rigOption) {
		r := newAWSRig(t, host...)
		result, lease, err := r.issueAWSRole("iam", credentialtest.Attempt{MaxTTL: time.Hour})
		if err != nil || !lease.Renewable {
			t.Fatal(lease.Renewable, err)
		}
		made := r.vault.AWSIssued()
		accessKey, secretKey, session := material(lease)
		if len(made) != 1 || accessKey != made[0].AccessKey || secretKey != made[0].SecretKey || session != "" {
			t.Fatalf("the lease holds %q and a session token %q; Vault made %+v: an IAM user's key has no session token", accessKey, session, made)
		}
		if want := r.clock.Now().Add(30 * time.Minute); !expiryOf(t, lease).Equal(want) {
			t.Errorf("expires %v, want %v: the engine's lease", expiryOf(t, lease), want)
		}
		if body := r.vault.Requests()[len(r.vault.Requests())-1].Body; len(body) != 0 {
			t.Errorf("nothing is asked of an IAM user's key but the role: %v", body)
		}
		// The host holds a handle to revoke it by if it negotiated the handle, and none if it did not; the lease is not unrevocable.
		if r.h.Unrevocable(result) || (r.handles && len(r.h.RevocationHandle(result)) == 0) || (!r.handles && len(r.h.RevocationHandle(result)) != 0) {
			t.Errorf("the host holds a handle of %d bytes and was told that the lease is unrevocable: %v", len(r.h.RevocationHandle(result)), r.h.Unrevocable(result))
		}

		r.h.Advance(10 * time.Minute)
		again, renewed, err := r.renewAWS(result, credentialtest.Attempt{MaxTTL: time.Hour})
		if err != nil || again.Revision <= result.Revision {
			t.Fatalf("a renewal: %+v, %v", again, err)
		}
		if renewedKey, renewedSecret, _ := material(renewed); renewedKey != accessKey || renewedSecret != secretKey {
			t.Error("renewing a lease does not change the key")
		}
		if want := r.clock.Now().Add(3599 * time.Second); !expiryOf(t, renewed).Equal(want) {
			t.Errorf("renewed to %v, want %v", expiryOf(t, renewed), want)
		}
		// A renewal states how the lease is revoked again, and what it states replaces the earlier statement.
		if r.handles && (len(r.h.RevocationHandle(again)) == 0 || !slices.Equal(r.h.RevocationHandle(again), r.handle()) || r.h.Unrevocable(again)) {
			t.Errorf("the host holds a handle of %d bytes after the renewal, which is not the one that the issuer gave", len(r.h.RevocationHandle(again)))
		}

		// The host revokes the renewed lease as it holds it: by the handle that came with the renewal, or by the state that came with it.
		// Vault deletes the IAM user.
		observed, err := r.h.Revoke(t.Context(), again)
		if got := revocation(observed, err); got != "revoked" {
			t.Fatalf("Revoke = %+v, %v: the host sees %q", observed, err, got)
		}
		if calls := r.revokeCalls(); len(calls) != 1 {
			t.Fatalf("the issuer was sent %d revocations", len(calls))
		} else {
			r.assertNamedAsThisHostDoes(calls[0])
		}
		if leases := r.vault.Leases(); len(leases) != 1 || !leases[0].Revoked || leases[0].Renewals != 1 {
			t.Errorf("leases: %+v", leases)
		}
		r.assertNoAWSKeys()
	})
}

func TestAnEngineLeaseThatOutlastsTheCapIsRefusedAndRevokedNotLeftToExpire(t *testing.T) {
	r := newAWSRig(t)
	_, _, err := r.issueAWSRole("iam", credentialtest.Attempt{MaxTTL: 10 * time.Minute})
	if got := seen(err); got != "refused for good" {
		t.Fatalf("the host sees %q (%v): the engine's lease is 30 minutes and the cap is 10", got, err)
	}
	if leases := r.vault.Leases(); len(leases) != 1 || !leases[0].Revoked {
		t.Errorf("the lease was not revoked: %+v", leases)
	}
	r.assertNoAWSKeys()
}

func TestACapSTSCannotMeetIsRefusedBeforeVaultIsAsked(t *testing.T) {
	r := newAWSRig(t)
	if _, _, err := r.issueAWSRole("deploy", credentialtest.Attempt{MaxTTL: 14 * time.Minute}); seen(err) != "refused for good" {
		t.Errorf("a cap under fifteen minutes: the host sees %q (%v)", seen(err), err)
	}
	if n := awsRequests(r, "sts"); n != 0 {
		t.Errorf("Vault was asked %d times", n)
	}
}

func TestTheParametersOfAWSAreValuesOfTheirKindAndApplyToSTS(t *testing.T) {
	r := newAWSRig(t)
	// A role that allows two roles to be assumed needs to be told which; Vault refuses a request that does not, and the one that
	// names a role that it does not allow.
	if _, _, err := r.issueAWSRole("either", credentialtest.Attempt{MaxTTL: time.Hour}); seen(err) != "refused for good" {
		t.Errorf("no role to assume: the host sees %q (%v)", seen(err), err)
	}
	_, lease, err := r.issueAWSRole("either", credentialtest.Attempt{MaxTTL: time.Hour, Parameters: map[string]string{"role_arn": awsAuditor, "role_session_name": "ci-run_1"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, session := material(lease); session == "" {
		t.Error("no session token")
	}
	body := r.vault.Requests()[len(r.vault.Requests())-1].Body
	if body["role_arn"] != awsAuditor || body["role_session_name"] != "ci-run_1" {
		t.Errorf("the request: %v", body)
	}
	if made := r.vault.AWSIssued(); !strings.HasSuffix(made[len(made)-1].ARN, ":assumed-role/audit/ci-run_1") {
		t.Errorf("the identity of the credentials: %s", made[len(made)-1].ARN)
	}

	before := awsRequests(r, "sts") + awsRequests(r, "creds")
	for name, refused := range map[string]struct {
		role       string
		parameters map[string]string
	}{
		"a role that is not an ARN":             {"either", map[string]string{"role_arn": "deploy"}},
		"a session name with a space":           {"either", map[string]string{"role_session_name": "has space"}},
		"a session name of one character":       {"either", map[string]string{"role_session_name": "x"}},
		"a session name beyond 64 bytes":        {"either", map[string]string{"role_session_name": strings.Repeat("a", 65)}},
		"a role that Vault does not allow":      {"either", map[string]string{"role_arn": "arn:aws:iam::123456789012:role/other"}},
		"a life, which no parameter of it sets": {"iam", map[string]string{"ttl": "20m"}},
		"a role to assume asked of an IAM user": {"iam", map[string]string{"role_arn": awsDeployer}},
	} {
		if _, _, err = r.issueAWSRole(refused.role, credentialtest.Attempt{MaxTTL: time.Hour, Parameters: refused.parameters}); seen(err) != "refused for good" {
			t.Errorf("%s: the host sees %q (%v)", name, seen(err), err)
		}
	}
	// Of those, only a role that Vault does not allow got as far as Vault.
	if after := awsRequests(r, "sts") + awsRequests(r, "creds"); after != before+1 {
		t.Errorf("Vault was asked %d times, want 1", after-before)
	}
}

func TestAWSFailuresReachTheHostAsTheClassOfTheirCause(t *testing.T) {
	for name, tc := range map[string]struct {
		arrange func(r *rig)
		want    string
	}{
		"AWS failing (Vault cannot reach it)": {func(r *rig) { r.vault.Fail("aws/sts", 500, 0, "failed to get a session") }, "unavailable"},
		"a sealed vault":                      {func(r *rig) { r.vault.Fail("aws/sts", 503, 0, "Vault is sealed") }, "unavailable"},
		"a role that was deleted":             {func(r *rig) { r.vault.DeleteAWSRole(awsMount, "deploy") }, "not configured"},
		"an answer with no secret key": {func(r *rig) {
			r.vault.Answer("aws/sts", 200, 1, `{"lease_id":"","lease_duration":3600,"data":{"access_key":"ASIAX","security_token":"token"}}`)
		}, "refused for good: invalid answer"},
		"STS credentials with no session token": {func(r *rig) {
			r.vault.Answer("aws/sts", 200, 1, `{"lease_id":"","lease_duration":3600,"data":{"access_key":"ASIAX","secret_key":"secret"}}`)
		}, "refused for good: invalid answer"},
		"an answer of no life": {func(r *rig) {
			r.vault.Answer("aws/sts", 200, 1, `{"lease_id":"","lease_duration":0,"data":{"access_key":"ASIAX","secret_key":"secret","security_token":"token"}}`)
		}, "refused for good: invalid answer"},
	} {
		r := newAWSRig(t)
		if _, err := r.discoverAWS(); err != nil {
			t.Fatal(err)
		}
		tc.arrange(r)
		var lease credential.Lease
		_, err := r.h.Issue(t.Context(), issuer.AWSID, awsMount, credentialtest.Attempt{
			Inputs: r.login(), MaxTTL: time.Hour, Parameters: map[string]string{"role": "deploy"}, Lease: &lease,
		})
		lease.Wipe()
		if got := seen(err); got != tc.want {
			t.Errorf("%s: the host sees %q (%v), want %q", name, got, err, tc.want)
		}
		r.assertNoAWSKeys()
	}
}

func TestAnAnswerWithNoKeyRevokesTheLeaseItNames(t *testing.T) {
	r := newAWSRig(t)
	r.vault.Answer("aws/creds", 200, 1, `{"lease_id":"aws/creds/iam/abc","lease_duration":1800,"renewable":true,"data":{"access_key":"AKIAX"}}`)
	if _, _, err := r.issueAWSRole("iam", credentialtest.Attempt{MaxTTL: time.Hour}); seen(err) != "refused for good: invalid answer" {
		t.Fatalf("the host sees %q (%v)", seen(err), err)
	}
	if got := r.revocations(); !slices.Equal(got, []string{"aws/creds/iam/abc"}) {
		t.Errorf("revoked %q", got)
	}
}

func TestAWSKeysThatWereNotOfferedAreRefusedBeforeVaultIsAsked(t *testing.T) {
	r := newAWSRig(t)
	aws := r.issuers[1]
	// A candidate is a mount, and is put into the path of a request that is made with the login's token: only the path of a mount is one,
	// and the plugin refuses what is not before it reads the login.
	for _, key := range []string{
		"", "aws/", "/aws", "aws//", "../sys", "aws/../sys", "aws/./x", "aws/ x", "aws?x=1", "aws#x", "aws\n",
	} {
		_, err := aws.Issue(t.Context(), credential.IssueRequest{CandidateKey: key, MaxTTL: time.Hour, Parameters: map[string]string{"role": "iam"}})
		if got := seen(err); got != "not configured" {
			t.Errorf("%q: the host sees %q (%v), want %q", key, got, err, "not configured")
		}
	}
	if n := len(r.vault.Requests()); n != 0 {
		t.Errorf("Vault was asked %d times", n)
	}
}
