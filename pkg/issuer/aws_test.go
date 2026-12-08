package issuer_test

import (
	"fmt"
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

const (
	awsMount    = "aws"
	awsDeployer = "arn:aws:iam::123456789012:role/deploy"
	awsAuditor  = "arn:aws:iam::123456789012:role/audit"
)

// newAWSRig is the extended profile in front of a fake Vault whose AWS engine has a role of each credential type: an IAM user (whose
// leases last half an hour), two that assume a role, and one that federates a user.
func newAWSRig(t *testing.T) *rig {
	t.Helper()
	return newAWSRigFor(t, issuer.Extended)
}

func newAWSRigFor(t *testing.T, profile issuer.Profile) *rig {
	t.Helper()
	r := newRig(t, profile)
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

// assertNoAWSKeys fails if the log holds what Vault made, or the token that the plugin signs in with.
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

func TestOnlyTheExtendedProfileDeclaresAWS(t *testing.T) {
	basic := issuer.All(issuer.Deps{}, issuer.Basic)
	if len(basic) != 1 || basic[0].ID != issuer.KubernetesID {
		t.Errorf("a host that does not take the AWS type refuses a plugin that declares it, so the basic profile does not: %d issuers", len(basic))
	}
	extended := issuer.All(issuer.Deps{}, issuer.Extended)
	if len(extended) != 2 {
		t.Fatalf("the extended profile declares %d issuers", len(extended))
	}
	aws := extended[1]
	var names []string
	for _, p := range aws.Parameters {
		names = append(names, p.Name)
		if p.Secret || p.Multiline {
			t.Errorf("parameter %s is neither secret nor multiline", p.Name)
		}
	}
	if aws.ID != "aws" || aws.Produces != credential.TypeAWSCredentials || aws.Revocation != credential.Explicit ||
		aws.Discover == nil || aws.Issue == nil || aws.Renew == nil || aws.Revoke == nil || !slices.Equal(names, []string{"ttl", "role_arn", "role_session_name"}) {
		t.Errorf("the AWS issuer: %+v", aws)
	}
}

func TestAWSOffersEachRoleAtThePathItsCredentialTypeUses(t *testing.T) {
	r := newAWSRig(t)
	candidates, err := r.discoverAWS()
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"aws/creds/iam", "aws/sts/deploy", "aws/sts/either", "aws/sts/federate"}; !slices.Equal(keys(candidates), want) {
		t.Fatalf("candidates:\n got %q\nwant %q", keys(candidates), want)
	}
	labels := map[string]string{}
	for _, c := range candidates {
		labels[c.Key] = c.Metadata.IdentityLabel
		if c.Metadata.Type != credential.TypeAWSCredentials || !strings.Contains(c.Metadata.Provenance, r.vault.URL()) || len(c.Metadata.TargetClaims) != 0 {
			t.Errorf("%s: %+v", c.Key, c.Metadata)
		}
	}
	for key, label := range map[string]string{
		"aws/creds/iam":    "iam (aws): access key of an IAM user",
		"aws/sts/deploy":   "deploy (aws): STS credentials for the role " + awsDeployer,
		"aws/sts/either":   "either (aws): STS credentials for a role that is assumed",
		"aws/sts/federate": "federate (aws): STS credentials of a federated user",
	} {
		if labels[key] != label {
			t.Errorf("%s is labelled %q, want %q", key, labels[key], label)
		}
	}

	// No mount is configured by default: the issuer has nothing to offer, and asks Vault for nothing.
	none := newRig(t, issuer.Extended)
	if candidates, err = none.discoverAWS(); err != nil || len(candidates) != 0 {
		t.Errorf("without a mount: %q, %v", keys(candidates), err)
	}
	if n := len(none.vault.Requests()); n != 0 {
		t.Errorf("Vault was asked %d times", n)
	}
}

func TestSTSCredentialsAreAskedForWithinTheCapAndAreNotRevoked(t *testing.T) {
	r := newAWSRig(t)
	result, lease, err := r.issueAWS("aws/sts/deploy", credentialtest.Attempt{MaxTTL: time.Hour})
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

	// Vault leases them, but revoking the lease would not end them (AWS does): the issuer does not ask, and says that it cannot tell.
	observed, err := r.h.Revoke(t.Context(), result)
	if err != nil || observed.Outcome != credential.ObservationUnknown {
		t.Fatalf("Revoke = %+v, %v", observed, err)
	}
	if n := r.vault.Count("PUT", "sys/leases/revoke"); n != 0 {
		t.Errorf("Vault was asked to revoke %d times", n)
	}
	r.assertNoAWSKeys()
}

func TestAnIAMUsersKeyIsLeasedRenewedAndRevoked(t *testing.T) {
	r := newAWSRig(t)
	result, lease, err := r.issueAWS("aws/creds/iam", credentialtest.Attempt{MaxTTL: time.Hour})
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

	r.h.Advance(10 * time.Minute)
	var renewed credential.Lease
	again, err := r.h.Renew(t.Context(), result, credentialtest.Attempt{MaxTTL: time.Hour, Lease: &renewed})
	t.Cleanup(renewed.Wipe)
	if err != nil || again.Revision <= result.Revision {
		t.Fatalf("a renewal: %+v, %v", again, err)
	}
	if renewedKey, renewedSecret, _ := material(renewed); renewedKey != accessKey || renewedSecret != secretKey {
		t.Error("renewing a lease does not change the key")
	}
	if want := r.clock.Now().Add(3599 * time.Second); !expiryOf(t, renewed).Equal(want) {
		t.Errorf("renewed to %v, want %v", expiryOf(t, renewed), want)
	}

	observed, err := r.h.Revoke(t.Context(), again)
	if err != nil || observed.Outcome != credential.ObservationRevoked {
		t.Fatalf("Revoke = %+v, %v", observed, err)
	}
	if leases := r.vault.Leases(); len(leases) != 1 || !leases[0].Revoked || leases[0].Renewals != 1 {
		t.Errorf("leases: %+v", leases)
	}
	r.assertNoAWSKeys()
}

func TestAnEngineLeaseThatOutlastsTheCapIsRefusedAndRevokedNotLeftToExpire(t *testing.T) {
	r := newAWSRig(t)
	_, _, err := r.issueAWS("aws/creds/iam", credentialtest.Attempt{MaxTTL: 10 * time.Minute})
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
	for name, attempt := range map[string]credentialtest.Attempt{
		"a cap under fifteen minutes":   {MaxTTL: 14 * time.Minute},
		"a life under fifteen minutes":  {MaxTTL: time.Hour, Parameters: map[string]string{"ttl": "10m"}},
		"a life that is not a duration": {MaxTTL: time.Hour, Parameters: map[string]string{"ttl": "soon"}},
	} {
		if _, _, err := r.issueAWS("aws/sts/deploy", attempt); seen(err) != "refused for good" {
			t.Errorf("%s: the host sees %q (%v)", name, seen(err), err)
		}
	}
	if n := awsRequests(r, "sts"); n != 0 {
		t.Errorf("Vault was asked %d times", n)
	}
}

func TestTheParametersOfAWSAreValuesOfTheirKindAndApplyToSTS(t *testing.T) {
	r := newAWSRig(t)
	// A role that allows two roles to be assumed needs to be told which; Vault refuses a request that does not, and the one that
	// names a role that it does not allow.
	if _, _, err := r.issueAWS("aws/sts/either", credentialtest.Attempt{MaxTTL: time.Hour}); seen(err) != "refused for good" {
		t.Errorf("no role to assume: the host sees %q (%v)", seen(err), err)
	}
	_, lease, err := r.issueAWS("aws/sts/either", credentialtest.Attempt{MaxTTL: time.Hour, Parameters: map[string]string{"role_arn": awsAuditor, "role_session_name": "ci-run_1"}})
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
		key        string
		parameters map[string]string
	}{
		"a role that is not an ARN":             {"aws/sts/either", map[string]string{"role_arn": "deploy"}},
		"a session name with a space":           {"aws/sts/either", map[string]string{"role_session_name": "has space"}},
		"a session name of one character":       {"aws/sts/either", map[string]string{"role_session_name": "x"}},
		"a session name beyond 64 bytes":        {"aws/sts/either", map[string]string{"role_session_name": strings.Repeat("a", 65)}},
		"a role that Vault does not allow":      {"aws/sts/either", map[string]string{"role_arn": "arn:aws:iam::123456789012:role/other"}},
		"a life asked of an IAM user's key":     {"aws/creds/iam", map[string]string{"ttl": "20m"}},
		"a role to assume asked of an IAM user": {"aws/creds/iam", map[string]string{"role_arn": awsDeployer}},
	} {
		if _, _, err = r.issueAWS(refused.key, credentialtest.Attempt{MaxTTL: time.Hour, Parameters: refused.parameters}); seen(err) != "refused for good" {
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
		"no token":      {func(r *rig) { _ = os.WriteFile(r.tokenFile, nil, 0o600) }, "sign-in required"},
		"unknown token": {func(r *rig) { _ = os.WriteFile(r.tokenFile, []byte("hvs.expired"), 0o600) }, "sign-in required"},
		"a policy that does not allow": {func(r *rig) {
			r.vault.Token("hvs.narrow", "aws/roles")
			_ = os.WriteFile(r.tokenFile, []byte("hvs.narrow"), 0o600)
		}, "access required"},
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
		_, err := r.h.Issue(t.Context(), issuer.AWSID, "aws/sts/deploy", credentialtest.Attempt{MaxTTL: time.Hour, Lease: &lease})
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
	if _, _, err := r.issueAWS("aws/creds/iam", credentialtest.Attempt{MaxTTL: time.Hour}); seen(err) != "refused for good: invalid answer" {
		t.Fatalf("the host sees %q (%v)", seen(err), err)
	}
	var revoked []string
	for _, request := range r.vault.Requests() {
		if request.Path == "sys/leases/revoke" {
			revoked = append(revoked, request.Body["lease_id"].(string))
		}
	}
	if !slices.Equal(revoked, []string{"aws/creds/iam/abc"}) {
		t.Errorf("revoked %q", revoked)
	}
}

func TestTheFailuresOfRevokingAnAWSLeaseReachTheHostAsTheClassOfTheirCause(t *testing.T) {
	for name, tc := range map[string]struct {
		arrange func(r *rig)
		want    string
	}{
		"a failure of Vault":   {func(r *rig) { r.vault.Fail("sys/leases/revoke", 500, 0, "boom") }, "unavailable"},
		"a vault that is down": {func(r *rig) { r.set(func(s *config.Settings) { s.Address = "https://127.0.0.1:1" }) }, "unavailable"},
		"no token":             {func(r *rig) { _ = os.WriteFile(r.tokenFile, nil, 0o600) }, "sign-in required"},
	} {
		r := newAWSRig(t)
		result, _, err := r.issueAWS("aws/creds/iam", credentialtest.Attempt{MaxTTL: time.Hour})
		if err != nil {
			t.Fatal(err)
		}
		tc.arrange(r)
		if _, err = r.h.Revoke(t.Context(), result); seen(err) != tc.want {
			t.Errorf("%s: the host sees %q (%v), want %q", name, seen(err), err, tc.want)
		}
	}
}

func TestAWSKeysThatWereNotOfferedAreRefusedBeforeVaultIsAsked(t *testing.T) {
	r := newAWSRig(t)
	aws := r.issuers[1]
	for _, key := range []string{
		"", "iam", "aws/creds", "aws/creds/", "aws/sts/", "aws/creds/../roles/iam", "aws/sts/../creds/iam", "../sys/creds/iam", "aws/../sys/creds/iam",
		"aws/creds/a/b", "aws/creds/iam?x=1", "aws/creds/iam#x", "aws/other/iam", "aws//creds/iam", "aws/creds/-iam", "aws/creds/ia m",
	} {
		_, err := aws.Issue(t.Context(), credential.IssueRequest{CandidateKey: key, MaxTTL: time.Hour})
		if got := seen(err); got != "not configured" {
			t.Errorf("%q: the host sees %q (%v), want %q", key, got, err, "not configured")
		}
	}
	if n := len(r.vault.Requests()); n != 0 {
		t.Errorf("Vault was asked %d times", n)
	}
}
