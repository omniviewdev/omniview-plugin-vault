//go:build integration

package issuer_test

// These tests run the AWS issuer against a real Vault server whose AWS secrets engine is attached to LocalStack, an emulator of IAM
// and STS: Vault really calls IAM (to make a user and its access key) and STS (to assume a role), and every credential is the
// engine's own. They are skipped unless the environment is up with the emulator (see integration_test.go).
//
// What the emulator enforces, and what it does not (LocalStack's free edition, IAM and STS): it keeps the IAM users, access keys and
// assumed-role sessions that it is asked to make, and its sts:GetCallerIdentity names the identity of a key that it made (the IAM
// user, the assumed-role session); it does not check the signature of a request, and a key that it does not know is not refused but
// answered as a default identity. So what these tests verify of a credential is that the emulator knows it as the identity that
// Vault's role makes, and, after a revocation, that the IAM user is gone and its key is no longer known. They cannot show that AWS
// refuses a request that is signed with a revoked key.

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/omniviewdev/plugin-sdk/pkg/credential"
	"github.com/omniviewdev/plugin-sdk/pkg/credential/credentialtest"

	"github.com/omniviewdev/omniview-plugin-vault/pkg/config"
	"github.com/omniviewdev/omniview-plugin-vault/pkg/issuer"
)

// awsEmulator is the emulator that the AWS secrets engine is attached to.
type awsEmulator struct{ endpoint, mount, roleARN string }

func realAWS(t *testing.T) awsEmulator {
	t.Helper()
	endpoint := os.Getenv("OMNIVIEW_VAULT_AWS_ENDPOINT")
	if endpoint == "" {
		t.Skip("the AWS emulator is not up: run hack/env.sh up (without OMNIVIEW_VAULT_LOCALSTACK=0) and eval \"$(hack/env.sh env)\"")
	}
	return awsEmulator{endpoint: endpoint, mount: os.Getenv("OMNIVIEW_VAULT_AWS_MOUNT"), roleARN: os.Getenv("OMNIVIEW_VAULT_AWS_ROLE_ARN")}
}

// newRealAWS is the extended profile in front of the real Vault, with the AWS mount configured.
func newRealAWS(t *testing.T) (*real, awsEmulator) {
	t.Helper()
	e := realAWS(t)
	r := newReal(t, issuer.Extended)
	r.change(func(s *config.Settings) { s.AWSMounts = []string{e.mount} })
	t.Cleanup(func() { _ = r.admin.Sys().RevokePrefix(e.mount + "/creds") })
	return r, e
}

var arnPattern = regexp.MustCompile(`<Arn>([^<]+)</Arn>`)

// query makes a request of the emulator's query API as an AWS client would, naming the credentials in the authorization header. The
// emulator reads the access key from it and does not check the signature.
func (e awsEmulator) query(t *testing.T, service, accessKey, sessionToken string, form url.Values) (int, string) {
	t.Helper()
	request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, e.endpoint+"/", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	request.Header.Set("X-Amz-Date", now.Format("20060102T150405Z"))
	request.Header.Set("Authorization", fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s/us-east-1/%s/aws4_request, SignedHeaders=host;x-amz-date, Signature=%s",
		accessKey, now.Format("20060102"), service, strings.Repeat("0", 64)))
	if sessionToken != "" {
		request.Header.Set("X-Amz-Security-Token", sessionToken)
	}
	response, err := (&http.Client{Timeout: 15 * time.Second}).Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(response.Body)
	return response.StatusCode, string(body)
}

// callerARN is who the emulator's STS says the credentials are (sts:GetCallerIdentity).
func (e awsEmulator) callerARN(t *testing.T, accessKey, sessionToken string) string {
	t.Helper()
	status, body := e.query(t, "sts", accessKey, sessionToken, url.Values{"Action": {"GetCallerIdentity"}, "Version": {"2011-06-15"}})
	match := arnPattern.FindStringSubmatch(body)
	if status != http.StatusOK || match == nil {
		t.Fatalf("GetCallerIdentity: %d %s", status, body)
	}
	return match[1]
}

// userExists asks the emulator's IAM, with the root credentials that the engine is configured with, whether a user is there.
func (e awsEmulator) userExists(t *testing.T, name string) bool {
	t.Helper()
	status, body := e.query(t, "iam", "test", "", url.Values{"Action": {"GetUser"}, "Version": {"2010-05-08"}, "UserName": {name}})
	switch status {
	case http.StatusOK:
		return true
	case http.StatusNotFound:
		return false
	}
	t.Fatalf("GetUser: %d %s", status, body)
	return false
}

// iamLeases are the leases that Vault holds for the access keys of the role iam-demo.
func (r *real) iamLeases(e awsEmulator) []string {
	r.t.Helper()
	secret, err := r.admin.Logical().ListWithContext(r.t.Context(), "sys/leases/lookup/"+e.mount+"/creds/iam-demo")
	if err != nil {
		r.t.Fatal(err)
	}
	if secret == nil {
		return nil
	}
	var leases []string
	names, _ := secret.Data["keys"].([]any)
	for _, name := range names {
		leases = append(leases, e.mount+"/creds/iam-demo/"+fmt.Sprint(name))
	}
	return leases
}

func TestIntegrationAWSSTSCredentialsAreOnesTheEmulatorKnows(t *testing.T) {
	r, e := newRealAWS(t)
	ctx := t.Context()

	candidates, err := r.h.Discover(ctx, issuer.AWSID)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{e.mount + "/creds/iam-demo", e.mount + "/sts/assume-demo"}; !slices.Equal(keys(candidates), want) {
		t.Fatalf("candidates %q, want %q", keys(candidates), want)
	}

	var lease credential.Lease
	result, err := r.h.Issue(ctx, issuer.AWSID, e.mount+"/sts/assume-demo", credentialtest.Attempt{
		MaxTTL: time.Hour, Parameters: map[string]string{"role_session_name": "omniview-it"}, Lease: &lease,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(lease.Wipe)
	accessKey, secretKey, session := material(lease)
	if accessKey == "" || secretKey == "" || session == "" {
		t.Fatal("the credentials are not complete: STS credentials hold a session token")
	}
	if want := e.roleARN[strings.LastIndex(e.roleARN, "/")+1:]; !strings.HasSuffix(e.callerARN(t, accessKey, session), ":assumed-role/"+want+"/omniview-it") {
		t.Errorf("the emulator says the credentials are %s, not the session omniview-it of the role %s", e.callerARN(t, accessKey, session), want)
	}
	if lease.Renewable {
		t.Error("STS credentials cannot be renewed")
	}
	if remaining := time.Until(expiryOf(t, lease)); remaining < 3590*time.Second || remaining > time.Hour {
		t.Errorf("the lease has %v left: the role's hour, within the cap of an hour", remaining)
	}

	// Vault leases them, but revoking a lease does not end STS credentials (AWS does): the issuer does not ask, says that it cannot tell, and they keep working.
	observed, err := r.h.Revoke(ctx, result)
	if err != nil || observed.Outcome != credential.ObservationUnknown {
		t.Fatalf("Revoke = %+v, %v", observed, err)
	}
	if arn := e.callerARN(t, accessKey, session); !strings.Contains(arn, ":assumed-role/") {
		t.Errorf("the credentials stopped working: %s", arn)
	}
	for _, line := range strings.Split(r.log.text(), "\n") {
		if strings.Contains(line, secretKey) || strings.Contains(line, session) {
			t.Fatal("the log holds a credential")
		}
	}
}

func TestIntegrationAWSIAMUserKeysAreLeasedRenewedAndRevoked(t *testing.T) {
	r, e := newRealAWS(t)
	ctx := t.Context()
	if _, err := r.h.Discover(ctx, issuer.AWSID); err != nil {
		t.Fatal(err)
	}

	var lease credential.Lease
	result, err := r.h.Issue(ctx, issuer.AWSID, e.mount+"/creds/iam-demo", credentialtest.Attempt{MaxTTL: time.Hour, Lease: &lease})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(lease.Wipe)
	accessKey, secretKey, session := material(lease)
	if accessKey == "" || secretKey == "" || session != "" {
		t.Fatalf("the credentials: an IAM user's key has an access key and a secret, and no session token (%q)", session)
	}
	if !lease.Renewable {
		t.Error("an IAM user's key is a lease that Vault renews")
	}

	// Vault made a real IAM user in the emulator, and the emulator knows the key as that user.
	arn := e.callerARN(t, accessKey, "")
	user := arn[strings.LastIndex(arn, "/")+1:]
	if !strings.Contains(arn, ":user/") || !strings.HasPrefix(user, "vault-") || !e.userExists(t, user) {
		t.Fatalf("the emulator says the key is %s, and the user exists: %v", arn, e.userExists(t, user))
	}
	leases := r.iamLeases(e)
	if len(leases) != 1 {
		t.Fatalf("Vault holds %d leases: %q", len(leases), leases)
	}
	info, err := r.admin.Sys().LookupWithContext(ctx, leases[0])
	if err != nil || info.Data["renewable"] != true {
		t.Fatalf("Vault's lookup of the lease: %v, %v", info, err)
	}
	if remaining := time.Until(expiryOf(t, lease)); remaining < 29*time.Minute || remaining > 30*time.Minute {
		t.Errorf("the lease has %v left: the engine's config/lease is 30 minutes", remaining)
	}

	// Renewing it extends the lease in Vault and changes nothing of the key.
	r.h.Advance(5 * time.Minute)
	var renewed credential.Lease
	again, err := r.h.Renew(ctx, result, credentialtest.Attempt{MaxTTL: time.Hour, Lease: &renewed})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(renewed.Wipe)
	if renewedKey, renewedSecret, _ := material(renewed); renewedKey != accessKey || renewedSecret != secretKey {
		t.Error("renewing a lease does not change the key")
	}
	if !expiryOf(t, renewed).After(expiryOf(t, lease)) {
		t.Errorf("renewed to %v, from %v", expiryOf(t, renewed), expiryOf(t, lease))
	}

	// Revoking it has Vault delete the IAM user: the emulator no longer has the user, and no longer knows the key as it.
	observed, err := r.h.Revoke(ctx, again)
	if err != nil || observed.Outcome != credential.ObservationRevoked {
		t.Fatalf("Revoke = %+v, %v", observed, err)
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
}

func TestIntegrationAWSAnEngineLeaseLongerThanTheCapIsRevokedNotLeftToExpire(t *testing.T) {
	r, e := newRealAWS(t)
	ctx := t.Context()
	if _, err := r.h.Discover(ctx, issuer.AWSID); err != nil {
		t.Fatal(err)
	}
	if _, err := r.admin.Logical().WriteWithContext(ctx, e.mount+"/config/lease", map[string]any{"lease": "2h", "lease_max": "2h"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = r.admin.Logical().Write(e.mount+"/config/lease", map[string]any{"lease": "30m", "lease_max": "1h"})
	})
	_, err := r.h.Issue(ctx, issuer.AWSID, e.mount+"/creds/iam-demo", credentialtest.Attempt{MaxTTL: time.Hour})
	if got := seen(err); got != "refused for good" {
		t.Fatalf("the host sees %q (%v)", got, err)
	}
	if leases := r.iamLeases(e); len(leases) != 0 {
		t.Errorf("the lease that could not be delivered was left in Vault: %q", leases)
	}
}

func TestIntegrationAWSRefusalsReachTheHostAsTheClassOfTheirCause(t *testing.T) {
	r, e := newRealAWS(t)
	ctx := t.Context()
	if _, err := r.h.Discover(ctx, issuer.AWSID); err != nil {
		t.Fatal(err)
	}

	// STS gives no credentials that live under fifteen minutes: the plugin does not ask, and Vault makes nothing.
	_, err := r.h.Issue(ctx, issuer.AWSID, e.mount+"/sts/assume-demo", credentialtest.Attempt{MaxTTL: 14 * time.Minute})
	if got := seen(err); got != "refused for good" {
		t.Errorf("a cap of 14 minutes: the host sees %q (%v)", got, err)
	}

	// A role that Vault allows no other role for.
	_, err = r.h.Issue(ctx, issuer.AWSID, e.mount+"/sts/assume-demo", credentialtest.Attempt{
		MaxTTL: time.Hour, Parameters: map[string]string{"role_arn": "arn:aws:iam::000000000000:role/not-allowed"},
	})
	if got := seen(err); got != "refused for good" {
		t.Errorf("a role that the Vault role does not allow: the host sees %q (%v)", got, err)
	}

	r.useToken("hvs.not-a-token-of-this-vault")
	if _, err = r.h.Discover(ctx, issuer.AWSID); seen(err) != "sign-in required" {
		t.Errorf("a token that Vault does not know: the host sees %q (%v)", seen(err), err)
	}
	r.change(func(s *config.Settings) { s.TokenFile = r.env.deniedFile })
	if _, err = r.h.Discover(ctx, issuer.AWSID); seen(err) != "access required" {
		t.Errorf("a token whose policy does not allow listing the roles: the host sees %q (%v)", seen(err), err)
	}
	if leases := r.iamLeases(e); len(leases) != 0 {
		t.Errorf("leases that nothing asked for: %q", leases)
	}
}
