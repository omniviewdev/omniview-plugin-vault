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
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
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

// newRealAWS is the standard profile in front of the real Vault, with the AWS mount configured, on the host that the options choose (by
// default the one that negotiated the revocation handle).
func newRealAWS(t *testing.T, host ...realHost) (*real, awsEmulator) {
	t.Helper()
	e := realAWS(t)
	r := newReal(t, issuer.Standard, host...)
	r.change(func(s *config.Settings) { s.AWSMounts = []string{e.mount} })
	t.Cleanup(func() { _ = r.admin.Sys().RevokePrefix(e.mount + "/creds") })
	return r, e
}

var arnPattern = regexp.MustCompile(`<Arn>([^<]+)</Arn>`)

// query makes a request of the emulator's query API as an AWS client would, naming the credentials in the authorization header. The
// emulator reads the access key from it and does not check the signature. The request ends when its time is up, and not with the test's
// context, which a cleanup outlives.
func (e awsEmulator) query(t *testing.T, service, accessKey, sessionToken string, form url.Values) (int, string) {
	t.Helper()
	request, err := http.NewRequest(http.MethodPost, e.endpoint+"/", strings.NewReader(form.Encode()))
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

// trustEveryone is the policy that lets anyone assume a role, which hack/env.sh gives the role that its assumed-role tests assume.
const trustEveryone = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole"}]}`

// container is the container that hack/env.sh started for the emulator, which is the one that publishes the port of the engine's endpoint:
// a test that stops a container makes sure that it is that one, and no other.
func (e awsEmulator) container(t *testing.T) string {
	t.Helper()
	name := os.Getenv("OMNIVIEW_VAULT_LOCALSTACK_NAME")
	if name == "" {
		t.Skip("the name of the emulator's container is not in the environment: eval \"$(hack/env.sh env)\"")
	}
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker is not on the PATH")
	}
	endpoint, err := url.Parse(e.endpoint)
	if err != nil {
		t.Fatal(err)
	}
	published, err := exec.CommandContext(t.Context(), "docker", "port", name, "4566/tcp").Output()
	if err != nil {
		t.Fatalf("docker port %s: %v", name, err)
	}
	if !strings.Contains(string(published), ":"+endpoint.Port()) {
		t.Fatalf("the container %s publishes %q, and the endpoint of the engine is %s: it is not the emulator of this environment, so it is not stopped",
			name, strings.TrimSpace(string(published)), e.endpoint)
	}
	return name
}

// docker runs a command of docker. It does not end with the test's context, which a cleanup outlives.
func docker(t *testing.T, args ...string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput(); err != nil {
		t.Fatalf("docker %s: %v: %s", strings.Join(args, " "), err, out)
	}
}

// stop stops the emulator, and when the test is over starts it again and makes the role of the other tests again, whatever has come of
// the test: the next one needs them.
func (e awsEmulator) stop(t *testing.T, container string) {
	t.Helper()
	t.Cleanup(func() {
		e.start(t, container)
		e.remake(t)
	})
	docker(t, "stop", container)
}

// start starts the emulator (starting one that is running is no harm) and waits until it serves IAM.
func (e awsEmulator) start(t *testing.T, container string) {
	t.Helper()
	docker(t, "start", container)
	eventually(t, 90*time.Second, "the emulator to serve IAM after it was started", func() bool {
		response, err := (&http.Client{Timeout: 5 * time.Second}).Get(e.endpoint + "/_localstack/health")
		if err != nil {
			return false
		}
		defer response.Body.Close()
		var health struct {
			Services map[string]string `json:"services"`
		}
		if json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&health) != nil {
			return false
		}
		return health.Services["iam"] == "available" || health.Services["iam"] == "running"
	})
}

// remake makes again what the emulator forgot when it was stopped, which is everything that it held (LocalStack's free edition keeps
// nothing across a restart): the IAM users that Vault made, and the role that hack/env.sh makes for the tests of an assumed role. An AWS
// that was out of reach for a while still has them.
func (e awsEmulator) remake(t *testing.T, users ...string) {
	t.Helper()
	create := func(form url.Values) {
		form.Set("Version", "2010-05-08")
		status, body := e.query(t, "iam", "test", "", form)
		if status != http.StatusOK && status != http.StatusConflict {
			t.Fatalf("%s: %d %s", form.Get("Action"), status, body)
		}
	}
	for _, user := range users {
		create(url.Values{"Action": {"CreateUser"}, "UserName": {user}})
	}
	if e.roleARN != "" {
		create(url.Values{"Action": {"CreateRole"}, "RoleName": {path.Base(e.roleARN)}, "AssumeRolePolicyDocument": {trustEveryone}})
	}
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

// issueAWS issues the credentials of the role of the engine, with the login of the plugin, and gives back what the host is given.
func (r *real) issueAWS(e awsEmulator, role string, parameters map[string]string, cap time.Duration) (credentialtest.IssuerResult, credential.Lease, error) {
	r.t.Helper()
	merged := map[string]string{"role": role}
	for name, value := range parameters {
		merged[name] = value
	}
	var lease credential.Lease
	result, err := r.h.Issue(r.t.Context(), issuer.AWSID, e.mount, credentialtest.Attempt{Inputs: r.login(), MaxTTL: cap, Parameters: merged, Lease: &lease})
	r.t.Cleanup(lease.Wipe)
	return result, lease, err
}

func TestIntegrationAWSSTSCredentialsAreOnesTheEmulatorKnows(t *testing.T) {
	r, e := newRealAWS(t)
	ctx := t.Context()

	candidates, err := r.h.Discover(ctx, issuer.AWSID)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{e.mount}; !slices.Equal(keys(candidates), want) {
		t.Fatalf("candidates %q, want %q", keys(candidates), want)
	}

	result, lease, err := r.issueAWS(e, "assume-demo", map[string]string{"role_session_name": "omniview-it"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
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

	// Vault leases them, but revoking a lease does not end STS credentials (AWS does): the issuer states them unrevocable, so the host is
	// given no state or handle to revoke them by and says that it cannot tell, and they keep working.
	if given := r.latest(); len(given.state) != 0 || len(given.handle) != 0 || !given.unrevocable || !r.h.Unrevocable(result) {
		t.Errorf("STS credentials were given a state of %d bytes or a handle of %d bytes, or are not stated unrevocable", len(given.state), len(given.handle))
	}
	observed, err := r.h.Revoke(ctx, result)
	if got := revocation(observed, err); got != "unknown" {
		t.Fatalf("Revoke = %+v, %v: the host sees %q", observed, err, got)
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

func TestIntegrationAWSIAMUserKeysAreLeasedAndRenewedAndTheirRevocationIsInTheRevokeTests(t *testing.T) {
	r, e := newRealAWS(t)
	ctx := t.Context()
	if _, err := r.h.Discover(ctx, issuer.AWSID); err != nil {
		t.Fatal(err)
	}

	result, lease, err := r.issueAWS(e, "iam-demo", nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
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
	if _, err = r.h.Renew(ctx, result, credentialtest.Attempt{Inputs: r.login(), MaxTTL: time.Hour, Lease: &renewed}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(renewed.Wipe)
	if renewedKey, renewedSecret, _ := material(renewed); renewedKey != accessKey || renewedSecret != secretKey {
		t.Error("renewing a lease does not change the key")
	}
	if !expiryOf(t, renewed).After(expiryOf(t, lease)) {
		t.Errorf("renewed to %v, from %v", expiryOf(t, renewed), expiryOf(t, lease))
	}
	if state := string(r.state()); !strings.Contains(state, leases[0]) || strings.Contains(r.log.text(), leases[0]) {
		t.Errorf("the state of the renewed lease names the lease, and the log never does")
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
	_, _, err := r.issueAWS(e, "iam-demo", nil, time.Hour)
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
	_, _, err := r.issueAWS(e, "assume-demo", nil, 14*time.Minute)
	if got := seen(err); got != "refused for good" {
		t.Errorf("a cap of 14 minutes: the host sees %q (%v)", got, err)
	}

	// A role that Vault allows no other role for.
	_, _, err = r.issueAWS(e, "assume-demo", map[string]string{"role_arn": "arn:aws:iam::000000000000:role/not-allowed"}, time.Hour)
	if got := seen(err); got != "refused for good" {
		t.Errorf("a role that the Vault role does not allow: the host sees %q (%v)", got, err)
	}

	// A role that is not there.
	if _, _, err = r.issueAWS(e, "no-such-role", nil, time.Hour); seen(err) != "not configured" {
		t.Errorf("a role that is not there: the host sees %q (%v)", seen(err), err)
	}

	// The login: a token that Vault does not know, and one whose policy does not allow the role.
	unknown := credentialtest.Attempt{Inputs: map[string]credential.Lease{issuer.InputName: loginLease(r.env.address, "hvs.not-a-token-of-this-vault", "")},
		MaxTTL: time.Hour, Parameters: map[string]string{"role": "iam-demo"}}
	if _, err = r.h.Issue(ctx, issuer.AWSID, e.mount, unknown); seen(err) != "sign-in required" || slotOf(err) != issuer.InputName {
		t.Errorf("a token that Vault does not know: the host sees %q (%v)", seen(err), err)
	}
	denied := credentialtest.Attempt{Inputs: map[string]credential.Lease{issuer.InputName: loginLease(r.env.address, strings.TrimSpace(readFile(t, r.env.deniedFile)), "")},
		MaxTTL: time.Hour, Parameters: map[string]string{"role": "iam-demo"}}
	if _, err = r.h.Issue(ctx, issuer.AWSID, e.mount, denied); seen(err) != "access required" || slotOf(err) != issuer.InputName {
		t.Errorf("a token whose policy does not allow making credentials: the host sees %q (%v)", seen(err), err)
	}
	if leases := r.iamLeases(e); len(leases) != 0 {
		t.Errorf("leases that nothing asked for: %q", leases)
	}
}
