//go:build integration

package issuer_test

// The standard profile against the real stack (see integration_test.go and integration_aws_test.go): a real Vault, whose Kubernetes
// engine is attached to a real kind cluster and whose AWS engine is attached to LocalStack. The role is a parameter of the request,
// and the leases end of themselves.

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	vaultapi "github.com/hashicorp/vault/api"

	"github.com/omniviewdev/plugin-sdk/pkg/credential"
	"github.com/omniviewdev/plugin-sdk/pkg/credential/credentialtest"

	"github.com/omniviewdev/omniview-plugin-vault/pkg/config"
	"github.com/omniviewdev/omniview-plugin-vault/pkg/issuer"
)

func TestIntegrationStandardKubernetesTokensAreTheOnesTheClusterAcceptsForTheRoleOfTheParameter(t *testing.T) {
	r := newReal(t, issuer.Standard)
	ctx := t.Context()

	candidates, err := r.h.Discover(ctx, issuer.KubernetesID)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(keys(candidates), []string{r.env.mount}) {
		t.Fatalf("candidates %q, want the mount", keys(candidates))
	}
	if claim := candidates[0].Metadata.TargetClaims; len(claim) != 1 || claim[0] != origin(t, r.env.host) {
		t.Fatalf("the target of the candidate is %v, the cluster's address is %s", claim, r.env.host)
	}

	var lease credential.Lease
	result, err := r.h.Issue(ctx, issuer.KubernetesID, r.env.mount, credentialtest.Attempt{Inputs: r.login(),
		MaxTTL: time.Hour, Parameters: map[string]string{"role": "view", "namespace": "default"}, Lease: &lease,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(lease.Wipe)
	token := tokenOf(lease)
	if audience := r.h.Audience(result); len(audience) != 1 || audience[0] != origin(t, r.env.host) {
		t.Errorf("the audience the issuer attests is %v, the cluster is %s", audience, r.env.host)
	}
	if lease.Revocation != credential.TTLBound || lease.Renewable {
		t.Errorf("the lease ends of itself, and is not renewable: %+v", lease)
	}

	// The real cluster accepts the token as the service account that Vault made, with what the role `view` allows in the namespace.
	user, status := r.whoami(token)
	if status != http.StatusCreated || !strings.HasPrefix(user, "system:serviceaccount:default:v-token-") {
		t.Fatalf("the cluster says %q (%d)", user, status)
	}
	if got, _ := r.call(token, http.MethodGet, "/api/v1/namespaces/default/pods", nil); got != http.StatusOK {
		t.Errorf("the role `view` reads pods in its namespace: %d", got)
	}
	if got, _ := r.call(token, http.MethodGet, "/api/v1/namespaces", nil); got != http.StatusForbidden {
		t.Errorf("bound in one namespace, the token cannot list the namespaces: %d", got)
	}
	issuedAt, expires := claims(t, token)
	if life := expires.Sub(issuedAt); life != 3599*time.Second {
		t.Errorf("the token lives %v", life)
	}

	// The same candidate and role, bound in the whole cluster.
	var clusterLease credential.Lease
	if _, err = r.h.Issue(ctx, issuer.KubernetesID, r.env.mount, credentialtest.Attempt{Inputs: r.login(),
		MaxTTL: time.Hour, Parameters: map[string]string{"role": "view", "cluster_role_binding": "true"}, Lease: &clusterLease,
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(clusterLease.Wipe)
	if got, _ := r.call(tokenOf(clusterLease), http.MethodGet, "/api/v1/namespaces", nil); got != http.StatusOK {
		t.Errorf("bound in the whole cluster, the token lists namespaces: %d", got)
	}
	r.noTokensInTheLog(token, tokenOf(clusterLease))
}

func TestIntegrationStandardRefusalsReachTheHostAsTheirClasses(t *testing.T) {
	r := newReal(t, issuer.Standard)
	ctx := t.Context()
	if _, err := r.h.Discover(ctx, issuer.KubernetesID); err != nil {
		t.Fatal(err)
	}
	login := r.login()
	issue := func(role string, extra ...string) error {
		parameters := map[string]string{"role": role}
		for i := 0; i+1 < len(extra); i += 2 {
			parameters[extra[i]] = extra[i+1]
		}
		var lease credential.Lease
		defer lease.Wipe()
		_, err := r.h.Issue(ctx, issuer.KubernetesID, r.env.mount, credentialtest.Attempt{Inputs: login, MaxTTL: time.Hour, Parameters: parameters, Lease: &lease})
		return err
	}
	// A role that Vault does not have, and one that a namespace is not allowed in.
	if got := seen(issue("no-such-role")); got != "not configured" {
		t.Errorf("a role that is not there: %q", got)
	}
	if got := seen(issue("edit", "namespace", "kube-system")); got != "refused for good" {
		t.Errorf("a namespace that the role does not allow: %q", got)
	}
	// The token of the login that the plugin signs in with: a policy that allows nothing of this, and a token that this Vault does not know.
	// Either is the failure of the input, which is what the host puts right.
	login = map[string]credential.Lease{issuer.InputName: loginLease(r.env.address, strings.TrimSpace(readFile(t, r.env.deniedFile)), "")}
	if err := issue("view"); seen(err) != "access required" || slotOf(err) != issuer.InputName {
		t.Errorf("a token whose policy does not allow: %q (%v)", seen(err), err)
	}
	login = map[string]credential.Lease{issuer.InputName: loginLease(r.env.address, "hvs.a-token-of-no-vault", "")}
	if err := issue("view"); seen(err) != "sign-in required" || slotOf(err) != issuer.InputName {
		t.Errorf("a token that Vault does not know: %q (%v)", seen(err), err)
	}
	// What the plugin offers does not depend on Vault, or on the token.
	if candidates, err := r.h.Discover(ctx, issuer.KubernetesID); err != nil || !slices.Equal(keys(candidates), []string{r.env.mount}) {
		t.Errorf("discovery with no token: %q, %v", keys(candidates), err)
	}
}

func TestIntegrationStandardAWSCredentialsAreOnesTheEmulatorKnowsForTheRoleOfTheParameter(t *testing.T) {
	e := realAWS(t)
	r := newReal(t, issuer.Standard)
	r.change(func(s *config.Settings) { s.AWSMounts = []string{e.mount} })
	t.Cleanup(func() { _ = r.admin.Sys().RevokePrefix(e.mount + "/creds") })
	ctx := t.Context()

	candidates, err := r.h.Discover(ctx, issuer.AWSID)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(keys(candidates), []string{e.mount}) {
		t.Fatalf("candidates %q, want the mount", keys(candidates))
	}

	// A role that assumes a role: the plugin finds that it makes STS credentials, and asks the engine's path for them.
	var sts credential.Lease
	if _, err = r.h.Issue(ctx, issuer.AWSID, e.mount, credentialtest.Attempt{Inputs: r.login(),
		MaxTTL: time.Hour, Parameters: map[string]string{"role": "assume-demo", "role_session_name": "omniview-std"}, Lease: &sts,
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sts.Wipe)
	accessKey, secretKey, session := material(sts)
	if accessKey == "" || secretKey == "" || session == "" || sts.Revocation != credential.TTLBound || sts.Renewable {
		t.Fatalf("STS credentials hold a session token and end of themselves: %+v", sts.Revocation)
	}
	if want := e.roleARN[strings.LastIndex(e.roleARN, "/")+1:]; !strings.HasSuffix(e.callerARN(t, accessKey, session), ":assumed-role/"+want+"/omniview-std") {
		t.Errorf("the emulator says the credentials are %s", e.callerARN(t, accessKey, session))
	}

	// A role of an IAM user: Vault makes the user and its key, and the key is renewable with the lease; nothing revokes it but its end.
	var iam credential.Lease
	result, err := r.h.Issue(ctx, issuer.AWSID, e.mount, credentialtest.Attempt{Inputs: r.login(), MaxTTL: time.Hour, Parameters: map[string]string{"role": "iam-demo"}, Lease: &iam})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(iam.Wipe)
	accessKey, secretKey, session = material(iam)
	if accessKey == "" || secretKey == "" || session != "" || iam.Revocation != credential.TTLBound {
		t.Fatalf("the credentials of an IAM user: no session token, and ending of themselves (%q)", session)
	}
	if arn := e.callerARN(t, accessKey, ""); !strings.Contains(arn, ":user/vault-") {
		t.Errorf("the emulator says the key is %s", arn)
	}
	if _, err = r.h.Revoke(ctx, result); err == nil {
		t.Error("the plugin declares no revocation, and the SDK let one be asked")
	}
	if user := e.callerARN(t, accessKey, ""); !strings.Contains(user, ":user/vault-") {
		t.Errorf("the key stopped working: %s", user)
	}

	// A role that is not there.
	var none credential.Lease
	defer none.Wipe()
	_, err = r.h.Issue(ctx, issuer.AWSID, e.mount, credentialtest.Attempt{Inputs: r.login(), MaxTTL: time.Hour, Parameters: map[string]string{"role": "no-such-role"}, Lease: &none})
	if got := seen(err); got != "not configured" {
		t.Errorf("a role that is not there: %q (%v)", got, err)
	}
	for _, line := range strings.Split(r.log.text(), "\n") {
		if strings.Contains(line, secretKey) || strings.Contains(line, session) && session != "" {
			t.Fatal("the log holds a credential")
		}
	}
}

// Vault revokes what a token made when the token ends, so a lease is asked for no longer than the token has left: a token of half an hour
// is the limit of a lease that the role would make for an hour.
func TestIntegrationStandardAsksForNoLeaseThatOutlivesTheLogin(t *testing.T) {
	r := newReal(t, issuer.Standard)
	ctx := t.Context()
	if _, err := r.h.Discover(ctx, issuer.KubernetesID); err != nil {
		t.Fatal(err)
	}
	own, err := r.admin.Auth().Token().LookupWithContext(ctx, strings.TrimSpace(readFile(t, r.env.tokenFile)))
	if err != nil {
		t.Fatal(err)
	}
	var policies []string
	for _, policy := range own.Data["policies"].([]any) {
		policies = append(policies, policy.(string))
	}
	short, err := r.admin.Auth().Token().CreateWithContext(ctx, &vaultapi.TokenCreateRequest{Policies: policies, TTL: "30m", NoParent: true})
	if err != nil {
		t.Fatal(err)
	}
	login := map[string]credential.Lease{issuer.InputName: loginLease(r.env.address, short.Auth.ClientToken, "")}

	var lease credential.Lease
	if _, err = r.h.Issue(ctx, issuer.KubernetesID, r.env.mount, credentialtest.Attempt{
		Inputs: login, MaxTTL: 2 * time.Hour, Parameters: map[string]string{"role": "view", "namespace": "default"}, Lease: &lease,
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(lease.Wipe)
	if left := expiryOf(t, lease).Sub(r.h.Now()); left > 30*time.Minute || left < 20*time.Minute {
		t.Errorf("the lease lasts %v, and the login has half an hour", left)
	}
}

// madeToken makes a token as an administrator does with `vault token create`, with no parent, and revokes it, and with it what it made,
// when the test ends.
func (r *real) madeToken(request vaultapi.TokenCreateRequest) string {
	r.t.Helper()
	request.NoParent = true
	created, err := r.admin.Auth().Token().CreateWithContext(r.t.Context(), &request)
	if err != nil {
		r.t.Fatal(err)
	}
	token := created.Auth.ClientToken
	r.t.Cleanup(func() { _ = r.admin.Auth().Token().RevokeTreeWithContext(context.Background(), token) })
	return token
}

// madePolicy writes a policy as an administrator does, and deletes it when the test ends.
func (r *real) madePolicy(name, rules string) {
	r.t.Helper()
	if err := r.admin.Sys().PutPolicyWithContext(r.t.Context(), name, rules); err != nil {
		r.t.Fatal(err)
	}
	r.t.Cleanup(func() { _ = r.admin.Sys().DeletePolicyWithContext(context.Background(), name) })
}

// leasesOfView is how many leases Vault holds for the role view of the engine.
func (r *real) leasesOfView() int {
	r.t.Helper()
	listed, err := r.admin.Logical().ListWithContext(r.t.Context(), "sys/leases/lookup/"+r.env.mount+"/creds/view/")
	if err != nil || listed == nil {
		return 0
	}
	keys, _ := listed.Data["keys"].([]any)
	return len(keys)
}

// issuedFor issues a token of the role view with the login of this token, and says what the host would make of the failure.
func (r *real) issuedFor(token string) (credential.Lease, error) {
	r.t.Helper()
	var lease credential.Lease
	_, err := r.h.Issue(r.t.Context(), issuer.KubernetesID, r.env.mount, credentialtest.Attempt{
		Inputs: map[string]credential.Lease{issuer.InputName: loginLease(r.env.address, token, "")},
		MaxTTL: 2 * time.Hour, Parameters: map[string]string{"role": "view", "namespace": "default"}, Lease: &lease,
	})
	r.t.Cleanup(lease.Wipe)
	return lease, err
}

// A token made without Vault's default policy (`vault token create -no-default-policy`) may do only what its policy says, which is not
// the lookup of itself unless the policy says so, and the plugin needs that lookup to say how long a lease may last. Vault refuses it as
// it refuses any request that a policy does not allow, and the host is to be told that access is required: a person grants it, and the
// login is left as it is. It is not a token that Vault does not know, which is a sign-in.
func TestIntegrationStandardATokenMadeWithoutTheDefaultPolicyNeedsAccessToLookItselfUpAndIsNotASignIn(t *testing.T) {
	r := newReal(t, issuer.Standard)
	if _, err := r.h.Discover(t.Context(), issuer.KubernetesID); err != nil {
		t.Fatal(err)
	}
	grants := fmt.Sprintf(`
path "%[1]s/roles/*" { capabilities = ["read"] }
path "%[1]s/config"  { capabilities = ["read"] }
path "%[1]s/creds/*" { capabilities = ["create", "update"] }
`, r.env.mount)
	r.madePolicy("omniview-test-without-lookup", grants)
	r.madePolicy("omniview-test-with-lookup", grants+"path \"auth/token/lookup-self\" { capabilities = [\"read\"] }\n")
	without := r.madeToken(vaultapi.TokenCreateRequest{Policies: []string{"omniview-test-without-lookup"}, NoDefaultPolicy: true, TTL: "30m"})
	with := r.madeToken(vaultapi.TokenCreateRequest{Policies: []string{"omniview-test-with-lookup"}, NoDefaultPolicy: true, TTL: "30m"})

	made := r.leasesOfView()
	_, err := r.issuedFor(without)
	if got := seen(err); got != "access required" || slotOf(err) != issuer.InputName {
		t.Fatalf("a token that may not look itself up: %q (%v), the failure names the input %q", got, err, slotOf(err))
	}
	if now := r.leasesOfView(); now != made {
		t.Errorf("Vault made %d leases for a token whose life is not known", now-made)
	}
	if !strings.Contains(r.log.text(), "auth/token/lookup-self") {
		t.Errorf("the log does not say what to grant:\n%s", r.log.text())
	}

	// The token of a policy that allows the lookup makes the lease, which lasts no longer than the token, and the cluster accepts it.
	lease, err := r.issuedFor(with)
	if err != nil {
		t.Fatalf("a token that may look itself up: %v", err)
	}
	if left := expiryOf(t, lease).Sub(r.h.Now()); left > 30*time.Minute || left < 20*time.Minute {
		t.Errorf("the lease lasts %v, and the token has half an hour", left)
	}
	if user, status := r.whoami(tokenOf(lease)); status != http.StatusCreated || !strings.HasPrefix(user, "system:serviceaccount:default:v-token-") {
		t.Errorf("the cluster says %q (%d)", user, status)
	}
	for _, token := range []string{without, with, tokenOf(lease)} {
		if strings.Contains(r.log.text(), token) {
			t.Error("the log holds a token")
		}
	}
}

// A token that Vault does not know is a sign-in, however it came to be unknown, and Vault says so in the same words each time: the token
// was never made, it was revoked, or it has expired. The plugin reads those words to tell it from a policy that refuses the lookup.
func TestIntegrationStandardATokenThatVaultDoesNotKnowIsASignInWhetherNeverMadeRevokedOrExpired(t *testing.T) {
	r := newReal(t, issuer.Standard)
	ctx := t.Context()
	if _, err := r.h.Discover(ctx, issuer.KubernetesID); err != nil {
		t.Fatal(err)
	}
	revoked := r.madeToken(vaultapi.TokenCreateRequest{TTL: "30m"})
	if err := r.admin.Auth().Token().RevokeTreeWithContext(ctx, revoked); err != nil {
		t.Fatal(err)
	}
	expired := r.madeToken(vaultapi.TokenCreateRequest{TTL: "2s"})
	for deadline := time.Now().Add(15 * time.Second); ; time.Sleep(250 * time.Millisecond) {
		if secret, err := r.admin.Auth().Token().LookupWithContext(ctx, expired); err != nil || secret == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the token did not expire")
		}
	}

	made := r.leasesOfView()
	for name, token := range map[string]string{"never made": "hvs.a-token-that-vault-never-made", "revoked": revoked, "expired": expired} {
		if _, err := r.issuedFor(token); seen(err) != "sign-in required" || slotOf(err) != issuer.InputName {
			t.Errorf("a token that was %s: %q (%v), the failure names the input %q", name, seen(err), err, slotOf(err))
		}
	}
	if now := r.leasesOfView(); now != made {
		t.Errorf("Vault made %d leases for tokens that it does not know", now-made)
	}
	// Each was refused at the lookup of the token, which is what says that Vault does not know it, and none was a login that ends too soon.
	if got := strings.Count(r.log.text(), "Vault did not answer the lookup of the token of the login"); got != 3 {
		t.Errorf("the lookup of the token was refused %d times, want 3:\n%s", got, r.log.text())
	}
}
