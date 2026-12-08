//go:build integration

package issuer_test

// The standard profile against the real stack (see integration_test.go and integration_aws_test.go): a real Vault, whose Kubernetes
// engine is attached to a real kind cluster and whose AWS engine is attached to LocalStack. The role is a parameter of the request,
// and the leases end of themselves.

import (
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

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
	result, err := r.h.Issue(ctx, issuer.KubernetesID, r.env.mount, credentialtest.Attempt{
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
	if _, err = r.h.Issue(ctx, issuer.KubernetesID, r.env.mount, credentialtest.Attempt{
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
	issue := func(role string, extra ...string) error {
		parameters := map[string]string{"role": role}
		for i := 0; i+1 < len(extra); i += 2 {
			parameters[extra[i]] = extra[i+1]
		}
		var lease credential.Lease
		defer lease.Wipe()
		_, err := r.h.Issue(ctx, issuer.KubernetesID, r.env.mount, credentialtest.Attempt{MaxTTL: time.Hour, Parameters: parameters, Lease: &lease})
		return err
	}
	// A role that Vault does not have, and one that a namespace is not allowed in.
	if got := seen(issue("no-such-role")); got != "not configured" {
		t.Errorf("a role that is not there: %q", got)
	}
	if got := seen(issue("edit", "namespace", "kube-system")); got != "refused for good" {
		t.Errorf("a namespace that the role does not allow: %q", got)
	}
	// The token that the plugin signs in with, as in the other profiles: a policy that allows nothing of this, and none.
	r.useToken(strings.TrimSpace(readFile(t, r.env.deniedFile)))
	if got := seen(issue("view")); got != "access required" {
		t.Errorf("a token whose policy does not allow: %q", got)
	}
	r.useToken("")
	if got := seen(issue("view")); got != "sign-in required" {
		t.Errorf("no token: %q", got)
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
	if _, err = r.h.Issue(ctx, issuer.AWSID, e.mount, credentialtest.Attempt{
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
	result, err := r.h.Issue(ctx, issuer.AWSID, e.mount, credentialtest.Attempt{MaxTTL: time.Hour, Parameters: map[string]string{"role": "iam-demo"}, Lease: &iam})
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
	_, err = r.h.Issue(ctx, issuer.AWSID, e.mount, credentialtest.Attempt{MaxTTL: time.Hour, Parameters: map[string]string{"role": "no-such-role"}, Lease: &none})
	if got := seen(err); got != "not configured" {
		t.Errorf("a role that is not there: %q (%v)", got, err)
	}
	for _, line := range strings.Split(r.log.text(), "\n") {
		if strings.Contains(line, secretKey) || strings.Contains(line, session) && session != "" {
			t.Fatal("the log holds a credential")
		}
	}
}
