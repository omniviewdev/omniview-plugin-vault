//go:build integration

package issuer_test

// These tests run the plugin's issuers against a real Vault server, whose Kubernetes secrets engine is attached to a real kind
// cluster: no part of what they check is faked. They are skipped unless the environment is up and described to them:
//
//	hack/env.sh up
//	eval "$(hack/env.sh env)"
//	go test -tags integration ./pkg/issuer -run Integration -count=1 -v
//	hack/env.sh down
//
// (`make integration` does the middle two steps.) The SDK's test host stands in for Omniview, so that the plugin is called through
// the SDK's real transports; the Vault server, the Kubernetes API server and every token are the real ones.

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	vaultapi "github.com/hashicorp/vault/api"

	"github.com/omniviewdev/plugin-sdk/pkg/credential"
	"github.com/omniviewdev/plugin-sdk/pkg/credential/credentialtest"

	"github.com/omniviewdev/omniview-plugin-vault/pkg/config"
	"github.com/omniviewdev/omniview-plugin-vault/pkg/issuer"
	"github.com/omniviewdev/omniview-plugin-vault/pkg/vault"
)

// environment describes the running environment (hack/env.sh env).
type environment struct {
	address, caCert, tokenFile, deniedFile, rootFile, mount, host, clusterCA string
}

func realEnvironment(t *testing.T) environment {
	t.Helper()
	if os.Getenv("OMNIVIEW_VAULT_INTEGRATION") != "1" {
		t.Skip("the local environment is not up: run hack/env.sh up and eval \"$(hack/env.sh env)\"")
	}
	need := func(name string) string {
		value := os.Getenv(name)
		if value == "" {
			t.Fatalf("%s is not set: eval \"$(hack/env.sh env)\"", name)
		}
		return value
	}
	return environment{
		address: need("OMNIVIEW_VAULT_ADDR"), caCert: need("OMNIVIEW_VAULT_CACERT"), tokenFile: need("OMNIVIEW_VAULT_TOKEN_FILE"),
		deniedFile: need("OMNIVIEW_VAULT_DENIED_TOKEN_FILE"), rootFile: need("OMNIVIEW_VAULT_ROOT_TOKEN_FILE"), mount: need("OMNIVIEW_VAULT_MOUNT"),
		host: need("OMNIVIEW_VAULT_KUBERNETES_HOST"), clusterCA: need("OMNIVIEW_VAULT_KUBERNETES_CA"),
	}
}

// real is the plugin's issuers mounted behind the SDK's transports, in front of the real Vault.
type real struct {
	t       *testing.T
	env     environment
	log     *recorder
	issuers []credential.Issuer
	h       *credentialtest.Harness
	admin   *vaultapi.Client
	kube    *http.Client

	mu       sync.Mutex
	settings config.Settings
}

// current is what the plugin reads of its settings at each call.
func (r *real) current() config.Settings {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.settings
	s.Mounts = slices.Clone(s.Mounts)
	s.KubernetesAudience = maps.Clone(s.KubernetesAudience)
	return s
}

// change changes the settings, between two calls.
func (r *real) change(change func(*config.Settings)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	change(&r.settings)
}

// login is the Vault login that the host gives the issuers of the Standard profile as their input: the address of the development server
// and the token that the plugin signs in with.
func (r *real) login() map[string]credential.Lease {
	r.t.Helper()
	token, err := os.ReadFile(r.env.tokenFile)
	if err != nil {
		r.t.Fatal(err)
	}
	return map[string]credential.Lease{issuer.InputName: loginLease(r.env.address, strings.TrimSpace(string(token)), "")}
}

func newReal(t *testing.T, profile issuer.Profile) *real {
	t.Helper()
	env := realEnvironment(t)
	r := &real{t: t, env: env, log: &recorder{}}
	r.settings = config.Defaults()
	r.settings.Address, r.settings.CACert, r.settings.TokenFile, r.settings.Mounts = env.address, env.caCert, env.tokenFile, []string{env.mount}
	// The kind cluster is at a loopback address, which the plugin does not take for one that every client uses: it is said, as a person
	// whose kubeconfig reaches the cluster there would say it.
	r.settings.KubernetesAudience = map[string]credential.Claim{env.mount: origin(t, env.host)}
	connector := &config.Connector{Env: func(string) string { return "" }}
	// The test host's clock stands still, as the SDK's does, but it starts at the real time, because the cluster's clock is the real one.
	r.issuers = issuer.All(issuer.Deps{Settings: r.current, Client: connector.Client, Login: connector.Login, Now: func() time.Time { return r.h.Now() }, Log: r.log}, profile)
	options := []credentialtest.Option{credentialtest.WithStartTime(time.Now())}
	if profile == issuer.Basic {
		options = append(options, onlyWhatOmniviewOffers)
	}
	r.h = credentialtest.Mount(t, "vault", credential.PluginOpts{Types: issuer.Types(profile), Issuers: r.issuers, Slots: nil}, options...)

	// An administrator's client (the root token) sets things up and cleans up. The plugin never has it.
	apiConfig := vaultapi.DefaultConfig()
	apiConfig.Address = env.address
	if err := apiConfig.ConfigureTLS(&vaultapi.TLSConfig{CACert: env.caCert}); err != nil {
		t.Fatal(err)
	}
	var err error
	if r.admin, err = vaultapi.NewClient(apiConfig); err != nil {
		t.Fatal(err)
	}
	r.admin.SetToken(strings.TrimSpace(readFile(t, env.rootFile)))
	t.Cleanup(func() {
		// Whatever a test leaves is revoked, so that the cluster does not keep service accounts that nothing refers to.
		_ = r.admin.Sys().RevokePrefix(env.mount + "/creds")
	})

	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(readFile(t, env.clusterCA))) {
		t.Fatal("the cluster's certificate authority holds no certificate")
	}
	r.kube = &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}
	return r
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(content)
}

func (r *real) useToken(token string) {
	r.t.Helper()
	// The settings name a token file; a copy of it with another token is how the token that the plugin signs in with is changed.
	file := r.t.TempDir() + "/token"
	if err := os.WriteFile(file, []byte(token), 0o600); err != nil {
		r.t.Fatal(err)
	}
	r.change(func(s *config.Settings) { s.TokenFile = file })
}

// call makes a request of the Kubernetes API server with only the token: no client certificate, and none of the kubeconfig.
func (r *real) call(token, method, path string, body any) (int, []byte) {
	r.t.Helper()
	var reader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			r.t.Fatal(err)
		}
		reader = bytes.NewReader(encoded)
	}
	request, err := http.NewRequestWithContext(r.t.Context(), method, r.env.host+path, reader)
	if err != nil {
		r.t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response, err := r.kube.Do(request)
	if err != nil {
		r.t.Fatal(err)
	}
	defer response.Body.Close()
	answer, _ := io.ReadAll(response.Body)
	return response.StatusCode, answer
}

// whoami is what the cluster says the token is (what `kubectl auth whoami` asks), or the status if it does not accept it.
func (r *real) whoami(token string) (string, int) {
	r.t.Helper()
	status, answer := r.call(token, http.MethodPost, "/apis/authentication.k8s.io/v1/selfsubjectreviews",
		map[string]any{"apiVersion": "authentication.k8s.io/v1", "kind": "SelfSubjectReview"})
	if status != http.StatusCreated && status != http.StatusOK {
		return "", status
	}
	var review struct {
		Status struct {
			UserInfo struct {
				Username string `json:"username"`
			} `json:"userInfo"`
		} `json:"status"`
	}
	if err := json.Unmarshal(answer, &review); err != nil {
		r.t.Fatal(err)
	}
	return review.Status.UserInfo.Username, status
}

// eventually waits for the condition, which the cluster takes a moment to make true after Vault has deleted a service account.
func eventually(t *testing.T, within time.Duration, what string, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(within)
	for !condition() {
		if time.Now().After(deadline) {
			t.Fatalf("after %v: %s", within, what)
		}
		time.Sleep(250 * time.Millisecond)
	}
}

// claims are the times that the cluster put in the token it made.
func claims(t *testing.T, token string) (issuedAt, expires time.Time) {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatal("the token is not a JWT")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var c struct {
		Issued  int64 `json:"iat"`
		Expires int64 `json:"exp"`
	}
	if err = json.Unmarshal(payload, &c); err != nil {
		t.Fatal(err)
	}
	return time.Unix(c.Issued, 0), time.Unix(c.Expires, 0)
}

func TestIntegrationIssueUseExpireAndRevoke(t *testing.T) {
	for _, profile := range []issuer.Profile{issuer.Basic, issuer.Extended} {
		t.Run(string(profile), func(t *testing.T) {
			r := newReal(t, profile)
			ctx := t.Context()

			// The roles that Vault offers, with the cluster that its engine is attached to.
			candidates, err := r.h.Discover(ctx, issuer.KubernetesID)
			if err != nil {
				t.Fatal(err)
			}
			want := []string{r.env.mount + "/creds/edit", r.env.mount + "/creds/existing", r.env.mount + "/creds/view"}
			if profile == issuer.Basic {
				want = []string{
					r.env.mount + "/creds/edit", r.env.mount + "/creds/edit?cluster_role_binding=true", r.env.mount + "/creds/existing",
					r.env.mount + "/creds/view", r.env.mount + "/creds/view?cluster_role_binding=true",
				}
			}
			if !slices.Equal(keys(candidates), want) {
				t.Fatalf("candidates %q, want %q", keys(candidates), want)
			}
			if claim := candidates[0].Metadata.TargetClaims; len(claim) != 1 || claim[0] != origin(t, r.env.host) {
				t.Fatalf("the target of a candidate is %v, the cluster's address is %s", claim, r.env.host)
			}

			// Issue a token for the role `view`, in the namespace `default`, for at most an hour (the host's default).
			var lease credential.Lease
			result, err := r.h.Issue(ctx, issuer.KubernetesID, r.env.mount+"/creds/view", credentialtest.Attempt{MaxTTL: time.Hour, Lease: &lease})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(lease.Wipe)
			token := tokenOf(lease)
			if profile == issuer.Extended {
				if audience := r.h.Audience(result); len(audience) != 1 || audience[0] != origin(t, r.env.host) {
					t.Errorf("the audience the issuer attests is %v, the cluster is %s", audience, r.env.host)
				}
			}

			// The real cluster accepts it, as the service account that Vault made, and the role's permissions are what it can do.
			user, status := r.whoami(token)
			if status != http.StatusCreated || !strings.HasPrefix(user, "system:serviceaccount:default:v-token-") {
				t.Fatalf("the cluster says %q (%d)", user, status)
			}
			if got, _ := r.call(token, http.MethodGet, "/api/v1/namespaces/default/pods", nil); got != http.StatusOK {
				t.Errorf("the role `view` reads pods in its namespace: %d", got)
			}
			if got, _ := r.call(token, http.MethodGet, "/api/v1/namespaces", nil); got != http.StatusForbidden {
				t.Errorf("the role is bound in one namespace, so listing the cluster's namespaces is forbidden: %d", got)
			}

			// Expiry: the lease ends no later than the token does, and not long before: the cap is 1h, and the plugin asks for 3599s.
			issuedAt, expires := claims(t, token)
			if life := expires.Sub(issuedAt); life != 3599*time.Second {
				t.Errorf("the token lives %v", life)
			}
			end := expiryOf(t, lease)
			if end.After(expires) || expires.Sub(end) > 15*time.Second {
				t.Errorf("the lease expires at %v and the token at %v", end, expires)
			}
			if remaining := time.Until(end); remaining < 3500*time.Second || remaining > 3600*time.Second {
				t.Errorf("the lease has %v left", remaining)
			}

			// Renewal: what Vault says of the lease it made, and what asking it to renew does. The Kubernetes engine's leases are not renewable.
			leaseID := onlyLease(t, r)
			if lease.Renewable {
				t.Error("the lease is renewable, which no lease of this engine is")
			}
			info, err := r.admin.Sys().LookupWithContext(ctx, leaseID)
			if err != nil || info.Data["renewable"] != false {
				t.Errorf("Vault's lookup of the lease: %v, %v", info, err)
			}
			if ttl, _ := info.Data["ttl"].(json.Number); ttl == "" {
				t.Error("Vault says nothing of the lease's ttl")
			}
			client := vaultClient(t, r)
			_, err = client.Renew(ctx, leaseID, time.Hour)
			var refused *vault.Error
			if !errors.As(err, &refused) || refused.Status != http.StatusBadRequest || !strings.Contains(refused.Error(), "not renewable") {
				t.Errorf("renewing: %v", err)
			}
			if _, err = r.h.Renew(ctx, result, credentialtest.Attempt{MaxTTL: time.Hour}); err == nil {
				t.Error("the SDK let a lease that cannot be renewed be renewed")
			}

			// The same role in the whole cluster.
			clusterKey := r.env.mount + "/creds/view?cluster_role_binding=true"
			var clusterLease credential.Lease
			attempt := credentialtest.Attempt{MaxTTL: time.Hour, Lease: &clusterLease}
			if profile == issuer.Extended {
				clusterKey, attempt.Parameters = r.env.mount+"/creds/view", map[string]string{"cluster_role_binding": "true"}
			}
			if _, err = r.h.Issue(ctx, issuer.KubernetesID, clusterKey, attempt); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(clusterLease.Wipe)
			if got, _ := r.call(tokenOf(clusterLease), http.MethodGet, "/api/v1/namespaces", nil); got != http.StatusOK {
				t.Errorf("bound in the whole cluster, the token lists namespaces: %d", got)
			}

			if profile == issuer.Basic {
				return // The leases end of themselves: the Basic profile declares no revocation, and there is nothing more to ask of it.
			}

			// Revoke: Vault deletes the service account when it answers, and the cluster stops accepting the token.
			observed, err := r.h.Revoke(ctx, result)
			if err != nil || observed.Outcome != credential.ObservationRevoked {
				t.Fatalf("Revoke = %+v, %v", observed, err)
			}
			if _, err = r.admin.Sys().LookupWithContext(ctx, leaseID); err == nil {
				t.Error("Vault still knows the lease it revoked")
			}
			eventually(t, 30*time.Second, "the cluster still accepts a token that Vault revoked", func() bool {
				_, status := r.whoami(token)
				return status == http.StatusUnauthorized
			})
			// Revoking what is gone is not an error, and the other lease is not touched by it.
			if _, status := r.whoami(tokenOf(clusterLease)); status != http.StatusCreated {
				t.Errorf("the other token: %d", status)
			}
			r.noTokensInTheLog(token, tokenOf(clusterLease))
		})
	}
}

func (r *real) noTokensInTheLog(tokens ...string) {
	r.t.Helper()
	logged := r.log.text()
	for _, token := range append(tokens, strings.TrimSpace(readFile(r.t, r.env.tokenFile))) {
		if strings.Contains(logged, token) {
			r.t.Error("the log holds a token")
		}
	}
	if !strings.Contains(logged, "issued a Kubernetes service account token") {
		r.t.Errorf("the plugin says nothing of what it did:\n%s", logged)
	}
}

// onlyLease is the ID of the one lease that Vault holds for the engine's roles right now.
func onlyLease(t *testing.T, r *real) string {
	t.Helper()
	var found []string
	for _, role := range []string{"view", "edit"} {
		listed, err := r.admin.Logical().ListWithContext(t.Context(), "sys/leases/lookup/"+r.env.mount+"/creds/"+role+"/")
		if err != nil || listed == nil {
			continue
		}
		keys, _ := listed.Data["keys"].([]any)
		for _, key := range keys {
			found = append(found, fmt.Sprintf("%s/creds/%s/%s", r.env.mount, role, key))
		}
	}
	if len(found) == 0 {
		t.Fatal("Vault holds no lease")
	}
	return found[0]
}

func vaultClient(t *testing.T, r *real) *vault.Client {
	t.Helper()
	client, err := vault.New(vault.Config{Address: r.env.address, CACert: r.env.caCert}, strings.TrimSpace(readFile(t, r.env.tokenFile)))
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func TestIntegrationRefusalsReachTheHostAsTheirClasses(t *testing.T) {
	r := newReal(t, issuer.Extended)
	ctx := t.Context()
	if _, err := r.h.Discover(ctx, issuer.KubernetesID); err != nil {
		t.Fatal(err)
	}
	issue := func(key string, parameters map[string]string) error {
		var lease credential.Lease
		defer lease.Wipe()
		_, err := r.h.Issue(ctx, issuer.KubernetesID, key, credentialtest.Attempt{MaxTTL: time.Hour, Parameters: parameters, Lease: &lease})
		return err
	}
	view, edit := r.env.mount+"/creds/view", r.env.mount+"/creds/edit"

	// What Vault refuses as a bad request: a namespace that the role does not allow. Asking again would not help.
	if got := seen(issue(edit, map[string]string{"namespace": "kube-system"})); got != "refused for good" {
		t.Errorf("a namespace that the role does not allow: %q", got)
	}
	// What Vault answers with a failure of its own, though the cause is the request: a namespace that is not in the cluster. It is
	// asked again after a wait, and nothing is made.
	if got := seen(issue(view, map[string]string{"namespace": "no-such-namespace"})); got != "unavailable" {
		t.Errorf("a namespace that does not exist: %q", got)
	}
	// A role that has gone.
	if _, err := r.admin.Logical().WriteWithContext(ctx, r.env.mount+"/roles/short-lived", map[string]any{"allowed_kubernetes_namespaces": "*", "kubernetes_role_name": "view", "kubernetes_role_type": "ClusterRole"}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.h.Discover(ctx, issuer.KubernetesID); err != nil {
		t.Fatal(err)
	}
	if _, err := r.admin.Logical().DeleteWithContext(ctx, r.env.mount+"/roles/short-lived"); err != nil {
		t.Fatal(err)
	}
	if got := seen(issue(r.env.mount+"/creds/short-lived", nil)); got != "not configured" {
		t.Errorf("a role that was deleted: %q", got)
	}

	// The token that the plugin signs in with: a policy that allows nothing of this, and a token that Vault does not know.
	r.useToken(strings.TrimSpace(readFile(t, r.env.deniedFile)))
	if got := seen(issue(view, nil)); got != "access required" {
		t.Errorf("a token whose policy does not allow: %q", got)
	}
	if _, err := r.h.Discover(ctx, issuer.KubernetesID); seen(err) != "access required" {
		t.Errorf("discovery with that token: %q (%v)", seen(err), err)
	}
	r.useToken("hvs.not-a-token-vault-has-made")
	if got := seen(issue(view, nil)); got != "sign-in required" {
		t.Errorf("a token that Vault does not know: %q", got)
	}
	r.useToken("")
	if got := seen(issue(view, nil)); got != "sign-in required" {
		t.Errorf("no token: %q", got)
	}

	// A Vault that cannot be reached, and one whose certificate is not trusted.
	r.useToken(strings.TrimSpace(readFile(t, r.env.tokenFile)))
	trusted := r.current()
	r.change(func(s *config.Settings) { s.Address = "https://127.0.0.1:1" })
	if got := seen(issue(view, nil)); got != "unavailable" {
		t.Errorf("a Vault that is not there: %q", got)
	}
	r.change(func(s *config.Settings) { *s = trusted; s.CACert = r.env.clusterCA }) // The wrong authority: Vault's certificate is not signed by it.
	if got := seen(issue(view, nil)); got != "unavailable" {
		t.Errorf("a certificate that is not trusted: %q", got)
	}
	r.change(func(s *config.Settings) { *s = trusted })
	if got := issue(view, nil); got != nil {
		t.Errorf("with the right settings again: %v", got)
	}
	r.noTokensInTheLogOnly()
}

func (r *real) noTokensInTheLogOnly() {
	r.t.Helper()
	logged := r.log.text()
	for _, file := range []string{r.env.tokenFile, r.env.deniedFile, r.env.rootFile} {
		if token := strings.TrimSpace(readFile(r.t, file)); strings.Contains(logged, token) {
			r.t.Errorf("the log holds the token of %s", file)
		}
	}
}

// A cap that a Kubernetes token cannot live within is refused by the plugin before Vault is asked, where Vault would answer with
// an error of its own that is not the cause.
func TestIntegrationACapBelowTheLeastTokenLifeIsRefusedBeforeAnythingIsMade(t *testing.T) {
	r := newReal(t, issuer.Extended)
	if _, err := r.h.Discover(t.Context(), issuer.KubernetesID); err != nil {
		t.Fatal(err)
	}
	_, err := r.h.Issue(t.Context(), issuer.KubernetesID, r.env.mount+"/creds/view", credentialtest.Attempt{MaxTTL: 5 * time.Minute})
	if got := seen(err); got != "refused for good" {
		t.Fatalf("the host sees %q (%v)", got, err)
	}
	listed, _ := r.admin.Logical().ListWithContext(context.Background(), "sys/leases/lookup/"+r.env.mount+"/creds/view/")
	if listed != nil {
		t.Errorf("a lease was made: %v", listed.Data)
	}
}

// leasesOf are the IDs of the leases that Vault holds for the role.
func leasesOf(t *testing.T, r *real, role string) []string {
	t.Helper()
	listed, err := r.admin.Logical().ListWithContext(t.Context(), "sys/leases/lookup/"+r.env.mount+"/creds/"+role+"/")
	if err != nil {
		t.Fatal(err)
	}
	if listed == nil {
		return nil
	}
	var found []string
	names, _ := listed.Data["keys"].([]any)
	for _, name := range names {
		found = append(found, fmt.Sprintf("%s/creds/%s/%s", r.env.mount, role, name))
	}
	return found
}

// A role for a service account that already exists: when its lease is revoked, Vault has nothing to delete, and the token is good
// until it expires. The plugin must not say that it revoked it.
func TestIntegrationRevokingTheTokenOfAnExistingServiceAccountIsNotClaimed(t *testing.T) {
	r := newReal(t, issuer.Extended)
	ctx := t.Context()
	if _, err := r.h.Discover(ctx, issuer.KubernetesID); err != nil {
		t.Fatal(err)
	}
	var lease credential.Lease
	result, err := r.h.Issue(ctx, issuer.KubernetesID, r.env.mount+"/creds/existing", credentialtest.Attempt{MaxTTL: time.Hour, Lease: &lease})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(lease.Wipe)
	token := tokenOf(lease)
	if user, status := r.whoami(token); status != http.StatusCreated || user != "system:serviceaccount:default:ci" {
		t.Fatalf("the cluster says %q (%d): the token is of the service account that was there already", user, status)
	}

	observed, err := r.h.Revoke(ctx, result)
	if err != nil || observed.Outcome != credential.ObservationUnknown {
		t.Fatalf("Revoke = %+v, %v: the token is not ended by it, and the plugin cannot say that it is", observed, err)
	}
	if got := r.log.text(); strings.Contains(got, token) {
		t.Error("the log holds the token")
	}

	// Nothing that Vault does with the lease ends the token: revoked in Vault, and revoked before the answer, it is still accepted
	// well after the time that the cluster takes to stop accepting the token of a service account that Vault deleted.
	leases := leasesOf(t, r, "existing")
	if len(leases) != 1 {
		t.Fatalf("Vault holds %d leases for the role: %q", len(leases), leases)
	}
	if _, err = r.admin.Logical().WriteWithContext(ctx, "sys/leases/revoke", map[string]any{"lease_id": leases[0], "sync": true}); err != nil {
		t.Fatal(err)
	}
	if left := leasesOf(t, r, "existing"); len(left) != 0 {
		t.Fatalf("Vault still holds the lease it revoked: %q", left)
	}
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(time.Second) {
		if _, status := r.whoami(token); status != http.StatusCreated {
			t.Fatalf("the cluster stopped accepting the token after Vault revoked its lease (%d)", status)
		}
	}
}

// Vault reaches the kind cluster at a loopback address, which no client elsewhere could use for it: the plugin does not attest it as the
// audience of the tokens unless the settings say where the cluster is reached.
func TestIntegrationAClusterAtALoopbackAddressIsNotAttestedUnlessTheSettingsSayWhereItIsReached(t *testing.T) {
	r := newReal(t, issuer.Extended)
	ctx := t.Context()
	engine, err := r.admin.Logical().ReadWithContext(ctx, r.env.mount+"/config")
	if err != nil || engine == nil || engine.Data["kubernetes_host"] != r.env.host {
		t.Fatalf("the engine's address for the cluster: %v, %v", engine, err)
	}
	attested := func() ([]credential.Claim, credentialtest.IssuerResult) {
		candidates, err := r.h.Discover(ctx, issuer.KubernetesID)
		if err != nil {
			t.Fatal(err)
		}
		var named []credential.Claim
		for _, c := range candidates {
			named = append(named, c.Metadata.TargetClaims...)
		}
		var lease credential.Lease
		result, err := r.h.Issue(ctx, issuer.KubernetesID, r.env.mount+"/creds/view", credentialtest.Attempt{MaxTTL: time.Hour, Lease: &lease})
		if err != nil {
			t.Fatal(err)
		}
		lease.Wipe()
		return named, result
	}

	// What a person says is what is attested, by each candidate and by the lease.
	named, result := attested()
	if len(named) == 0 || len(r.h.Audience(result)) != 1 || r.h.Audience(result)[0] != origin(t, r.env.host) {
		t.Errorf("with the setting: the candidates name %v and the lease %v", named, r.h.Audience(result))
	}
	for _, claim := range named {
		if claim != origin(t, r.env.host) {
			t.Errorf("a candidate names %v", claim)
		}
	}

	// Without it, nothing is attested: the host pins the first address that the Kubernetes plugin reports instead.
	r.change(func(s *config.Settings) { s.KubernetesAudience = nil })
	named, result = attested()
	if len(named) != 0 || len(r.h.Audience(result)) != 0 {
		t.Errorf("without the setting: the candidates name %v and the lease %v", named, r.h.Audience(result))
	}
}
