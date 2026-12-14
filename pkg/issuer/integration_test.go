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
// the SDK's real transports; the Vault server, the Kubernetes API server and every token are the real ones. It stands in for the host that
// negotiated the revocation handle, which names a lease to Revoke by the handle that the plugin gave with it, or, where a test says so, for
// the host that was built before it, which names it by the state. What the SDK's test host cannot do, call a Revoke with the login that a
// host gives it as the input, is done by the rig, which makes the revocation of the issuer that the SDK reaches with the login of the
// environment (see issuer.RevokeWith).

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
	"os/exec"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	vaultapi "github.com/hashicorp/vault/api"

	"github.com/omniviewdev/plugin-sdk/pkg/credential"
	"github.com/omniviewdev/plugin-sdk/pkg/credential/credentialtest"
	"github.com/omniviewdev/plugin-sdk/pkg/credential/protocol"

	"github.com/omniviewdev/omniview-plugin-vault/pkg/config"
	"github.com/omniviewdev/omniview-plugin-vault/pkg/issuer"
	"github.com/omniviewdev/omniview-plugin-vault/pkg/vault"
)

// environment describes the running environment (hack/env.sh env).
type environment struct {
	address, caCert, tokenFile, deniedFile, rootFile, mount, host, clusterCA, kubeconfig string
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
		host: need("OMNIVIEW_VAULT_KUBERNETES_HOST"), clusterCA: need("OMNIVIEW_VAULT_KUBERNETES_CA"), kubeconfig: need("OMNIVIEW_VAULT_KUBECONFIG"),
	}
}

// real is the plugin's issuers mounted behind the SDK's transports, in front of the real Vault. Like the rig of the unit tests it mounts the
// host that negotiated the revocation handle, unless it is asked for the one that was built before it.
type real struct {
	t       *testing.T
	env     environment
	log     *recorder
	deps    issuer.Deps
	issuers []credential.Issuer
	h       *credentialtest.Harness
	admin   *vaultapi.Client
	kube    *http.Client
	// handles says whether the host negotiated the revocation handle.
	handles bool

	mu       sync.Mutex
	settings config.Settings

	keptMu sync.Mutex
	kept   []given
	sent   []held
}

// realHost changes the host that a real rig mounts.
type realHost func(*real)

// onOldRealHost mounts the host that was built before the revocation handle, which names a lease to Revoke by the state.
func onOldRealHost(r *real) { r.handles = false }

// onNewRealHost mounts the host that negotiated the revocation handle, which is what the Standard profile has by default.
func onNewRealHost(r *real) { r.handles = true }

// onEachRealHost runs the test on the two hosts that the Standard profile meets.
func onEachRealHost(t *testing.T, test func(t *testing.T, host ...realHost)) {
	t.Helper()
	t.Run("a host that negotiated the revocation handle", func(t *testing.T) { test(t, onNewRealHost) })
	t.Run("a host built before the revocation handle", func(t *testing.T) { test(t, onOldRealHost) })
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
	return map[string]credential.Lease{issuer.InputName: r.loginAt(r.env.address)}
}

// loginAt is a login for the server at the address, with the token that the plugin signs in with.
func (r *real) loginAt(address string) credential.Lease {
	r.t.Helper()
	return loginLease(address, strings.TrimSpace(readFile(r.t, r.env.tokenFile)), "")
}

func newReal(t *testing.T, profile issuer.Profile, hosts ...realHost) *real {
	t.Helper()
	env := realEnvironment(t)
	r := &real{t: t, env: env, log: &recorder{}, handles: profile == issuer.Standard}
	for _, host := range hosts {
		host(r)
	}
	r.settings = config.Defaults()
	r.settings.Address, r.settings.CACert, r.settings.TokenFile, r.settings.Mounts = env.address, env.caCert, env.tokenFile, []string{env.mount}
	// The kind cluster is at a loopback address, which the plugin does not take for one that every client uses: it is said, as a person
	// whose kubeconfig reaches the cluster there would say it.
	r.settings.KubernetesAudience = map[string]credential.Claim{env.mount: origin(t, env.host)}
	connector := &config.Connector{Env: func(string) string { return "" }}
	// The test host's clock stands still, as the SDK's does, but it starts at the real time, because the cluster's clock is the real one.
	r.deps = issuer.Deps{Settings: r.current, Client: connector.Client, Login: connector.Login, Now: func() time.Time { return r.h.Now() }, Log: r.log}
	r.issuers = r.recording(issuer.All(r.deps, profile))
	options := []credentialtest.Option{credentialtest.WithStartTime(time.Now())}
	if profile == issuer.Basic {
		options = append(options, onlyWhatOmniviewOffers)
	}
	if r.handles {
		options = append(options, credentialtest.WithFeatures(protocol.FeatureRevocationHandle))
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

// recording is the issuers that keep what they give the host with each lease, and note and make the revocations that reach them (see the
// rig of the unit tests, which does the same).
func (r *real) recording(issuers []credential.Issuer) []credential.Issuer {
	out := slices.Clone(issuers)
	for i := range out {
		issue, renew := out[i].Issue, out[i].Renew
		out[i].Issue = func(ctx context.Context, in credential.IssueRequest) (credential.IssueResult, error) {
			result, err := issue(ctx, in)
			r.keep(result)
			return result, err
		}
		out[i].Renew = func(ctx context.Context, op credential.LeaseOperation) (credential.IssueResult, error) {
			result, err := renew(ctx, op)
			r.keep(result)
			return result, err
		}
		if out[i].Revoke != nil {
			out[i].Revoke = func(ctx context.Context, op credential.LeaseOperation) (credential.Observation, error) {
				r.keptMu.Lock()
				r.sent = append(r.sent, held{handle: slices.Clone(op.RevocationHandle), state: slices.Clone(op.IssuerPrivateState)})
				r.keptMu.Unlock()
				return issuer.RevokeWith(ctx, r.deps, op.RevocationHandle, op.IssuerPrivateState, func(context.Context, string) (credential.Lease, error) {
					return r.loginAt(r.env.address), nil
				})
			}
		}
	}
	return out
}

func (r *real) keep(result credential.IssueResult) {
	issued, ok := result.(credential.IssuedLease)
	if !ok {
		return
	}
	r.keptMu.Lock()
	defer r.keptMu.Unlock()
	r.kept = append(r.kept, given{state: slices.Clone(issued.IssuerPrivateState), handle: slices.Clone(issued.RevocationHandle), unrevocable: issued.Unrevocable})
}

// latest is what the issuer gave the host with the lease that it made last.
func (r *real) latest() given {
	r.t.Helper()
	r.keptMu.Lock()
	defer r.keptMu.Unlock()
	if len(r.kept) == 0 {
		r.t.Fatal("the issuer gave the host no lease")
	}
	return r.kept[len(r.kept)-1]
}

// state is the state that the issuer gave the host with the lease that it made last: nothing, when the issuer gave none.
func (r *real) state() []byte { r.t.Helper(); return slices.Clone(r.latest().state) }

// handle is the revocation handle that the issuer gave the host with the lease that it made last: nothing, when the issuer gave none.
func (r *real) handle() []byte { r.t.Helper(); return slices.Clone(r.latest().handle) }

// held is what the host of the rig keeps to name the lease that was made last to Revoke by: its handle where the host negotiated it, and
// its state where it did not.
func (r *real) held() held {
	r.t.Helper()
	if r.handles {
		return held{handle: r.handle()}
	}
	return held{state: r.state()}
}

// revokeCalls are the Revokes that reached an issuer, as they were sent.
func (r *real) revokeCalls() []held {
	r.keptMu.Lock()
	defer r.keptMu.Unlock()
	return slices.Clone(r.sent)
}

// assertNamedAsThisHostDoes checks that a Revoke named its lease as the host of the rig does (see the rig of the unit tests).
func (r *real) assertNamedAsThisHostDoes(call held) {
	r.t.Helper()
	if r.handles && (len(call.handle) == 0 || len(call.state) != 0) {
		r.t.Errorf("a host that negotiated the revocation handle named the lease by a handle of %d bytes and a state of %d bytes", len(call.handle), len(call.state))
	}
	if !r.handles && (len(call.state) == 0 || len(call.handle) != 0) {
		r.t.Errorf("a host built before the revocation handle named the lease by a state of %d bytes and a handle of %d bytes", len(call.state), len(call.handle))
	}
}

// revoke revokes the lease that the host names by what it holds, as a host does that gives the issuer the login that the plugin signs in with.
func (r *real) revoke(by held) (credential.Observation, error) {
	r.t.Helper()
	return r.revokeAs(by, func() credential.Lease { return r.loginAt(r.env.address) })
}

// revokeAs revokes the lease with the login that the function makes (a new one for each call: an issuer wipes what it is given).
func (r *real) revokeAs(by held, login func() credential.Lease) (credential.Observation, error) {
	r.t.Helper()
	ctx, cancel := context.WithTimeout(r.t.Context(), time.Minute)
	defer cancel()
	return issuer.RevokeWith(ctx, r.deps, by.handle, by.state, func(context.Context, string) (credential.Lease, error) { return login(), nil })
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

// serviceAccountExists asks the cluster, as its administrator, whether the service account is there in the namespace default.
func (r *real) serviceAccountExists(name string) bool {
	r.t.Helper()
	out, err := exec.CommandContext(r.t.Context(), "kubectl", "--kubeconfig", r.env.kubeconfig, "--namespace", "default", "get", "serviceaccount", name, "--output", "name").CombinedOutput()
	switch {
	case err == nil:
		return true
	case strings.Contains(string(out), "NotFound"):
		return false
	}
	r.t.Fatalf("kubectl: %v: %s", err, out)
	return false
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
	var c struct {
		Issued  int64 `json:"iat"`
		Expires int64 `json:"exp"`
	}
	payloadOf(t, token, &c)
	return time.Unix(c.Issued, 0), time.Unix(c.Expires, 0)
}

// serviceAccountOf is the name of the service account that the token is for, from the claims that the cluster put in it.
func serviceAccountOf(t *testing.T, token string) string {
	t.Helper()
	var c struct {
		Subject string `json:"sub"`
	}
	payloadOf(t, token, &c)
	name, found := strings.CutPrefix(c.Subject, "system:serviceaccount:default:")
	if !found {
		t.Fatalf("the token is for %q, which is not a service account of the namespace default", c.Subject)
	}
	return name
}

func payloadOf(t *testing.T, token string, into any) {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatal("the token is not a JWT")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(payload, into); err != nil {
		t.Fatal(err)
	}
}

func TestIntegrationBasicIssuesTokensTheClusterAcceptsAndExpires(t *testing.T) {
	r := newReal(t, issuer.Basic)
	ctx := t.Context()

	// The roles that Vault offers, with the cluster that its engine is attached to.
	candidates, err := r.h.Discover(ctx, issuer.KubernetesID)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		r.env.mount + "/creds/edit", r.env.mount + "/creds/edit?cluster_role_binding=true", r.env.mount + "/creds/existing",
		r.env.mount + "/creds/view", r.env.mount + "/creds/view?cluster_role_binding=true",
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
	var clusterLease credential.Lease
	if _, err = r.h.Issue(ctx, issuer.KubernetesID, r.env.mount+"/creds/view?cluster_role_binding=true", credentialtest.Attempt{MaxTTL: time.Hour, Lease: &clusterLease}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(clusterLease.Wipe)
	if got, _ := r.call(tokenOf(clusterLease), http.MethodGet, "/api/v1/namespaces", nil); got != http.StatusOK {
		t.Errorf("bound in the whole cluster, the token lists namespaces: %d", got)
	}

	// The Basic profile declares no revocation: its leases end of themselves, and the SDK does not ask the issuer.
	if lease.Revocation != credential.TTLBound {
		t.Errorf("revocation %v", lease.Revocation)
	}
	if _, err = r.h.Revoke(ctx, result); err == nil {
		t.Error("the basic profile revoked a lease")
	}
	if _, status = r.whoami(token); status != http.StatusCreated {
		t.Errorf("the token stopped working: %d", status)
	}
	r.noTokensInTheLog(token, tokenOf(clusterLease))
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
		found = append(found, leasesOf(t, r, role)...)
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

// What the settings of the plugin say reaches the host as a class, in the Basic profile, whose issuer signs in with the token of the
// settings (the Standard profile's login has its own tests, which are the same for the class of each refusal).
func TestIntegrationBasicRefusalsReachTheHostAsTheirClasses(t *testing.T) {
	r := newReal(t, issuer.Basic)
	ctx := t.Context()
	if _, err := r.h.Discover(ctx, issuer.KubernetesID); err != nil {
		t.Fatal(err)
	}
	issue := func(key string) error {
		var lease credential.Lease
		defer lease.Wipe()
		_, err := r.h.Issue(ctx, issuer.KubernetesID, key, credentialtest.Attempt{MaxTTL: time.Hour, Lease: &lease})
		return err
	}
	view := r.env.mount + "/creds/view"

	// What Vault answers with a failure of its own, though the cause is the request: a namespace that is not in the cluster. It is
	// asked again after a wait, and nothing is made.
	r.change(func(s *config.Settings) { s.KubernetesNamespace = "no-such-namespace" })
	if got := seen(issue(view)); got != "unavailable" {
		t.Errorf("a namespace that does not exist: %q", got)
	}
	r.change(func(s *config.Settings) { s.KubernetesNamespace = config.DefaultKubernetesNamespace })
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
	if got := seen(issue(r.env.mount + "/creds/short-lived")); got != "not configured" {
		t.Errorf("a role that was deleted: %q", got)
	}

	// The token that the plugin signs in with: a policy that allows nothing of this, and a token that Vault does not know.
	r.useToken(strings.TrimSpace(readFile(t, r.env.deniedFile)))
	if got := seen(issue(view)); got != "access required" {
		t.Errorf("a token whose policy does not allow: %q", got)
	}
	if _, err := r.h.Discover(ctx, issuer.KubernetesID); seen(err) != "access required" {
		t.Errorf("discovery with that token: %q (%v)", seen(err), err)
	}
	r.useToken("hvs.not-a-token-vault-has-made")
	if got := seen(issue(view)); got != "sign-in required" {
		t.Errorf("a token that Vault does not know: %q", got)
	}
	r.useToken("")
	if got := seen(issue(view)); got != "sign-in required" {
		t.Errorf("no token: %q", got)
	}

	// A Vault that cannot be reached, and one whose certificate is not trusted.
	r.useToken(strings.TrimSpace(readFile(t, r.env.tokenFile)))
	trusted := r.current()
	r.change(func(s *config.Settings) { s.Address = "https://127.0.0.1:1" })
	if got := seen(issue(view)); got != "unavailable" {
		t.Errorf("a Vault that is not there: %q", got)
	}
	r.change(func(s *config.Settings) { *s = trusted; s.CACert = r.env.clusterCA }) // The wrong authority: Vault's certificate is not signed by it.
	if got := seen(issue(view)); got != "unavailable" {
		t.Errorf("a certificate that is not trusted: %q", got)
	}
	r.change(func(s *config.Settings) { *s = trusted })
	if got := issue(view); got != nil {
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
	r := newReal(t, issuer.Standard)
	if _, err := r.h.Discover(t.Context(), issuer.KubernetesID); err != nil {
		t.Fatal(err)
	}
	_, err := r.h.Issue(t.Context(), issuer.KubernetesID, r.env.mount, credentialtest.Attempt{Inputs: r.login(), MaxTTL: 5 * time.Minute, Parameters: map[string]string{"role": "view"}})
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
// until it expires. The plugin gives the host no state to revoke it by, and never says that it revoked it.
func TestIntegrationRevokingTheTokenOfAnExistingServiceAccountIsNotClaimed(t *testing.T) {
	r := newReal(t, issuer.Standard)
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
		t.Fatalf("the cluster says %q (%d): the token is of the service account that was there already", user, status)
	}
	if given := r.latest(); len(given.state) != 0 || len(given.handle) != 0 || !given.unrevocable || !r.h.Unrevocable(result) || lease.Renewable {
		t.Fatalf("the host was given %d bytes of state and %d of handle to revoke a token by that revoking ends nothing of, or it is not stated unrevocable, or the lease is renewable: %v",
			len(given.state), len(given.handle), lease.Renewable)
	}

	observed, err := r.h.Revoke(ctx, result)
	if got := revocation(observed, err); got != "unknown" {
		t.Fatalf("Revoke = %+v, %v: the host sees %q; the token is not ended by it, and the plugin cannot say that it is", observed, err, got)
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
	r := newReal(t, issuer.Standard)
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
		result, err := r.h.Issue(ctx, issuer.KubernetesID, r.env.mount, credentialtest.Attempt{
			Inputs: r.login(), MaxTTL: time.Hour, Parameters: map[string]string{"role": "view"}, Lease: &lease,
		})
		if err != nil {
			t.Fatal(err)
		}
		lease.Wipe()
		return named, result
	}

	// What a person says is what is attested, by the candidate and by the lease.
	named, result := attested()
	if len(named) != 1 || named[0] != origin(t, r.env.host) || len(r.h.Audience(result)) != 1 || r.h.Audience(result)[0] != origin(t, r.env.host) {
		t.Errorf("with the setting: the candidates name %v and the lease %v", named, r.h.Audience(result))
	}

	// Without it, nothing is attested: the host pins the first address that the Kubernetes plugin reports instead.
	r.change(func(s *config.Settings) { s.KubernetesAudience = nil })
	named, result = attested()
	if len(named) != 0 || len(r.h.Audience(result)) != 0 {
		t.Errorf("without the setting: the candidates name %v and the lease %v", named, r.h.Audience(result))
	}
}
