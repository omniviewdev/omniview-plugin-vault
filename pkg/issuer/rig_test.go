package issuer_test

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/omniviewdev/plugin-sdk/pkg/credential"
	"github.com/omniviewdev/plugin-sdk/pkg/credential/credentialtest"
	"github.com/omniviewdev/plugin-sdk/pkg/credential/protocol"
	"github.com/omniviewdev/plugin-sdk/pkg/utils/timeutil"

	"github.com/omniviewdev/omniview-plugin-vault/pkg/config"
	"github.com/omniviewdev/omniview-plugin-vault/pkg/issuer"
	"github.com/omniviewdev/omniview-plugin-vault/pkg/vault/vaulttest"
)

const (
	// issuerToken is the token that the plugin signs in to the fake Vault with.
	issuerToken = "hvs.issuer-token-for-the-tests"
	// clusterOrigin is where the fake engine says its cluster is: an address that clients anywhere would use, so that it is attested.
	clusterOrigin = "https://api.k8s.example.com:6443"
	mount         = "kubernetes"
)

// recorder is the plugin's logger in a test: it keeps everything that it is told, so that a test can look for what must never be in it.
type recorder struct {
	mu    sync.Mutex
	lines []string
}

func (r *recorder) record(level, message string, keyValues []any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.lines = append(r.lines, level+" "+message+" "+fmt.Sprint(keyValues...))
}

func (r *recorder) Debugw(_ context.Context, message string, keyValues ...any) {
	r.record("debug", message, keyValues)
}
func (r *recorder) Infow(_ context.Context, message string, keyValues ...any) {
	r.record("info", message, keyValues)
}
func (r *recorder) Warnw(_ context.Context, message string, keyValues ...any) {
	r.record("warn", message, keyValues)
}

func (r *recorder) text() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return strings.Join(r.lines, "\n")
}

// rig is the plugin's issuers mounted behind the SDK's transports, in front of a fake Vault with an engine and four roles.
type rig struct {
	t         *testing.T
	clock     *timeutil.FakeClock
	vault     *vaulttest.Server
	log       *recorder
	h         *credentialtest.Harness
	tokenFile string
	issuers   []credential.Issuer
	profile   issuer.Profile

	mu       sync.Mutex
	settings config.Settings
}

// onlyWhatOmniviewOffers is the host that the development instance is today: it negotiates neither the target, the audience, the
// parameters, the inputs of a revocation, the AWS type nor presentation.
var onlyWhatOmniviewOffers = credentialtest.WithoutFeatures(
	protocol.FeatureTarget, protocol.FeatureAudience, protocol.FeatureParameters, protocol.FeatureLeaseInputs, protocol.FeatureAWSCredentials,
	protocol.FeaturePresentation)

func newRig(t *testing.T, profile issuer.Profile) *rig {
	t.Helper()
	clock := timeutil.NewFakeClock()
	server := vaulttest.New(t, clock.Now)
	server.Token(issuerToken)
	server.Mount(mount, clusterOrigin)
	server.SetRole(mount, "view", vaulttest.Role{Type: "ClusterRole", RoleName: "view", Namespaces: []string{"*"}, DefaultTTL: time.Hour, MaxTTL: 8 * time.Hour})
	server.SetRole(mount, "edit", vaulttest.Role{Type: "ClusterRole", RoleName: "edit", Namespaces: []string{"default"}, DefaultTTL: 30 * time.Minute, MaxTTL: 2 * time.Hour})
	server.SetRole(mount, "pods", vaulttest.Role{Type: "Role", RoleName: "pod-reader", Namespaces: []string{"a", "b"}})
	server.SetRole(mount, "existing", vaulttest.Role{ServiceAccount: "ci", Namespaces: []string{"default"}})

	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte(issuerToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := &rig{t: t, clock: clock, vault: server, log: &recorder{}, tokenFile: tokenFile, profile: profile}
	r.settings = config.Defaults()
	r.settings.Address, r.settings.CACert, r.settings.TokenFile = server.URL(), server.CAFile(), tokenFile

	connector := &config.Connector{Env: func(string) string { return "" }}
	r.issuers = issuer.All(issuer.Deps{Settings: r.current, Client: connector.Client, Login: connector.Login, Now: clock.Now, Log: r.log}, profile)
	options := []credentialtest.Option{credentialtest.WithClock(clock)}
	if profile == issuer.Basic {
		options = append(options, onlyWhatOmniviewOffers)
	}
	r.h = credentialtest.Mount(t, "vault", credential.PluginOpts{Types: issuer.Types(profile), Issuers: r.issuers, Slots: nil}, options...)
	return r
}

// login is the Vault login that the host gives the issuers of the Standard profile as their input: the credential that a person stored,
// which holds the address of the fake Vault and the token that it accepts.
func (r *rig) login() map[string]credential.Lease {
	return map[string]credential.Lease{issuer.InputName: loginLease(r.vault.URL(), issuerToken, "")}
}

// loginLease is a lease of a Vault login, as the host serves the credential that was stored.
func loginLease(address, token, namespace string) credential.Lease {
	material := credential.Material{"address": []byte(address), "token": []byte(token)}
	if namespace != "" {
		material["namespace"] = []byte(namespace)
	}
	return credential.Lease{Type: issuer.TokenType, Expiry: credential.Static(), Material: material}
}

// signedIn is the attempt with the login of the rig for the input of the Standard profile, unless the attempt names its own inputs (an
// empty set of them is a host that gave none).
func (r *rig) signedIn(attempt credentialtest.Attempt) credentialtest.Attempt {
	if r.profile == issuer.Standard && attempt.Inputs == nil {
		attempt.Inputs = r.login()
	}
	return attempt
}

func (r *rig) current() config.Settings {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.settings
	s.Mounts = append([]string(nil), s.Mounts...)
	s.KubernetesAudience = maps.Clone(s.KubernetesAudience)
	return s
}

// set changes the settings, between two calls.
func (r *rig) set(change func(*config.Settings)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	change(&r.settings)
}

func (r *rig) discover() ([]credential.Candidate, error) {
	r.t.Helper()
	return r.h.Discover(r.t.Context(), issuer.KubernetesID)
}

// issue discovers (the harness issues only a candidate that it was offered) and issues the key, and gives back the lease that the
// consumer would be given.
func (r *rig) issue(key string, attempt credentialtest.Attempt) (credentialtest.IssuerResult, credential.Lease, error) {
	r.t.Helper()
	if _, err := r.discover(); err != nil {
		r.t.Fatalf("discovery: %v", err)
	}
	return r.issueOffered(key, attempt)
}

// issueOffered issues a key that an earlier discovery offered.
func (r *rig) issueOffered(key string, attempt credentialtest.Attempt) (credentialtest.IssuerResult, credential.Lease, error) {
	r.t.Helper()
	var lease credential.Lease
	attempt.Lease = &lease
	result, err := r.h.Issue(r.t.Context(), issuer.KubernetesID, key, r.signedIn(attempt))
	r.t.Cleanup(lease.Wipe)
	return result, lease, err
}

// last is the creds request that the fake Vault received last.
func (r *rig) last() vaulttest.Request {
	r.t.Helper()
	requests := r.vault.Requests()
	for i := len(requests) - 1; i >= 0; i-- {
		if strings.Contains(requests[i].Path, "/creds/") {
			return requests[i]
		}
	}
	r.t.Fatal("no request for credentials was made")
	return vaulttest.Request{}
}

func (r *rig) credsRequests() int {
	n := 0
	for _, request := range r.vault.Requests() {
		if strings.Contains(request.Path, "/creds/") {
			n++
		}
	}
	return n
}

// seen is what the host makes of the failure of an issuer: the words of its cache for the class that reached it, from the reason or the
// class and never from text (backend/pkg/plugin/credential_issued.go of the host, issuerFailure and discoveryFailure).
func seen(err error) string {
	code := status.Code(err)
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, credential.ErrInvalidParameters):
		return "refused for good"
	case errors.Is(err, credential.ErrInteractionRequired):
		return "sign-in required"
	case errors.Is(err, credential.ErrAccessRequired):
		return "access required"
	case errors.Is(err, credential.ErrCredentialRequired), code == codes.NotFound, code == codes.Unimplemented:
		return "not configured"
	case code == codes.DataLoss:
		return "refused for good: invalid answer"
	case code == codes.InvalidArgument:
		return "refused for good"
	}
	return "unavailable"
}

func tokenOf(lease credential.Lease) string { return string(lease.Material["token"]) }

func expiryOf(t *testing.T, lease credential.Lease) time.Time {
	t.Helper()
	at, ok := lease.Expiry.ExpiresAt()
	if !ok {
		t.Fatal("the lease has no expiry")
	}
	return at
}

func keys(candidates []credential.Candidate) []string {
	out := make([]string, 0, len(candidates))
	for _, c := range candidates {
		out = append(out, c.Key)
	}
	return out
}
