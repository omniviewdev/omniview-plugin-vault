package issuer_test

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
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
//
// It mounts one of the two hosts that the Standard profile meets: the one that negotiated credential.revocation-handle.v1, which keeps the
// revocation handle that an issuer gives with a lease and names the lease to Revoke by it, and the one that was built before the handle,
// which names it by the state. The first is the default, since it is the host that serves the issuers that revoke (onOldHost mounts the
// other). The Basic profile is mounted on the host that is in development builds today, which has neither.
type rig struct {
	t         *testing.T
	clock     *timeutil.FakeClock
	vault     *vaulttest.Server
	log       *recorder
	h         *credentialtest.Harness
	tokenFile string
	issuers   []credential.Issuer
	deps      issuer.Deps
	profile   issuer.Profile
	// handles says whether the host negotiated the revocation handle.
	handles bool

	mu       sync.Mutex
	settings config.Settings

	keptMu sync.Mutex
	kept   []given
	sent   []held

	// noInput says that a Revoke that reaches an issuer is left to the issuer's own, which asks the SDK for the input that the SDK's test host
	// does not give: the test host does not give it, and what the issuer says of that is the one thing that the rig's login would hide.
	noInput atomic.Bool
}

// given is what an issuer gave the host with a lease, as the issuer returned it: the SDK delivers the handle and the statement that a lease
// is unrevocable only to a host that negotiated the revocation handle, and omits them toward the host that was built before it.
type given struct {
	state, handle []byte
	unrevocable   bool
}

// held is what a host keeps to name a lease to Revoke by, and sends back: the revocation handle where it negotiated
// credential.revocation-handle.v1, and no state, which it keeps in memory for Renew only; the issuer's private state where it did not,
// and no handle. The SDK sends a Revoke one or the other, never both.
type held struct{ handle, state []byte }

// rigOption changes the host that a rig mounts.
type rigOption func(*rig)

// onOldHost mounts the host that was built before the revocation handle: it keeps the state that came with a lease and sends it to Revoke.
func onOldHost(r *rig) { r.handles = false }

// onNewHost mounts the host that negotiated the revocation handle, which is what the Standard profile has by default.
func onNewHost(r *rig) { r.handles = true }

// onEachHost runs the test on the two hosts that the Standard profile meets, with the options that mount each in its rigs.
func onEachHost(t *testing.T, test func(t *testing.T, host ...rigOption)) {
	t.Helper()
	t.Run("a host that negotiated the revocation handle", func(t *testing.T) { test(t, onNewHost) })
	t.Run("a host built before the revocation handle", func(t *testing.T) { test(t, onOldHost) })
}

// onlyWhatOmniviewOffers is the host that does not offer what the Standard profile needs: it negotiates neither the target, the audience,
// the parameters, the inputs of a revocation, the AWS type nor presentation.
var onlyWhatOmniviewOffers = credentialtest.WithoutFeatures(
	protocol.FeatureTarget, protocol.FeatureAudience, protocol.FeatureParameters, protocol.FeatureLeaseInputs, protocol.FeatureAWSCredentials,
	protocol.FeaturePresentation)

func newRig(t *testing.T, profile issuer.Profile, hosts ...rigOption) *rig {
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
	r := &rig{t: t, clock: clock, vault: server, log: &recorder{}, tokenFile: tokenFile, profile: profile, handles: profile == issuer.Standard}
	for _, host := range hosts {
		host(r)
	}
	r.settings = config.Defaults()
	r.settings.Address, r.settings.CACert, r.settings.TokenFile = server.URL(), server.CAFile(), tokenFile

	connector := &config.Connector{Env: func(string) string { return "" }}
	r.deps = issuer.Deps{Settings: r.current, Client: connector.Client, Login: connector.Login, Now: clock.Now, Log: r.log}
	r.issuers = r.recording(issuer.All(r.deps, profile))
	options := []credentialtest.Option{credentialtest.WithClock(clock)}
	if profile == issuer.Basic {
		options = append(options, onlyWhatOmniviewOffers)
	}
	if r.handles {
		options = append(options, credentialtest.WithFeatures(protocol.FeatureRevocationHandle))
	}
	r.h = credentialtest.Mount(t, "vault", credential.PluginOpts{Types: issuer.Types(profile), Issuers: r.issuers, Slots: nil}, options...)
	return r
}

// recording is the issuers that keep what they give the host with each lease and what they are sent to revoke one by. The SDK's test host
// keeps the state and the handle too, but it does not show the state, and the revocation is the one call that it cannot make with the input
// that a host gives it (see issuer.RevokeWith). So a Revoke that reaches an issuer here is noted as it is sent (the handle or the state,
// as the host names the lease) and made with the login of the rig, which is what a host would give it as its input.
func (r *rig) recording(issuers []credential.Issuer) []credential.Issuer {
	out := slices.Clone(issuers)
	for i := range out {
		issue, renew, revoke := out[i].Issue, out[i].Renew, out[i].Revoke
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
		if revoke != nil {
			out[i].Revoke = func(ctx context.Context, op credential.LeaseOperation) (credential.Observation, error) {
				r.keptMu.Lock()
				r.sent = append(r.sent, held{handle: slices.Clone(op.RevocationHandle), state: slices.Clone(op.IssuerPrivateState)})
				r.keptMu.Unlock()
				if r.noInput.Load() {
					return revoke(ctx, op)
				}
				return issuer.RevokeWith(ctx, r.deps, op.RevocationHandle, op.IssuerPrivateState, r.loginInput)
			}
		}
	}
	return out
}

func (r *rig) keep(result credential.IssueResult) {
	issued, ok := result.(credential.IssuedLease)
	if !ok {
		return
	}
	r.keptMu.Lock()
	defer r.keptMu.Unlock()
	r.kept = append(r.kept, given{state: slices.Clone(issued.IssuerPrivateState), handle: slices.Clone(issued.RevocationHandle), unrevocable: issued.Unrevocable})
}

// latest is what the issuer gave the host with the lease that it made last.
func (r *rig) latest() given {
	r.t.Helper()
	r.keptMu.Lock()
	defer r.keptMu.Unlock()
	if len(r.kept) == 0 {
		r.t.Fatal("the issuer gave the host no lease")
	}
	return r.kept[len(r.kept)-1]
}

// state is the state that the issuer gave the host with the lease that it made last (the SDK gives it back to the issuer on a renewal, and,
// to a host built before the revocation handle, on a revocation): nothing, when the issuer gave none.
func (r *rig) state() []byte { r.t.Helper(); return slices.Clone(r.latest().state) }

// handle is the revocation handle that the issuer gave the host with the lease that it made last: nothing, when the issuer gave none.
func (r *rig) handle() []byte { r.t.Helper(); return slices.Clone(r.latest().handle) }

// held is what the host of the rig keeps to name the lease that was made last to Revoke by: its handle where the host negotiated it, and
// its state where it did not.
func (r *rig) held() held {
	r.t.Helper()
	if r.handles {
		return held{handle: r.handle()}
	}
	return held{state: r.state()}
}

// revokeCalls are the Revokes that reached an issuer, as they were sent.
func (r *rig) revokeCalls() []held {
	r.keptMu.Lock()
	defer r.keptMu.Unlock()
	return slices.Clone(r.sent)
}

// assertNamedAsThisHostDoes checks that a Revoke named its lease as the host of the rig does: by the revocation handle and no state where
// the host negotiated the handle, and by the state and no handle where it did not.
func (r *rig) assertNamedAsThisHostDoes(call held) {
	r.t.Helper()
	if r.handles && (len(call.handle) == 0 || len(call.state) != 0) {
		r.t.Errorf("a host that negotiated the revocation handle named the lease by a handle of %d bytes and a state of %d bytes", len(call.handle), len(call.state))
	}
	if !r.handles && (len(call.state) == 0 || len(call.handle) != 0) {
		r.t.Errorf("a host built before the revocation handle named the lease by a state of %d bytes and a handle of %d bytes", len(call.state), len(call.handle))
	}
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

// issueRole issues a token of the role under the Standard profile, where the candidate is the mount and the role is a parameter.
func (r *rig) issueRole(role string, attempt credentialtest.Attempt) (credentialtest.IssuerResult, credential.Lease, error) {
	r.t.Helper()
	if _, err := r.discover(); err != nil {
		r.t.Fatalf("discovery: %v", err)
	}
	return r.issueRoleOffered(role, attempt)
}

// issueRoleOffered is issueRole after a discovery.
func (r *rig) issueRoleOffered(role string, attempt credentialtest.Attempt) (credentialtest.IssuerResult, credential.Lease, error) {
	r.t.Helper()
	parameters := maps.Clone(attempt.Parameters)
	if parameters == nil {
		parameters = map[string]string{}
	}
	parameters["role"] = role
	attempt.Parameters = parameters
	return r.issueOffered(mount, attempt)
}

// renew renews a lease through the SDK's transports, with the login that the host gives a renewal as it gives an issue.
func (r *rig) renew(result credentialtest.IssuerResult, attempt credentialtest.Attempt) (credentialtest.IssuerResult, credential.Lease, error) {
	r.t.Helper()
	var lease credential.Lease
	attempt.Lease = &lease
	again, err := r.h.Renew(r.t.Context(), result, r.signedIn(attempt))
	r.t.Cleanup(lease.Wipe)
	return again, lease, err
}

// revoke revokes the lease that the host names by what it holds, as a host does that gives the issuer the login of the rig.
func (r *rig) revoke(by held) (credential.Observation, error) {
	r.t.Helper()
	return r.revokeAs(by, func() credential.Lease { return loginLease(r.vault.URL(), issuerToken, "") })
}

// revokeAs revokes the lease with the login that the function makes (a new one for each call: an issuer wipes what it is given).
func (r *rig) revokeAs(by held, login func() credential.Lease) (credential.Observation, error) {
	r.t.Helper()
	return issuer.RevokeWith(r.t.Context(), r.deps, by.handle, by.state, func(context.Context, string) (credential.Lease, error) { return login(), nil })
}

// loginInput is the input that a host gives a Revoke: the login of the rig. It is a new lease for each call, as an issuer wipes what it
// is given.
func (r *rig) loginInput(context.Context, string) (credential.Lease, error) {
	return loginLease(r.vault.URL(), issuerToken, ""), nil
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

// revocations are the requests to revoke that the fake Vault received, by the lease that each named.
func (r *rig) revocations() []string {
	var ids []string
	for _, request := range r.vault.Requests() {
		if request.Path == "sys/leases/revoke" {
			ids = append(ids, fmt.Sprint(request.Body["lease_id"]))
		}
	}
	return ids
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

// revocation is what the host makes of the answer to a Revoke: by the class of the answer and never by its text (backend/pkg/plugin/
// credential_revoke.go of the host, classify).
//
//	revoked   the lease is ended, and the host is done
//	unknown   the issuer cannot say, and the host is done: it does not ask again
//	sign-in   it asks again once the login is replaced
//	access    it asks again after a wait: a person may grant it
//	not now   it asks again after a wait
//	refused   it asks twice more and then stops
//	again     it asks again after a wait
func revocation(observed credential.Observation, err error) string {
	if err == nil {
		switch observed.Outcome {
		case credential.ObservationRevoked:
			return "revoked"
		case credential.ObservationUnknown:
			return "unknown"
		case credential.ObservationActive, credential.ObservationUnavailable:
		}
		return "again"
	}
	switch {
	case errors.Is(err, credential.ErrInteractionRequired):
		return "sign-in"
	case errors.Is(err, credential.ErrAccessRequired):
		return "access"
	case errors.Is(err, credential.ErrCredentialRequired):
		return "not now"
	case errors.Is(err, credential.ErrInvalidParameters), errors.Is(err, credential.ErrInvalidMaterial):
		return "refused"
	}
	switch status.Code(err) {
	case codes.InvalidArgument, codes.DataLoss:
		return "refused"
	case codes.FailedPrecondition:
		return "not now"
	case codes.Unimplemented, codes.NotFound:
		return "unknown"
	}
	return "again"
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
