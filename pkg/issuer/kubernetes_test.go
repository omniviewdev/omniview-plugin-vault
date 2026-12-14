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

func (r *rig) direct(request credential.IssueRequest) (credential.IssueResult, error) {
	r.t.Helper()
	return r.issuers[0].Issue(r.t.Context(), request)
}

// assertNoTokens fails if the log of the plugin holds the token that it signs in with or any that it was given to deliver, or the ID of a
// lease, which is as much a secret of the lease as its token is.
func (r *rig) assertNoTokens() {
	r.t.Helper()
	logged := r.log.text()
	if strings.Contains(logged, issuerToken) {
		r.t.Error("the log holds the token that the plugin signs in to Vault with")
	}
	for _, lease := range r.vault.Leases() {
		if strings.Contains(logged, lease.Token) {
			r.t.Error("the log holds a token that Vault made")
		}
		if strings.Contains(logged, lease.ID) {
			r.t.Error("the log holds the ID of a lease")
		}
	}
}

func origin(t *testing.T, raw string) credential.Claim {
	t.Helper()
	claim, err := credential.Origin(raw)
	if err != nil {
		t.Fatal(err)
	}
	return claim
}

func TestWhatEachProfileDeclares(t *testing.T) {
	basic := issuer.Kubernetes(issuer.Deps{}, issuer.Basic)
	if basic.ID != "kubernetes" || basic.Produces != credential.TypeBearer || basic.Revocation != credential.TTLBound || basic.Revoke != nil ||
		len(basic.Parameters) != 0 || len(basic.Requires) != 0 || len(basic.Interaction) != 0 || basic.Observe != nil {
		t.Errorf("the basic profile is what a host that offers little serves: leases that end of themselves: %+v", basic)
	}
	standard := issuer.Kubernetes(issuer.Deps{}, issuer.Standard)
	var names []string
	for _, p := range standard.Parameters {
		names = append(names, p.Name)
		if p.Secret || p.Multiline {
			t.Errorf("parameter %s is neither secret nor multiline", p.Name)
		}
	}
	if standard.Revocation != credential.Explicit || standard.Revoke == nil || standard.Observe != nil || !slices.Equal(names, []string{"role", "namespace", "cluster_role_binding"}) {
		t.Errorf("the standard profile revokes, and says so: %+v", standard)
	}
	if basic.Discover == nil || basic.Issue == nil || basic.Renew == nil || standard.Discover == nil || standard.Issue == nil || standard.Renew == nil {
		t.Error("both profiles discover, issue and renew")
	}
}

func TestProfilesAreReadFromTheEnvironmentValue(t *testing.T) {
	for text, want := range map[string]issuer.Profile{"": issuer.Standard, "standard": issuer.Standard, "basic": issuer.Basic} {
		got, err := issuer.ParseProfile(text)
		if err != nil || got != want {
			t.Errorf("ParseProfile(%q) = %q, %v", text, got, err)
		}
	}
	// The extended profile is gone: what it declared is the standard profile's.
	for _, text := range []string{"Basic", "full", "1", " standard", "extended"} {
		if _, err := issuer.ParseProfile(text); err == nil || !strings.Contains(err.Error(), issuer.ProfileEnvironment) {
			t.Errorf("%q was accepted, or its error does not name the variable: %v", text, err)
		}
	}
}

func TestBasicOffersEveryRoleAndASecondCandidateForEachThatBindsAClusterRole(t *testing.T) {
	r := newRig(t, issuer.Basic)
	candidates, err := r.discover()
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"kubernetes/creds/edit", "kubernetes/creds/edit?cluster_role_binding=true", "kubernetes/creds/existing", "kubernetes/creds/pods",
		"kubernetes/creds/view", "kubernetes/creds/view?cluster_role_binding=true",
	}
	if !slices.Equal(keys(candidates), want) {
		t.Fatalf("candidates:\n got %q\nwant %q", keys(candidates), want)
	}
	labels := map[string]string{}
	for _, c := range candidates {
		labels[c.Key] = c.Metadata.IdentityLabel
		if c.Metadata.Type != credential.TypeBearer || !strings.Contains(c.Metadata.Provenance, r.vault.URL()) || c.Metadata.PrivilegeTier != nil {
			t.Errorf("%s: %+v", c.Key, c.Metadata)
		}
		if len(c.Metadata.TargetClaims) != 1 || c.Metadata.TargetClaims[0] != origin(t, clusterOrigin) {
			t.Errorf("%s names the target %v: the cluster that the engine is attached to", c.Key, c.Metadata.TargetClaims)
		}
	}
	for key, label := range map[string]string{
		"kubernetes/creds/view":                           "view (kubernetes): service account bound to the ClusterRole view, bound in one namespace",
		"kubernetes/creds/view?cluster_role_binding=true": "view (kubernetes): service account bound to the ClusterRole view, bound in the whole cluster",
		"kubernetes/creds/pods":                           "pods (kubernetes): service account bound to the Role pod-reader",
		"kubernetes/creds/existing":                       "existing (kubernetes): token for the service account ci",
	} {
		if labels[key] != label {
			t.Errorf("%s is labelled %q, want %q", key, labels[key], label)
		}
	}
}

// attested is what the host is told is the audience of the tokens of the mount: the target claims of its candidate, which the plugin makes
// without asking Vault (so that they are what the settings say and no more), and the audience of a lease that is issued from it (which
// is what the settings say, or else what the engine says).
func (r *rig) attested() (named, leased []string) {
	r.t.Helper()
	candidates, err := r.discover()
	if err != nil {
		r.t.Fatal(err)
	}
	for _, c := range candidates {
		for _, claim := range c.Metadata.TargetClaims {
			named = append(named, claim.Value)
		}
	}
	result, _, err := r.issueRoleOffered("view", credentialtest.Attempt{MaxTTL: time.Hour})
	if err != nil {
		r.t.Fatal(err)
	}
	for _, claim := range r.h.Audience(result) {
		leased = append(leased, claim.Value)
	}
	return named, leased
}

func TestTheAudienceIsWhatTheSettingsSayThenTheAddressOfTheEngineIfEveryClientWouldUseItAndNothingOtherwise(t *testing.T) {
	elsewhere := map[string]credential.Claim{mount: origin(t, "https://api.prod.example.com:6443")}
	for name, tc := range map[string]struct {
		engine  string                      // the kubernetes_host of the engine
		setting map[string]credential.Claim // the kubernetes_audience setting
		want    string                      // the origin that is attested, or "" for none
	}{
		"an address that every client uses":         {"https://api.k8s.example.com:6443", nil, "https://api.k8s.example.com:6443"},
		"a name that is written without its port":   {"https://k8s.example.com", nil, "https://k8s.example.com:443"},
		"an address that ends in a slash":           {"https://k8s.example.com:6443/", nil, "https://k8s.example.com:6443"},
		"an address that is routed on the internet": {"https://203.0.113.10:6443", nil, "https://203.0.113.10:6443"},

		// The engine reaches the cluster at what only Vault's own network knows: another client would find another machine, or none.
		"a name inside the cluster":               {"https://kubernetes.default.svc", nil, ""},
		"a name inside the cluster's domain":      {"https://kubernetes.default.svc.cluster.local:443", nil, ""},
		"the address of the service in a cluster": {"https://10.96.0.1:443", nil, ""},
		"a private address":                       {"https://192.168.1.10:6443", nil, ""},
		"a shared address":                        {"https://100.64.1.1:6443", nil, ""},
		"a loopback address":                      {"https://127.0.0.1:58123", nil, ""},
		"the loopback name":                       {"https://localhost:6443", nil, ""},
		"a name with no dot":                      {"https://kubernetes:6443", nil, ""},
		"a name of a local network":               {"https://master.lan:6443", nil, ""},
		"a name for private use":                  {"https://k8s.internal:6443", nil, ""},

		// The address is not the origin of one cluster, or is not an origin.
		"a proxy's address with a path":          {"https://rancher.example.com/k8s/clusters/c-abc", nil, ""},
		"an address with a query":                {"https://k8s.example.com:6443/?x=1", nil, ""},
		"an address with user information":       {"https://user:secret@k8s.example.com:6443", nil, ""},
		"an address that is not an address":      {"not a url", nil, ""},
		"an address with another scheme":         {"ftp://k8s.example.com", nil, ""},
		"no address (Vault runs in the cluster)": {"", nil, ""},

		// What a person says is the audience instead, whatever the engine says.
		"a setting for an engine inside the cluster": {"https://kubernetes.default.svc", elsewhere, "https://api.prod.example.com:6443"},
		"a setting for an engine at another address": {"https://api.k8s.example.com:6443", elsewhere, "https://api.prod.example.com:6443"},
		"a setting for an engine with no address":    {"", elsewhere, "https://api.prod.example.com:6443"},
		"a setting for another mount does not apply": {"https://api.k8s.example.com:6443", map[string]credential.Claim{"other": origin(t, "https://elsewhere.example.com:6443")}, "https://api.k8s.example.com:6443"},
		"an entry that says nothing attests nothing": {"https://api.k8s.example.com:6443", map[string]credential.Claim{mount: {}}, ""},
	} {
		r := newRig(t, issuer.Standard)
		r.vault.Mount(mount, tc.engine)
		r.vault.SetRole(mount, "view", vaulttest.Role{Type: "ClusterRole", Namespaces: []string{"*"}})
		r.set(func(s *config.Settings) { s.KubernetesAudience = tc.setting })
		named, leased := r.attested()
		if (tc.want == "" && len(leased) != 0) || (tc.want != "" && !slices.Equal(leased, []string{tc.want})) {
			t.Errorf("%s: the engine is at %q, and the audience is %q, want %q", name, tc.engine, leased, tc.want)
		}
		// A candidate is made with no question to Vault, so it names what a person says and nothing that only the engine says.
		if said := tc.setting[mount]; said.Value != "" {
			if !slices.Equal(named, []string{said.Value}) {
				t.Errorf("%s: the candidate names %q, the setting says %q", name, named, said.Value)
			}
		} else if len(named) != 0 {
			t.Errorf("%s: the candidate names %q, and the setting says nothing", name, named)
		}
		// What a person says leaves nothing to ask the engine.
		if _, said := tc.setting[mount]; said {
			for _, request := range r.vault.Requests() {
				if request.Path == mount+"/config" {
					t.Errorf("%s: the engine's configuration was read though the setting says what the audience is", name)
				}
			}
		}
	}
}

func TestAMountThatCannotBeListedIsLeftOutAndWhenNoneCanTheFailureIsTheAnswer(t *testing.T) {
	r := newRig(t, issuer.Basic)
	r.set(func(s *config.Settings) { s.Mounts = []string{"kubernetes", "nowhere"} })
	candidates, err := r.discover()
	if err != nil || len(candidates) != 6 {
		t.Fatalf("one mount lists: %d candidates, %v", len(candidates), err)
	}
	if !strings.Contains(r.log.text(), "could not be listed") {
		t.Error("the mount that failed is logged")
	}

	r.set(func(s *config.Settings) { s.Mounts = []string{"nowhere"} })
	_, err = r.discover()
	// A mount that is not there is not an issuer that is not declared: the host would take "not found" for that.
	if got := seen(err); got != "unavailable" {
		t.Errorf("no mount lists: the host sees %q (%v)", got, err)
	}

	r.set(func(s *config.Settings) { s.Mounts = nil })
	if candidates, err = r.discover(); err != nil || len(candidates) != 0 {
		t.Errorf("no mounts: %v, %v", candidates, err)
	}
}

func TestAtMostAsManyRolesAsTheHostTakesAreOfferedAndNoneWithAKeyThatIsTooLong(t *testing.T) {
	r := newRig(t, issuer.Basic)
	for i := range 130 {
		r.vault.SetRole(mount, fmt.Sprintf("r%03d", i), vaulttest.Role{Namespaces: []string{"*"}})
	}
	r.vault.SetRole(mount, strings.Repeat("x", 120), vaulttest.Role{Namespaces: []string{"*"}})
	candidates, err := r.discover()
	if err != nil || len(candidates) != 128 {
		t.Fatalf("%d candidates, %v", len(candidates), err)
	}
	if !slices.IsSorted(keys(candidates)) {
		t.Error("candidates are in order")
	}
	for _, key := range keys(candidates) {
		if len(key) > 128 || strings.Contains(key, strings.Repeat("x", 120)) {
			t.Errorf("key %q", key)
		}
	}
}

func TestTheFailuresOfDiscoveryReachTheHostAsTheClassOfTheirCause(t *testing.T) {
	for name, tc := range map[string]struct {
		arrange func(r *rig)
		want    string
	}{
		"no token":      {func(r *rig) { _ = os.WriteFile(r.tokenFile, nil, 0o600) }, "sign-in required"},
		"unknown token": {func(r *rig) { _ = os.WriteFile(r.tokenFile, []byte("hvs.expired"), 0o600) }, "sign-in required"},
		"a policy that does not allow": {func(r *rig) {
			r.vault.Token("hvs.narrow", "sys/")
			_ = os.WriteFile(r.tokenFile, []byte("hvs.narrow"), 0o600)
		}, "access required"},
		// A token made without the default policy is refused the lookup of itself as it is refused the roles: Vault knows it.
		"a policy that does not allow, nor the lookup of the token": {func(r *rig) {
			r.vault.TokenWithoutDefaultPolicy("hvs.nodefault", "sys/")
			_ = os.WriteFile(r.tokenFile, []byte("hvs.nodefault"), 0o600)
		}, "access required"},
		"a sealed vault":       {func(r *rig) { r.vault.Fail("kubernetes/roles", 503, 0, "Vault is sealed") }, "unavailable"},
		"a vault that is down": {func(r *rig) { r.set(func(s *config.Settings) { s.Address = "https://127.0.0.1:1" }) }, "unavailable"},
		"a standby":            {func(r *rig) { r.vault.Fail("kubernetes/roles", 307, 0) }, "unavailable"},
		"a plain address":      {func(r *rig) { r.set(func(s *config.Settings) { s.Address = "http://vault.example.com:8200" }) }, "unavailable"},
		"a bad mount":          {func(r *rig) { r.set(func(s *config.Settings) { s.Mounts = []string{"../sys"} }) }, "unavailable"},
		"an answer that is nothing like Vault's": {func(r *rig) {
			r.vault.Answer("kubernetes/roles", 200, 0, "<html>a proxy</html>")
		}, "refused for good: invalid answer"},
	} {
		r := newRig(t, issuer.Basic)
		tc.arrange(r)
		_, err := r.discover()
		if got := seen(err); got != tc.want {
			t.Errorf("%s: the host sees %q (%v), want %q", name, got, err, tc.want)
		}
		r.assertNoTokens()
	}
}

func TestBasicIssuesATokenWithinTheCapOfTheHostThatEndsWithTheLease(t *testing.T) {
	r := newRig(t, issuer.Basic)
	result, lease, err := r.issue("kubernetes/creds/view", credentialtest.Attempt{MaxTTL: time.Hour})
	if err != nil || result.Status != credential.StatusActive {
		t.Fatal(result.Status, err)
	}
	made := r.vault.Leases()
	if len(made) != 1 || tokenOf(lease) == "" || tokenOf(lease) != made[0].Token {
		t.Fatalf("the lease that the host was given is not what Vault made: %d leases", len(made))
	}
	// The cap is 1h; the plugin asks for a little less (whole seconds, and room for the time between the host's request and its own).
	if want := r.clock.Now().Add(3599 * time.Second); !expiryOf(t, lease).Equal(want) {
		t.Errorf("expires %v, want %v", expiryOf(t, lease), want)
	}
	body := r.last().Body
	if body["kubernetes_namespace"] != "default" || fmt.Sprint(body["ttl"]) != "3599" || body["cluster_role_binding"] != nil {
		t.Errorf("the request to Vault: %v", body)
	}
	if lease.Renewable || lease.Type != credential.TypeBearer || lease.Revocation != credential.TTLBound {
		t.Errorf("a Kubernetes lease cannot be renewed and is left to expire: %+v", lease)
	}
	if audience := r.h.Audience(result); len(audience) != 0 {
		t.Errorf("a host that did not negotiate the audience is not sent one: %v", audience)
	}
	r.assertNoTokens()
}

func TestAClusterWideCandidateAsksForAClusterRoleBinding(t *testing.T) {
	r := newRig(t, issuer.Basic)
	if _, _, err := r.issue("kubernetes/creds/view?cluster_role_binding=true", credentialtest.Attempt{MaxTTL: time.Hour}); err != nil {
		t.Fatal(err)
	}
	if body := r.last().Body; body["cluster_role_binding"] != true {
		t.Errorf("the request to Vault: %v", body)
	}
	if made := r.vault.Leases(); len(made) != 1 || !made[0].ClusterWide {
		t.Errorf("leases: %+v", made)
	}
}

func TestKeysThatWereNotOfferedAreRefusedBeforeVaultIsAsked(t *testing.T) {
	r := newRig(t, issuer.Basic)
	for key, want := range map[string]string{
		"":                            "not configured",
		"view":                        "not configured",
		"kubernetes/view":             "not configured",
		"kubernetes/creds/":           "not configured",
		"kubernetes/creds/view?ttl=5": "not configured",
		"kubernetes/creds/view?cluster_role_binding=false": "not configured",
		"../sys/creds/view":              "not configured",
		"kubernetes/creds/../roles/view": "not configured",
		// A role that binds a Role cannot be bound in the whole cluster: Vault would refuse it, and the plugin does first.
		"kubernetes/creds/pods?cluster_role_binding=true":     "refused for good",
		"kubernetes/creds/existing?cluster_role_binding=true": "refused for good",
	} {
		_, err := r.direct(credential.IssueRequest{CandidateKey: key, MaxTTL: time.Hour})
		if got := seen(err); got != want {
			t.Errorf("%q: the host sees %q (%v), want %q", key, got, err, want)
		}
	}
	if n := r.credsRequests(); n != 0 {
		t.Errorf("credentials were asked for %d times", n)
	}
}

func TestTheNamespaceIsTheRequestsThenTheOneThatTheRoleAllowsThenTheSetting(t *testing.T) {
	r := newRig(t, issuer.Standard)
	r.set(func(s *config.Settings) { s.KubernetesNamespace = "apps" })
	for _, tc := range []struct {
		role       string
		parameters map[string]string
		want       string
	}{
		{"view", nil, "apps"},    // a role that allows every namespace: the setting
		{"edit", nil, "default"}, // a role that allows only one: that one, whatever the setting says
		{"view", map[string]string{"namespace": "team-a"}, "team-a"}, // the request wins
		{"pods", map[string]string{"namespace": "b"}, "b"},
	} {
		if _, _, err := r.issueRole(tc.role, credentialtest.Attempt{MaxTTL: time.Hour, Parameters: tc.parameters}); err != nil {
			t.Fatalf("%s %v: %v", tc.role, tc.parameters, err)
		}
		if got := r.last().Body["kubernetes_namespace"]; got != tc.want {
			t.Errorf("%s %v: the namespace asked for is %v, want %v", tc.role, tc.parameters, got, tc.want)
		}
	}

	// The setting is not one that the role allows: Vault refuses, and asking again would not help.
	_, _, err := r.issueRole("pods", credentialtest.Attempt{MaxTTL: time.Hour})
	if got := seen(err); got != "refused for good" {
		t.Errorf("a namespace that the role does not allow: the host sees %q (%v)", got, err)
	}
}

func TestTheLeaseIsAskedForWhatTheRoleWantsWithinWhatTheHostAllows(t *testing.T) {
	r := newRig(t, issuer.Standard)
	for _, tc := range []struct {
		name string
		role string
		cap  time.Duration
		want string // the ttl in the request, in seconds; "" is none
	}{
		{"the cap when it is shorter than the role's default", "view", 20 * time.Minute, "1199"},
		{"the role's default when it is shorter than the cap", "edit", time.Hour, "1800"},
		{"the shortest that a Kubernetes token can be given", "view", 10*time.Minute + time.Second, "600"},
		{"the role's default when the host sets no cap", "view", 0, "3600"},
		{"no more than the cap, when the role's default is longer", "view", time.Hour, "3599"},
	} {
		if _, _, err := r.issueRole(tc.role, credentialtest.Attempt{MaxTTL: tc.cap}); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got := fmt.Sprint(r.last().Body["ttl"]); got != tc.want {
			t.Errorf("%s: ttl %s, want %s", tc.name, got, tc.want)
		}
	}
}

func TestACapThatLeavesNoLifeForAKubernetesTokenIsRefusedBeforeAnythingIsMade(t *testing.T) {
	r := newRig(t, issuer.Standard)
	for name, cap := range map[string]time.Duration{
		"a cap of 10 minutes (the plugin keeps a little within it)": 10 * time.Minute,
		"a cap of 30 seconds, as a recipe may set":                  30 * time.Second,
		"a cap of 2 seconds":                          2 * time.Second,
		"a cap below the quarter of a second of room": 200 * time.Millisecond,
	} {
		_, _, err := r.issueRole("view", credentialtest.Attempt{MaxTTL: cap})
		if got := seen(err); got != "refused for good" {
			t.Errorf("%s: the host sees %q (%v)", name, got, err)
		}
	}
	if n := r.credsRequests(); n != 0 {
		t.Errorf("credentials were asked for %d times, each of which Vault would have refused", n)
	}
}

func TestParametersThatAreNotValuesOfTheirKindAreRefused(t *testing.T) {
	r := newRig(t, issuer.Standard)
	for name, parameters := range map[string]map[string]string{
		"a namespace that is not a name":               {"namespace": "Not_A_Namespace"},
		"a namespace that is too long":                 {"namespace": strings.Repeat("a", 64)},
		"a cluster role binding that is not a boolean": {"cluster_role_binding": "yes"},
	} {
		_, _, err := r.issueRole("view", credentialtest.Attempt{MaxTTL: time.Hour, Parameters: parameters})
		if got := seen(err); got != "refused for good" {
			t.Errorf("%s: the host sees %q (%v)", name, got, err)
		}
	}
	if n := r.credsRequests(); n != 0 {
		t.Errorf("credentials were asked for %d times", n)
	}
	// And a parameter that the issuer does not declare is refused by the SDK before the issuer runs, as it is for the basic profile, which declares none.
	basic := newRig(t, issuer.Basic)
	if _, _, err := basic.issue("kubernetes/creds/view", credentialtest.Attempt{MaxTTL: time.Hour, Parameters: map[string]string{"namespace": "apps"}}); err == nil {
		t.Error("the basic profile has no parameters")
	}
}

func TestACandidateWhoseRoleWasDeletedIsNotConfiguredAnymore(t *testing.T) {
	r := newRig(t, issuer.Basic)
	if _, err := r.discover(); err != nil {
		t.Fatal(err)
	}
	r.vault.DeleteRole(mount, "view")
	// Vault answers the credentials of a role that is not there as a bad request, like any other.
	_, err := r.h.Issue(t.Context(), issuer.KubernetesID, "kubernetes/creds/view", credentialtest.Attempt{MaxTTL: time.Hour})
	if got := seen(err); got != "not configured" {
		t.Errorf("the host sees %q (%v)", got, err)
	}
	s := newRig(t, issuer.Standard)
	if _, err = s.discover(); err != nil {
		t.Fatal(err)
	}
	s.vault.DeleteRole(mount, "view")
	if _, _, err = s.issueRoleOffered("view", credentialtest.Attempt{MaxTTL: time.Hour}); seen(err) != "not configured" {
		t.Errorf("the host sees %q (%v)", seen(err), err)
	}
}

func TestTheFailuresOfIssuingReachTheHostAsTheClassOfTheirCause(t *testing.T) {
	for name, tc := range map[string]struct {
		arrange func(r *rig)
		want    string
	}{
		"no token":      {func(r *rig) { _ = os.WriteFile(r.tokenFile, nil, 0o600) }, "sign-in required"},
		"unknown token": {func(r *rig) { _ = os.WriteFile(r.tokenFile, []byte("hvs.expired"), 0o600) }, "sign-in required"},
		"a policy that does not allow": {func(r *rig) {
			r.vault.Token("hvs.narrow", "kubernetes/roles")
			_ = os.WriteFile(r.tokenFile, []byte("hvs.narrow"), 0o600)
		}, "access required"},
		"a failure of Vault (Kubernetes cannot be reached)": {func(r *rig) { r.vault.Fail("kubernetes/creds", 500, 0, "failed to create a service account token") }, "unavailable"},
		"a sealed vault":                   {func(r *rig) { r.vault.Fail("kubernetes/creds", 503, 0, "Vault is sealed") }, "unavailable"},
		"too many requests":                {func(r *rig) { r.vault.Fail("kubernetes/creds", 429, 0, "rate limit quota exceeded") }, "unavailable"},
		"a request that is refused as bad": {func(r *rig) { r.vault.Fail("kubernetes/creds", 400, 0, "something is wrong with the request") }, "refused for good"},
		"a timeout": {func(r *rig) {
			r.vault.Delay("kubernetes/creds", 5*time.Second)
			r.set(func(s *config.Settings) { s.RequestTimeout = 300 * time.Millisecond })
		}, "unavailable"},
		"an answer with no token": {func(r *rig) {
			r.vault.Answer("kubernetes/creds", 200, 1, `{"lease_id":"kubernetes/creds/view/abc","lease_duration":3600,"renewable":false,"data":{"service_account_name":"x"}}`)
		}, "refused for good: invalid answer"},
		"an answer with no lease": {func(r *rig) {
			r.vault.Answer("kubernetes/creds", 200, 1, `{"lease_duration":3600,"renewable":false,"data":{"service_account_token":"eyJ.x.y"}}`)
		}, "refused for good: invalid answer"},
		"an answer with a lease of no life": {func(r *rig) {
			r.vault.Answer("kubernetes/creds", 200, 1, `{"lease_id":"kubernetes/creds/view/abc","lease_duration":0,"data":{"service_account_token":"eyJ.x.y"}}`)
		}, "refused for good: invalid answer"},
	} {
		r := newRig(t, issuer.Basic)
		if _, err := r.discover(); err != nil {
			t.Fatal(err)
		}
		tc.arrange(r)
		_, _, err := r.issueOffered("kubernetes/creds/view", credentialtest.Attempt{MaxTTL: time.Hour})
		if got := seen(err); got != tc.want {
			t.Errorf("%s: the host sees %q (%v), want %q", name, got, err, tc.want)
		}
		r.assertNoTokens()
	}
}

// What Vault answers of the credentials themselves reaches the host as the same classes whichever token asked: the tokens of the
// standard profile are the login's, and the failures of the token have their own tests.
func TestStandardFailuresOfIssuingReachTheHostAsTheClassOfTheirCause(t *testing.T) {
	for name, tc := range map[string]struct {
		arrange func(r *rig)
		want    string
	}{
		"a failure of Vault (Kubernetes cannot be reached)": {func(r *rig) { r.vault.Fail("kubernetes/creds", 500, 0, "failed to create a service account token") }, "unavailable"},
		"a sealed vault":                   {func(r *rig) { r.vault.Fail("kubernetes/creds", 503, 0, "Vault is sealed") }, "unavailable"},
		"too many requests":                {func(r *rig) { r.vault.Fail("kubernetes/creds", 429, 0, "rate limit quota exceeded") }, "unavailable"},
		"a request that is refused as bad": {func(r *rig) { r.vault.Fail("kubernetes/creds", 400, 0, "something is wrong with the request") }, "refused for good"},
		"a timeout": {func(r *rig) {
			r.vault.Delay("kubernetes/creds", 5*time.Second)
			r.set(func(s *config.Settings) { s.RequestTimeout = 300 * time.Millisecond })
		}, "unavailable"},
		"an answer with no token": {func(r *rig) {
			r.vault.Answer("kubernetes/creds", 200, 1, `{"lease_id":"kubernetes/creds/view/abc","lease_duration":3600,"renewable":false,"data":{"service_account_name":"x"}}`)
		}, "refused for good: invalid answer"},
		"an answer with no lease": {func(r *rig) {
			r.vault.Answer("kubernetes/creds", 200, 1, `{"lease_duration":3600,"renewable":false,"data":{"service_account_token":"eyJ.x.y"}}`)
		}, "refused for good: invalid answer"},
		"an answer with a lease of no life": {func(r *rig) {
			r.vault.Answer("kubernetes/creds", 200, 1, `{"lease_id":"kubernetes/creds/view/abc","lease_duration":0,"data":{"service_account_token":"eyJ.x.y"}}`)
		}, "refused for good: invalid answer"},
	} {
		r := newRig(t, issuer.Standard)
		if _, err := r.discover(); err != nil {
			t.Fatal(err)
		}
		tc.arrange(r)
		_, _, err := r.issueRoleOffered("view", credentialtest.Attempt{MaxTTL: time.Hour})
		if got := seen(err); got != tc.want {
			t.Errorf("%s: the host sees %q (%v), want %q", name, got, err, tc.want)
		}
		r.assertNoTokens()
	}
}

func TestALeaseThatVaultMadeAndTheHostCannotTakeIsRevokedNotLeftToExpire(t *testing.T) {
	for _, profile := range []issuer.Profile{issuer.Basic, issuer.Standard} {
		r := newRig(t, profile)
		// Vault makes a lease that lasts longer than the cap that was asked for: the SDK would refuse it, and what Vault made for it would stay.
		r.vault.GrantDuration(2 * time.Hour)
		var err error
		if profile == issuer.Basic {
			_, _, err = r.issue("kubernetes/creds/view", credentialtest.Attempt{MaxTTL: time.Hour})
		} else {
			_, _, err = r.issueRole("view", credentialtest.Attempt{MaxTTL: time.Hour})
		}
		if got := seen(err); got != "refused for good: invalid answer" {
			t.Fatalf("%s: the host sees %q (%v)", profile, got, err)
		}
		made := r.vault.Leases()
		if len(made) != 1 || !made[0].Revoked {
			t.Fatalf("%s: the lease was not revoked: %+v", profile, made)
		}
		r.assertNoTokens()

		// The same for an answer that holds no token: the lease that it names is revoked.
		r2 := newRig(t, profile)
		r2.vault.Answer("kubernetes/creds", 200, 1, `{"lease_id":"kubernetes/creds/view/abc","lease_duration":3600,"data":{}}`)
		if profile == issuer.Basic {
			_, _, err = r2.issue("kubernetes/creds/view", credentialtest.Attempt{MaxTTL: time.Hour})
		} else {
			_, _, err = r2.issueRole("view", credentialtest.Attempt{MaxTTL: time.Hour})
		}
		if err == nil {
			t.Fatalf("%s: an answer with no token was delivered", profile)
		}
		if got := r2.revocations(); !slices.Equal(got, []string{"kubernetes/creds/view/abc"}) {
			t.Errorf("%s: revoked %q", profile, got)
		}
	}
}

func TestACredentialIsNotMadeForAnotherClusterThanTheOneItIsFor(t *testing.T) {
	r := newRig(t, issuer.Standard)
	_, _, err := r.issueRole("view", credentialtest.Attempt{MaxTTL: time.Hour, Target: []credential.Claim{origin(t, "https://other.example.test:6443")}})
	if got := seen(err); got != "refused for good" {
		t.Errorf("the engine is attached to another cluster: the host sees %q (%v)", got, err)
	}
	if n := r.credsRequests(); n != 0 {
		t.Errorf("credentials were asked for %d times", n)
	}
	for _, target := range [][]credential.Claim{{origin(t, clusterOrigin)}, {origin(t, "https://other.example.test:6443"), origin(t, clusterOrigin)}, nil} {
		if _, _, err = r.issueRole("view", credentialtest.Attempt{MaxTTL: time.Hour, Target: target}); err != nil {
			t.Errorf("target %v: %v", target, err)
		}
	}
}

func TestARenewableLeaseIsRenewedInPlaceAndOneThatCannotBeIsNot(t *testing.T) {
	r := newRig(t, issuer.Standard)
	r.vault.Renewable(true)
	result, lease, err := r.issueRole("view", credentialtest.Attempt{MaxTTL: time.Hour})
	if err != nil || !lease.Renewable {
		t.Fatal(lease.Renewable, err)
	}
	first := tokenOf(lease)

	r.h.Advance(30 * time.Minute)
	again, renewed, err := r.renew(result, credentialtest.Attempt{MaxTTL: time.Hour})
	if err != nil || again.Revision <= result.Revision {
		t.Fatalf("a renewal: %+v, %v", again, err)
	}
	if tokenOf(renewed) != first {
		t.Error("renewing a lease does not change what it delivers")
	}
	if want := r.clock.Now().Add(3599 * time.Second); !expiryOf(t, renewed).Equal(want) {
		t.Errorf("renewed to %v, want %v", expiryOf(t, renewed), want)
	}
	if made := r.vault.Leases(); len(made) != 1 || made[0].Renewals != 1 {
		t.Errorf("leases: %+v", made)
	}
	if got := fmt.Sprint(r.vault.Requests()[len(r.vault.Requests())-2].Body["increment"]); got != "3599" {
		t.Errorf("the increment asked for is within the cap: %v", got)
	}
	if audience := r.h.Audience(again); len(audience) != 1 || audience[0] != origin(t, clusterOrigin) {
		t.Errorf("a renewal names the audience too: %v", audience)
	}

	// Vault refusing a renewal that the SDK allowed: the host makes a new lease. It is a failure that is neither final nor the issuer's.
	r.vault.Fail("sys/leases/renew", 400, 0, "invalid lease")
	if _, _, err = r.renew(again, credentialtest.Attempt{MaxTTL: time.Hour}); seen(err) != "unavailable" {
		t.Errorf("the host sees %q (%v)", seen(err), err)
	}
	r.assertNoTokens()

	// A lease that Vault says cannot be renewed is not renewable, and the SDK does not ask the issuer.
	fixed := newRig(t, issuer.Standard)
	result, lease, err = fixed.issueRole("view", credentialtest.Attempt{MaxTTL: time.Hour})
	if err != nil || lease.Renewable {
		t.Fatal(lease.Renewable, err)
	}
	if _, _, err = fixed.renew(result, credentialtest.Attempt{MaxTTL: time.Hour}); err == nil {
		t.Error("a lease that cannot be renewed was renewed")
	}
	if n := fixed.vault.Count("PUT", "sys/leases/renew"); n != 0 {
		t.Errorf("Vault was asked to renew a lease that it said cannot be: %d times", n)
	}
}

func TestTheSettingsAreReadAgainAtEachCallSoAReplacedTokenIsUsedAtOnce(t *testing.T) {
	r := newRig(t, issuer.Basic)
	if _, err := r.discover(); err != nil {
		t.Fatal(err)
	}
	r.vault.Token("hvs.second")
	if err := os.WriteFile(r.tokenFile, []byte("hvs.second\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := r.discover(); err != nil {
		t.Fatal(err)
	}
	requests := r.vault.Requests()
	if first, last := requests[0].Token, requests[len(requests)-1].Token; first != issuerToken || last != "hvs.second" {
		t.Errorf("tokens sent: first %q, last %q", first, last)
	}

	r.set(func(s *config.Settings) { s.VaultNamespace = "team-a" })
	if _, err := r.discover(); err != nil {
		t.Fatal(err)
	}
	if got := r.vault.Requests()[len(r.vault.Requests())-1].Namespace; got != "team-a" {
		t.Errorf("namespace sent %q", got)
	}
}

func TestNothingThatPluginLogsHoldsATokenOrTheIDOfALease(t *testing.T) {
	r := newRig(t, issuer.Standard)
	r.vault.Renewable(true)
	result, _, err := r.issueRole("view", credentialtest.Attempt{MaxTTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	renewed, _, err := r.renew(result, credentialtest.Attempt{MaxTTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	_ = renewed
	if observed, err := r.revoke(r.held()); revocation(observed, err) != "revoked" {
		t.Fatalf("Revoke = %+v, %v", observed, err)
	}
	r.vault.Fail("kubernetes/creds", 500, 0, "failed")
	_, _, _ = r.issueRoleOffered("edit", credentialtest.Attempt{MaxTTL: time.Hour})
	if !strings.Contains(r.log.text(), "issued a Kubernetes service account token") || !strings.Contains(r.log.text(), "lease") {
		t.Fatalf("the plugin says what it did:\n%s", r.log.text())
	}
	r.assertNoTokens()
}

func TestAnAudienceFromTheSettingsIsWhatAConsumersTargetIsHeldTo(t *testing.T) {
	r := newRig(t, issuer.Standard)
	r.vault.Mount(mount, "https://kubernetes.default.svc") // The engine reaches the cluster at what no other client can.
	r.vault.SetRole(mount, "view", vaulttest.Role{Type: "ClusterRole", Namespaces: []string{"*"}})
	prod := origin(t, "https://api.prod.example.com:6443")
	r.set(func(s *config.Settings) { s.KubernetesAudience = map[string]credential.Claim{mount: prod} })

	_, _, err := r.issueRole("view", credentialtest.Attempt{MaxTTL: time.Hour, Target: []credential.Claim{origin(t, clusterOrigin)}})
	if got := seen(err); got != "refused for good" {
		t.Errorf("a consumer that reaches another cluster: the host sees %q (%v)", got, err)
	}
	if n := r.credsRequests(); n != 0 {
		t.Errorf("credentials were asked for %d times", n)
	}
	if _, _, err = r.issueRole("view", credentialtest.Attempt{MaxTTL: time.Hour, Target: []credential.Claim{prod}}); err != nil {
		t.Errorf("a consumer at the address that the setting names: %v", err)
	}
}
