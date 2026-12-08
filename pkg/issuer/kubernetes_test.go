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

// assertNoTokens fails if the log of the plugin holds the token that it signs in with or any that it was given to deliver.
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
		t.Errorf("the basic profile is what an Omniview host serves today: %+v", basic)
	}
	extended := issuer.Kubernetes(issuer.Deps{}, issuer.Extended)
	var names []string
	for _, p := range extended.Parameters {
		names = append(names, p.Name)
		if p.Secret || p.Multiline {
			t.Errorf("parameter %s is neither secret nor multiline", p.Name)
		}
	}
	if extended.Revocation != credential.Explicit || extended.Revoke == nil || !slices.Equal(names, []string{"namespace", "cluster_role_binding", "ttl"}) {
		t.Errorf("the extended profile: %+v", extended)
	}
	if basic.Discover == nil || basic.Issue == nil || basic.Renew == nil || extended.Renew == nil {
		t.Error("both profiles discover, issue and renew")
	}
}

func TestProfilesAreReadFromTheEnvironmentValue(t *testing.T) {
	for text, want := range map[string]issuer.Profile{"": issuer.Basic, "basic": issuer.Basic, "standard": issuer.Standard, "extended": issuer.Extended} {
		got, err := issuer.ParseProfile(text)
		if err != nil || got != want {
			t.Errorf("ParseProfile(%q) = %q, %v", text, got, err)
		}
	}
	for _, text := range []string{"Basic", "full", "1", " extended"} {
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

func TestExtendedOffersEachRoleOnceBecauseTheParametersSayHowToBindIt(t *testing.T) {
	r := newRig(t, issuer.Extended)
	candidates, err := r.discover()
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"kubernetes/creds/edit", "kubernetes/creds/existing", "kubernetes/creds/pods", "kubernetes/creds/view"}
	if !slices.Equal(keys(candidates), want) {
		t.Fatalf("candidates: %q", keys(candidates))
	}
	if label := candidates[3].Metadata.IdentityLabel; label != "view (kubernetes): service account bound to the ClusterRole view" {
		t.Errorf("label %q", label)
	}
}

// attested is what the host is told is the audience: the target claims of the candidates of the mount, and the audience of a lease that
// is issued from one of them (which are the same, and are checked to be).
func (r *rig) attested() []string {
	r.t.Helper()
	candidates, err := r.discover()
	if err != nil {
		r.t.Fatal(err)
	}
	var listed []string
	for _, c := range candidates {
		var claims []string
		for _, claim := range c.Metadata.TargetClaims {
			claims = append(claims, claim.Value)
		}
		if listed != nil && !slices.Equal(claims, listed) {
			r.t.Fatalf("the candidates name different targets: %q and %q", listed, claims)
		}
		listed = claims
	}
	result, _, err := r.issueOffered("kubernetes/creds/view", credentialtest.Attempt{MaxTTL: time.Hour})
	if err != nil {
		r.t.Fatal(err)
	}
	var leased []string
	for _, claim := range r.h.Audience(result) {
		leased = append(leased, claim.Value)
	}
	if !slices.Equal(listed, leased) {
		r.t.Fatalf("the candidates name %q and the lease %q", listed, leased)
	}
	return leased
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
		r := newRig(t, issuer.Extended)
		r.vault.Mount(mount, tc.engine)
		r.vault.SetRole(mount, "view", vaulttest.Role{Type: "ClusterRole", Namespaces: []string{"*"}})
		r.set(func(s *config.Settings) { s.KubernetesAudience = tc.setting })
		got := r.attested()
		if (tc.want == "" && len(got) != 0) || (tc.want != "" && !slices.Equal(got, []string{tc.want})) {
			t.Errorf("%s: the engine is at %q, and the audience is %q, want %q", name, tc.engine, got, tc.want)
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
	r := newRig(t, issuer.Extended)
	r.set(func(s *config.Settings) { s.Mounts = []string{"kubernetes", "nowhere"} })
	candidates, err := r.discover()
	if err != nil || len(candidates) != 4 {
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
	r := newRig(t, issuer.Extended)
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

func TestExtendedAttestsTheAudienceAndDeclaresExplicitRevocation(t *testing.T) {
	r := newRig(t, issuer.Extended)
	result, lease, err := r.issue("kubernetes/creds/view", credentialtest.Attempt{MaxTTL: time.Hour, Parameters: map[string]string{"namespace": "apps"}})
	if err != nil {
		t.Fatal(err)
	}
	if audience := r.h.Audience(result); len(audience) != 1 || audience[0] != origin(t, clusterOrigin) {
		t.Errorf("the audience is the cluster that the engine is attached to: %v", audience)
	}
	if lease.Revocation != credential.Explicit {
		t.Errorf("revocation %v", lease.Revocation)
	}
	if body := r.last().Body; body["kubernetes_namespace"] != "apps" {
		t.Errorf("the namespace parameter: %v", body)
	}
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
	r := newRig(t, issuer.Extended)
	r.set(func(s *config.Settings) { s.KubernetesNamespace = "apps" })
	for _, tc := range []struct {
		key        string
		parameters map[string]string
		want       string
	}{
		{"kubernetes/creds/view", nil, "apps"},                                        // a role that allows every namespace: the setting
		{"kubernetes/creds/edit", nil, "default"},                                     // a role that allows only one: that one, whatever the setting says
		{"kubernetes/creds/view", map[string]string{"namespace": "team-a"}, "team-a"}, // the request wins
		{"kubernetes/creds/pods", map[string]string{"namespace": "b"}, "b"},
	} {
		if _, _, err := r.issue(tc.key, credentialtest.Attempt{MaxTTL: time.Hour, Parameters: tc.parameters}); err != nil {
			t.Fatalf("%s %v: %v", tc.key, tc.parameters, err)
		}
		if got := r.last().Body["kubernetes_namespace"]; got != tc.want {
			t.Errorf("%s %v: the namespace asked for is %v, want %v", tc.key, tc.parameters, got, tc.want)
		}
	}

	// The setting is not one that the role allows: Vault refuses, and asking again would not help.
	_, _, err := r.issue("kubernetes/creds/pods", credentialtest.Attempt{MaxTTL: time.Hour})
	if got := seen(err); got != "refused for good" {
		t.Errorf("a namespace that the role does not allow: the host sees %q (%v)", got, err)
	}
}

func TestTheLeaseIsAskedForWhatThePersonWantsWithinWhatTheHostAllows(t *testing.T) {
	r := newRig(t, issuer.Extended)
	for _, tc := range []struct {
		name       string
		key        string
		cap        time.Duration
		parameters map[string]string
		want       string // the ttl in the request, in seconds; "" is none
	}{
		{"the cap when it is shorter than the role's default", "kubernetes/creds/view", 20 * time.Minute, nil, "1199"},
		{"the role's default when it is shorter than the cap", "kubernetes/creds/edit", time.Hour, nil, "1800"},
		{"what is asked for", "kubernetes/creds/view", time.Hour, map[string]string{"ttl": "20m"}, "1200"},
		{"seconds as a number", "kubernetes/creds/view", time.Hour, map[string]string{"ttl": "1500"}, "1500"},
		{"no more than the cap", "kubernetes/creds/view", time.Hour, map[string]string{"ttl": "2h"}, "3599"},
		{"the shortest that a Kubernetes token can be given", "kubernetes/creds/view", 10*time.Minute + time.Second, nil, "600"},
		{"the role's default when the host sets no cap", "kubernetes/creds/view", 0, nil, "3600"},
	} {
		if _, _, err := r.issue(tc.key, credentialtest.Attempt{MaxTTL: tc.cap, Parameters: tc.parameters}); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got := fmt.Sprint(r.last().Body["ttl"]); got != tc.want {
			t.Errorf("%s: ttl %s, want %s", tc.name, got, tc.want)
		}
	}
}

func TestACapThatLeavesNoLifeForAKubernetesTokenIsRefusedBeforeAnythingIsMade(t *testing.T) {
	r := newRig(t, issuer.Extended)
	for name, tc := range map[string]struct {
		cap        time.Duration
		parameters map[string]string
	}{
		"a cap of 10 minutes (the plugin keeps a little within it)": {10 * time.Minute, nil},
		"a cap of 30 seconds, as a recipe may set":                  {30 * time.Second, nil},
		"a cap of 2 seconds":                          {2 * time.Second, nil},
		"a cap below the quarter of a second of room": {200 * time.Millisecond, nil},
		"a lease of 5 minutes asked for":              {time.Hour, map[string]string{"ttl": "5m"}},
	} {
		_, _, err := r.issue("kubernetes/creds/view", credentialtest.Attempt{MaxTTL: tc.cap, Parameters: tc.parameters})
		if got := seen(err); got != "refused for good" {
			t.Errorf("%s: the host sees %q (%v)", name, got, err)
		}
	}
	if n := r.credsRequests(); n != 0 {
		t.Errorf("credentials were asked for %d times, each of which Vault would have refused", n)
	}
}

func TestParametersThatAreNotValuesOfTheirKindAreRefused(t *testing.T) {
	r := newRig(t, issuer.Extended)
	for name, parameters := range map[string]map[string]string{
		"a namespace that is not a name":               {"namespace": "Not_A_Namespace"},
		"a namespace that is too long":                 {"namespace": strings.Repeat("a", 64)},
		"a cluster role binding that is not a boolean": {"cluster_role_binding": "yes"},
		"a ttl that is not a time":                     {"ttl": "soon"},
		"a ttl that is zero":                           {"ttl": "0"},
		"a ttl that is negative":                       {"ttl": "-5m"},
	} {
		_, _, err := r.issue("kubernetes/creds/view", credentialtest.Attempt{MaxTTL: time.Hour, Parameters: parameters})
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

func TestTheClusterRoleBindingParameterOverridesTheKey(t *testing.T) {
	r := newRig(t, issuer.Extended)
	if _, _, err := r.issue("kubernetes/creds/view", credentialtest.Attempt{MaxTTL: time.Hour, Parameters: map[string]string{"cluster_role_binding": "true"}}); err != nil {
		t.Fatal(err)
	}
	if r.last().Body["cluster_role_binding"] != true {
		t.Error("the parameter asks for a binding in the whole cluster")
	}
	// A key that asks for a cluster-wide binding that the parameter takes back.
	_, err := r.direct(credential.IssueRequest{CandidateKey: "kubernetes/creds/view?cluster_role_binding=true", MaxTTL: time.Hour, Parameters: map[string]string{"cluster_role_binding": "false"}})
	if err != nil {
		t.Fatal(err)
	}
	if r.last().Body["cluster_role_binding"] != nil {
		t.Error("the parameter takes back the cluster-wide binding that the key asked for")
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

func TestALeaseThatVaultMadeAndTheHostCannotTakeIsRevokedNotLeftToExpire(t *testing.T) {
	r := newRig(t, issuer.Basic)
	// Vault makes a lease that lasts longer than the cap that was asked for: the SDK would refuse it, and what Vault made for it would stay.
	r.vault.GrantDuration(2 * time.Hour)
	_, _, err := r.issue("kubernetes/creds/view", credentialtest.Attempt{MaxTTL: time.Hour})
	if got := seen(err); got != "refused for good: invalid answer" {
		t.Fatalf("the host sees %q (%v)", got, err)
	}
	made := r.vault.Leases()
	if len(made) != 1 || !made[0].Revoked {
		t.Fatalf("the lease was not revoked: %+v", made)
	}

	// The same for an answer that holds no token: the lease that it names is revoked.
	r2 := newRig(t, issuer.Basic)
	r2.vault.Answer("kubernetes/creds", 200, 1, `{"lease_id":"kubernetes/creds/view/abc","lease_duration":3600,"data":{}}`)
	if _, _, err = r2.issue("kubernetes/creds/view", credentialtest.Attempt{MaxTTL: time.Hour}); err == nil {
		t.Fatal("an answer with no token was delivered")
	}
	var revoked []string
	for _, request := range r2.vault.Requests() {
		if request.Path == "sys/leases/revoke" {
			revoked = append(revoked, fmt.Sprint(request.Body["lease_id"]))
		}
	}
	if !slices.Equal(revoked, []string{"kubernetes/creds/view/abc"}) {
		t.Errorf("revoked %q", revoked)
	}
}

func TestACredentialIsNotMadeForAnotherClusterThanTheOneItIsFor(t *testing.T) {
	r := newRig(t, issuer.Extended)
	_, _, err := r.issue("kubernetes/creds/view", credentialtest.Attempt{MaxTTL: time.Hour, Target: []credential.Claim{origin(t, "https://other.example.test:6443")}})
	if got := seen(err); got != "refused for good" {
		t.Errorf("the engine is attached to another cluster: the host sees %q (%v)", got, err)
	}
	if n := r.credsRequests(); n != 0 {
		t.Errorf("credentials were asked for %d times", n)
	}
	for _, target := range [][]credential.Claim{{origin(t, clusterOrigin)}, {origin(t, "https://other.example.test:6443"), origin(t, clusterOrigin)}, nil} {
		if _, _, err = r.issue("kubernetes/creds/view", credentialtest.Attempt{MaxTTL: time.Hour, Target: target}); err != nil {
			t.Errorf("target %v: %v", target, err)
		}
	}
}

func TestARenewableLeaseIsRenewedInPlaceAndOneThatCannotBeIsNot(t *testing.T) {
	r := newRig(t, issuer.Extended)
	r.vault.Renewable(true)
	result, lease, err := r.issue("kubernetes/creds/view", credentialtest.Attempt{MaxTTL: time.Hour})
	if err != nil || !lease.Renewable {
		t.Fatal(lease.Renewable, err)
	}
	first := tokenOf(lease)

	r.h.Advance(30 * time.Minute)
	var renewed credential.Lease
	again, err := r.h.Renew(t.Context(), result, credentialtest.Attempt{MaxTTL: time.Hour, Lease: &renewed})
	t.Cleanup(renewed.Wipe)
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
	if _, err = r.h.Renew(t.Context(), again, credentialtest.Attempt{MaxTTL: time.Hour}); seen(err) != "unavailable" {
		t.Errorf("the host sees %q (%v)", seen(err), err)
	}
	r.assertNoTokens()

	// A lease that Vault says cannot be renewed is not renewable, and the SDK does not ask the issuer.
	fixed := newRig(t, issuer.Extended)
	result, lease, err = fixed.issue("kubernetes/creds/view", credentialtest.Attempt{MaxTTL: time.Hour})
	if err != nil || lease.Renewable {
		t.Fatal(lease.Renewable, err)
	}
	if _, err = fixed.h.Renew(t.Context(), result, credentialtest.Attempt{MaxTTL: time.Hour}); err == nil {
		t.Error("a lease that cannot be renewed was renewed")
	}
	if n := fixed.vault.Count("PUT", "sys/leases/renew"); n != 0 {
		t.Errorf("Vault was asked to renew a lease that it said cannot be: %d times", n)
	}
}

func TestExplicitRevocationRevokesTheLeaseInVaultAndIsFinishedWhenItReturns(t *testing.T) {
	r := newRig(t, issuer.Extended)
	result, _, err := r.issue("kubernetes/creds/view", credentialtest.Attempt{MaxTTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	observed, err := r.h.Revoke(t.Context(), result)
	if err != nil || observed.Outcome != credential.ObservationRevoked || observed.ObservedAt.IsZero() {
		t.Fatalf("Revoke = %+v, %v", observed, err)
	}
	made := r.vault.Leases()
	if len(made) != 1 || !made[0].Revoked {
		t.Fatalf("the lease is not revoked: %+v", made)
	}
	var sync any
	for _, request := range r.vault.Requests() {
		if request.Path == "sys/leases/revoke" {
			sync = request.Body["sync"]
			if request.Body["lease_id"] != made[0].ID {
				t.Errorf("revoked %v, made %v", request.Body["lease_id"], made[0].ID)
			}
		}
	}
	if sync != true {
		t.Error("Vault is asked to finish the revocation before it answers, so that what is returned is true")
	}
	r.assertNoTokens()
}

func TestTheFailuresOfRevokingReachTheHostAsTheClassOfTheirCause(t *testing.T) {
	for name, tc := range map[string]struct {
		arrange func(r *rig)
		want    string
	}{
		"a policy that does not allow": {func(r *rig) {
			r.vault.Token("hvs.narrow", "kubernetes/")
			_ = os.WriteFile(r.tokenFile, []byte("hvs.narrow"), 0o600)
		}, "access required"},
		"a failure of Vault":   {func(r *rig) { r.vault.Fail("sys/leases/revoke", 500, 0, "boom") }, "unavailable"},
		"a vault that is down": {func(r *rig) { r.set(func(s *config.Settings) { s.Address = "https://127.0.0.1:1" }) }, "unavailable"},
		"no token":             {func(r *rig) { _ = os.WriteFile(r.tokenFile, nil, 0o600) }, "sign-in required"},
	} {
		r := newRig(t, issuer.Extended)
		result, _, err := r.issue("kubernetes/creds/view", credentialtest.Attempt{MaxTTL: time.Hour})
		if err != nil {
			t.Fatal(err)
		}
		tc.arrange(r)
		_, err = r.h.Revoke(t.Context(), result)
		if got := seen(err); got != tc.want {
			t.Errorf("%s: the host sees %q (%v), want %q", name, got, err, tc.want)
		}
	}

	// The basic profile declares no revocation: the leases end of themselves, and the SDK does not ask the issuer.
	r := newRig(t, issuer.Basic)
	result, _, err := r.issue("kubernetes/creds/view", credentialtest.Attempt{MaxTTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = r.h.Revoke(t.Context(), result); err == nil {
		t.Error("the basic profile revoked a lease")
	}
	if n := r.vault.Count("PUT", "sys/leases/revoke"); n != 0 {
		t.Errorf("Vault was asked to revoke %d times", n)
	}
}

func TestTheSettingsAreReadAgainAtEachCallSoAReplacedTokenIsUsedAtOnce(t *testing.T) {
	r := newRig(t, issuer.Extended)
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

func TestNothingThatPluginLogsHoldsAToken(t *testing.T) {
	r := newRig(t, issuer.Extended)
	r.vault.Renewable(true)
	result, _, err := r.issue("kubernetes/creds/view", credentialtest.Attempt{MaxTTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	renewed, err := r.h.Renew(t.Context(), result, credentialtest.Attempt{MaxTTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = r.h.Revoke(t.Context(), renewed); err != nil {
		t.Fatal(err)
	}
	r.vault.Fail("kubernetes/creds", 500, 0, "failed")
	_, _, _ = r.issue("kubernetes/creds/edit", credentialtest.Attempt{MaxTTL: time.Hour})
	if !strings.Contains(r.log.text(), "issued a Kubernetes service account token") || !strings.Contains(r.log.text(), "lease") {
		t.Fatalf("the plugin says what it did:\n%s", r.log.text())
	}
	r.assertNoTokens()
}

func TestRevokingATokenIsClaimedOnlyWhereVaultEndsIt(t *testing.T) {
	for name, tc := range map[string]struct {
		key     string
		arrange func(r *rig) // after the discovery, before the token is issued
		want    credential.ObservationOutcome
		asked   int // how many times Vault is asked to revoke the lease
	}{
		"a service account that Vault made: deleting it ends the token":                     {"kubernetes/creds/view", nil, credential.ObservationRevoked, 1},
		"a role for an existing service account: nothing is deleted and the token lives on": {"kubernetes/creds/existing", nil, credential.ObservationUnknown, 0},
		"a role that cannot be read: which of the two it is cannot be told": {"kubernetes/creds/view", func(r *rig) {
			r.vault.Fail("kubernetes/roles/view", 403, 0, "permission denied")
		}, credential.ObservationUnknown, 0},
	} {
		r := newRig(t, issuer.Extended)
		if _, err := r.discover(); err != nil {
			t.Fatal(err)
		}
		if tc.arrange != nil {
			tc.arrange(r)
		}
		result, _, err := r.issueOffered(tc.key, credentialtest.Attempt{MaxTTL: time.Hour})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		observed, err := r.h.Revoke(t.Context(), result)
		if err != nil || observed.Outcome != tc.want || observed.ObservedAt.IsZero() {
			t.Errorf("%s: Revoke = %+v, %v; want %q", name, observed, err, tc.want)
		}
		if got := r.vault.Count("PUT", "sys/leases/revoke"); got != tc.asked {
			t.Errorf("%s: Vault was asked to revoke %d times, want %d", name, got, tc.asked)
		}
		r.assertNoTokens()
	}
}

func TestAnAudienceFromTheSettingsIsWhatAConsumersTargetIsHeldTo(t *testing.T) {
	r := newRig(t, issuer.Extended)
	r.vault.Mount(mount, "https://kubernetes.default.svc") // The engine reaches the cluster at what no other client can.
	r.vault.SetRole(mount, "view", vaulttest.Role{Type: "ClusterRole", Namespaces: []string{"*"}})
	prod := origin(t, "https://api.prod.example.com:6443")
	r.set(func(s *config.Settings) { s.KubernetesAudience = map[string]credential.Claim{mount: prod} })

	_, _, err := r.issue("kubernetes/creds/view", credentialtest.Attempt{MaxTTL: time.Hour, Target: []credential.Claim{origin(t, clusterOrigin)}})
	if got := seen(err); got != "refused for good" {
		t.Errorf("a consumer that reaches another cluster: the host sees %q (%v)", got, err)
	}
	if n := r.credsRequests(); n != 0 {
		t.Errorf("credentials were asked for %d times", n)
	}
	if _, _, err = r.issue("kubernetes/creds/view", credentialtest.Attempt{MaxTTL: time.Hour, Target: []credential.Claim{prod}}); err != nil {
		t.Errorf("a consumer at the address that the setting names: %v", err)
	}
}

func TestARenewedLeaseKeepsWhetherRevokingItEndsTheToken(t *testing.T) {
	for key, want := range map[string]credential.ObservationOutcome{
		"kubernetes/creds/view":     credential.ObservationRevoked,
		"kubernetes/creds/existing": credential.ObservationUnknown,
	} {
		r := newRig(t, issuer.Extended)
		r.vault.Renewable(true)
		result, lease, err := r.issue(key, credentialtest.Attempt{MaxTTL: time.Hour})
		if err != nil || !lease.Renewable {
			t.Fatalf("%s: renewable %v, %v", key, lease.Renewable, err)
		}
		r.h.Advance(10 * time.Minute)
		renewed, err := r.h.Renew(t.Context(), result, credentialtest.Attempt{MaxTTL: time.Hour})
		if err != nil {
			t.Fatalf("%s: %v", key, err)
		}
		if observed, err := r.h.Revoke(t.Context(), renewed); err != nil || observed.Outcome != want {
			t.Errorf("%s: Revoke after a renewal = %+v, %v; want %q", key, observed, err, want)
		}
	}
}
