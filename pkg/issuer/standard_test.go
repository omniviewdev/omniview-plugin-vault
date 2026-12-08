package issuer_test

import (
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/omniviewdev/plugin-sdk/pkg/credential"
	"github.com/omniviewdev/plugin-sdk/pkg/credential/credentialtest"

	"github.com/omniviewdev/omniview-plugin-vault/pkg/config"
	"github.com/omniviewdev/omniview-plugin-vault/pkg/issuer"
)

func fieldNames(fields []credential.Field) (all, required []string) {
	for _, f := range fields {
		all = append(all, f.Name)
		if f.Required {
			required = append(required, f.Name)
		}
		if f.Secret || f.Multiline {
			panic("a parameter is neither secret nor multiline: " + f.Name)
		}
	}
	return all, required
}

func TestStandardDeclaresTypedParametersAndLeasesThatEndOfThemselves(t *testing.T) {
	issuers := issuer.All(issuer.Deps{}, issuer.Standard)
	if len(issuers) != 2 || issuers[0].ID != issuer.KubernetesID || issuers[1].ID != issuer.AWSID {
		t.Fatalf("the standard profile declares the Kubernetes and the AWS issuers: %d issuers", len(issuers))
	}
	wantParameters := map[string][]string{issuer.KubernetesID: {"role", "namespace", "cluster_role_binding"}, issuer.AWSID: {"role", "role_arn", "role_session_name"}}
	wantProduces := map[string]string{issuer.KubernetesID: credential.TypeBearer, issuer.AWSID: credential.TypeAWSCredentials}
	for _, declared := range issuers {
		names, required := fieldNames(declared.Parameters)
		if !slices.Equal(names, wantParameters[declared.ID]) || !slices.Equal(required, []string{"role"}) {
			t.Errorf("%s parameters %q, required %q", declared.ID, names, required)
		}
		if declared.Produces != wantProduces[declared.ID] || declared.Revocation != credential.TTLBound || declared.Revoke != nil || declared.Observe != nil ||
			declared.Discover == nil || declared.Issue == nil || declared.Renew == nil || len(declared.Interaction) != 0 {
			t.Errorf("%s: %+v", declared.ID, declared)
		}
		if len(declared.Requires) != 1 || declared.Requires[0].Name != issuer.InputName || !slices.Equal(declared.Requires[0].Accepts, []string{issuer.TokenType}) {
			t.Errorf("%s takes the Vault login as its one input: %+v", declared.ID, declared.Requires)
		}
	}
}

func TestOnlyStandardDeclaresTheTokenType(t *testing.T) {
	for _, profile := range []issuer.Profile{issuer.Basic, issuer.Extended} {
		if types := issuer.Types(profile); len(types) != 0 {
			t.Errorf("%s declares a type", profile)
		}
	}
	types := issuer.Types(issuer.Standard)
	if len(types) != 1 || types[0].ID != "vault.token/v1" || types[0].Extends != "" || types[0].Validate == nil {
		t.Fatalf("types: %+v", types)
	}
	secret := map[string]bool{}
	required := map[string]bool{}
	for _, f := range types[0].Fields {
		secret[f.Name], required[f.Name] = f.Secret, f.Required
	}
	if len(secret) != 3 || !secret["token"] || secret["address"] || secret["namespace"] || !required["token"] || !required["address"] || required["namespace"] {
		t.Errorf("the token is the only secret, and the namespace the only field that is optional: %+v", types[0].Fields)
	}
}

func TestAVaultTokenIsAnAddressThatATokenMayBeSentToAndATokenAndNothingIsQuoted(t *testing.T) {
	validate := issuer.Types(issuer.Standard)[0].Validate
	good := func(address, token, namespace string) credential.Material {
		m := credential.Material{"address": []byte(address), "token": []byte(token)}
		if namespace != "" {
			m["namespace"] = []byte(namespace)
		}
		return m
	}
	for name, material := range map[string]credential.Material{
		"https":       good("https://vault.example.com:8200", "hvs.token", ""),
		"loopback":    good("http://127.0.0.1:8200", "hvs.token", ""),
		"a namespace": good("https://vault.example.com", "hvs.token", "admin/team"),
	} {
		if err := validate(t.Context(), material); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, material := range map[string]credential.Material{
		"plain http off the loopback": good("http://vault.example.com:8200", "hvs.secret-in-error", ""),
		"no address":                  good("", "hvs.secret-in-error", ""),
		"not an address":              good("vault", "hvs.secret-in-error", ""),
		"no token":                    good("https://vault.example.com", "", ""),
		"a namespace with a newline":  good("https://vault.example.com", "hvs.secret-in-error", "admin\nteam"),
		"a long namespace":            good("https://vault.example.com", "hvs.secret-in-error", strings.Repeat("a", 257)),
	} {
		err := validate(t.Context(), material)
		if err == nil {
			t.Errorf("%s is accepted", name)
			continue
		}
		if strings.Contains(err.Error(), "secret-in-error") || strings.Contains(err.Error(), "example.com") {
			t.Errorf("%s: the refusal quotes the material: %v", name, err)
		}
	}
}

func TestStandardOffersTheMountsAndAsksVaultNothingNotEvenForAToken(t *testing.T) {
	r := newRig(t, issuer.Standard)
	if err := os.Remove(r.tokenFile); err != nil {
		t.Fatal(err)
	}
	r.set(func(s *config.Settings) {
		s.Mounts = []string{"kubernetes", "team/k8s", "kubernetes"}
		s.KubernetesAudience = map[string]credential.Claim{"team/k8s": origin(t, "https://api.team.example.com:6443")}
	})
	candidates, err := r.discover()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(keys(candidates), []string{"kubernetes", "team/k8s"}) {
		t.Fatalf("candidates: %q", keys(candidates))
	}
	for _, c := range candidates {
		if c.Metadata.Type != credential.TypeBearer || c.Metadata.IdentityLabel == "" || c.Metadata.Provenance == "" {
			t.Errorf("candidate %s: %+v", c.Key, c.Metadata)
		}
	}
	if claims := candidates[0].Metadata.TargetClaims; len(claims) != 0 {
		t.Errorf("a mount with no audience in the settings says none before it is asked: %v", claims)
	}
	if claims := candidates[1].Metadata.TargetClaims; len(claims) != 1 || claims[0] != origin(t, "https://api.team.example.com:6443") {
		t.Errorf("the audience of the settings: %v", claims)
	}
	if requests := r.vault.Requests(); len(requests) != 0 {
		t.Errorf("Vault was asked %d times to list the mounts", len(requests))
	}
}

func TestStandardIssuesTheRoleThatTheParameterNamesAndTheLeaseEndsOfItself(t *testing.T) {
	r := newRig(t, issuer.Standard)
	result, lease, err := r.issue("kubernetes", credentialtest.Attempt{MaxTTL: time.Hour, Parameters: map[string]string{"role": "view", "namespace": "apps"}})
	if err != nil || result.Status != credential.StatusActive {
		t.Fatal(result.Status, err)
	}
	request := r.last()
	if request.Path != "kubernetes/creds/view" || request.Body["kubernetes_namespace"] != "apps" || request.Body["cluster_role_binding"] != nil {
		t.Errorf("the request to Vault: %s %v", request.Path, request.Body)
	}
	if request.Token != issuerToken {
		t.Error("the plugin signs in with the token of the login that the host gave it")
	}
	made := r.vault.Leases()
	if len(made) != 1 || tokenOf(lease) != made[0].Token {
		t.Fatalf("the lease that the host was given is not what Vault made: %d leases", len(made))
	}
	if lease.Type != credential.TypeBearer || lease.Revocation != credential.TTLBound {
		t.Errorf("the lease: %+v", lease)
	}
	if audience := r.h.Audience(result); len(audience) != 1 || audience[0] != origin(t, clusterOrigin) {
		t.Errorf("the audience is the cluster that the engine is attached to: %v", audience)
	}
	r.assertNoTokens()

	// The same candidate with another role of the mount, bound in the whole cluster, is another request.
	if _, _, err := r.issueOffered("kubernetes", credentialtest.Attempt{MaxTTL: time.Hour, Parameters: map[string]string{"role": "view", "cluster_role_binding": "true"}}); err != nil {
		t.Fatal(err)
	}
	if body := r.last().Body; body["cluster_role_binding"] != true {
		t.Errorf("the request to Vault: %v", body)
	}
}

func TestStandardRefusesARoleThatIsNotOneBeforeVaultIsAsked(t *testing.T) {
	r := newRig(t, issuer.Standard)
	for name, parameters := range map[string]map[string]string{
		"none":         nil,
		"empty":        {"role": ""},
		"a path":       {"role": "view/../../sys"},
		"a query":      {"role": "view?x=1"},
		"a dot first":  {"role": ".view"},
		"a ttl":        {"role": "view", "ttl": "30m"},
		"a stray name": {"role": "view", "namespce": "apps"},
	} {
		_, _, err := r.issue("kubernetes", credentialtest.Attempt{MaxTTL: time.Hour, Parameters: parameters})
		if got := seen(err); got != "refused for good" {
			t.Errorf("%s: %s (%v)", name, got, err)
		}
	}
	if n := r.credsRequests(); n != 0 {
		t.Errorf("Vault was asked %d times for credentials", n)
	}
}

func TestStandardIgnoresTheTokenOfTheSettingsAndSignsInWithTheLoginOfTheHost(t *testing.T) {
	r := newRig(t, issuer.Standard)
	if err := os.WriteFile(r.tokenFile, []byte("hvs.not-the-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r.set(func(s *config.Settings) { s.TokenEnv = "SOME_TOKEN_VARIABLE" })

	if _, _, err := r.issue("kubernetes", credentialtest.Attempt{MaxTTL: time.Hour, Parameters: map[string]string{"role": "view"}}); err != nil {
		t.Fatalf("the token file of the settings is not what the plugin signs in with: %v", err)
	}
	for _, request := range r.vault.Requests() {
		if request.Token != issuerToken {
			t.Errorf("a request to Vault was signed in with another token than the login's: %s", request.Path)
		}
	}
}

func TestStandardOffersTheAWSMountsAndIssuesWhateverTheNamedRoleMakes(t *testing.T) {
	r := newAWSRigFor(t, issuer.Standard)
	requests := len(r.vault.Requests())
	candidates, err := r.discoverAWS()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(keys(candidates), []string{awsMount}) || candidates[0].Metadata.Type != credential.TypeAWSCredentials {
		t.Fatalf("candidates: %+v", candidates)
	}
	if len(r.vault.Requests()) != requests {
		t.Error("Vault was asked to list the roles")
	}

	// The key of an IAM user and the credentials of a role that is assumed are made at different paths of the engine, and only the
	// role says which: the plugin asks.
	for role, want := range map[string]string{"iam": awsMount + "/creds/iam", "deploy": awsMount + "/sts/deploy", "federate": awsMount + "/sts/federate"} {
		parameters := map[string]string{"role": role}
		_, lease, err := r.issueAWS(awsMount, credentialtest.Attempt{MaxTTL: 2 * time.Hour, Parameters: parameters})
		if err != nil {
			t.Fatalf("%s: %v", role, err)
		}
		var last string
		for _, request := range r.vault.Requests() {
			if strings.HasPrefix(request.Path, awsMount+"/creds/") || strings.HasPrefix(request.Path, awsMount+"/sts/") {
				last = request.Path
			}
		}
		if last != want {
			t.Errorf("%s was asked for at %s, not %s", role, last, want)
		}
		if lease.Type != credential.TypeAWSCredentials || lease.Revocation != credential.TTLBound {
			t.Errorf("%s: %+v", role, lease)
		}
		if accessKey, secretKey, session := material(lease); accessKey == "" || secretKey == "" || (role != "iam") != (session != "") {
			t.Errorf("%s: the material of the lease", role)
		}
	}
	r.assertNoAWSKeys()
}

func TestStandardAWSRefusesWhatARoleCannotTakeAndARoleThatIsNotOne(t *testing.T) {
	r := newAWSRigFor(t, issuer.Standard)
	for name, parameters := range map[string]map[string]string{
		"no role":                     nil,
		"a path":                      {"role": "../sys"},
		"a role to assume for a user": {"role": "iam", "role_arn": awsDeployer},
		"a bad session name":          {"role": "deploy", "role_session_name": "a b"},
	} {
		_, _, err := r.issueAWS(awsMount, credentialtest.Attempt{MaxTTL: 2 * time.Hour, Parameters: parameters})
		if got := seen(err); got != "refused for good" {
			t.Errorf("%s: %s (%v)", name, got, err)
		}
	}
	if n := awsRequests(r, "creds") + awsRequests(r, "sts"); n != 0 {
		t.Errorf("Vault was asked %d times for credentials", n)
	}
	_, lease, err := r.issueAWS(awsMount, credentialtest.Attempt{MaxTTL: 2 * time.Hour, Parameters: map[string]string{"role": "either", "role_arn": awsAuditor, "role_session_name": "omniview-test"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, session := material(lease); session == "" {
		t.Error("STS credentials hold a session token")
	}
}
