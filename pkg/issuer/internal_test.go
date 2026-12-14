package issuer

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/omniviewdev/plugin-sdk/pkg/credential"

	"github.com/omniviewdev/omniview-plugin-vault/pkg/vault"
)

func TestAKeyIsThePathOfTheCredentialsAndRoundTrips(t *testing.T) {
	for text, want := range map[string]key{
		"kubernetes/creds/view":                           {Mount: "kubernetes", Role: "view"},
		"kubernetes/creds/view?cluster_role_binding=true": {Mount: "kubernetes", Role: "view", ClusterRoleBinding: true},
		"team/k8s/creds/ro-1.v2":                          {Mount: "team/k8s", Role: "ro-1.v2"},
		"creds/creds/creds":                               {Mount: "creds", Role: "creds"},
		"a/creds/b/creds/view":                            {Mount: "a/creds/b", Role: "view"}, // the last /creds/ is the one that ends the mount
	} {
		got, ok := parseKey(text)
		if !ok || got != want || got.String() != text {
			t.Errorf("%q: %+v %v (%q)", text, got, ok, got.String())
		}
	}
	for _, text := range []string{
		"", "view", "/creds/view", "kubernetes/creds", "kubernetes/creds/", "kubernetes/creds/view/", "kubernetes/creds/a/b", "k8s//creds/view",
		"kubernetes/creds/view?", "kubernetes/creds/view?cluster_role_binding=false", "kubernetes/creds/view?cluster_role_binding=true&x=1",
		"kubernetes/creds/view?ttl=1", "kubernetes/creds/view#x", "kubernetes/creds/-view", "../creds/view", "k8s/../sys/creds/view", "k8s/creds/vie w",
		"kubernetes/creds/view?cluster_role_binding=true?",
	} {
		if got, ok := parseKey(text); ok {
			t.Errorf("%q was accepted as %+v", text, got)
		}
	}
}

func TestACapIsKeptToWholeSecondsWithRoomForTheTimeBeforeThePluginAsksVault(t *testing.T) {
	for _, tc := range []struct {
		limit time.Duration
		room  time.Duration
		ok    bool
	}{
		{0, 0, true},
		{time.Hour, 3599 * time.Second, true},
		{10 * time.Minute, 599 * time.Second, true},
		{1500 * time.Millisecond, time.Second, true},
		{1250 * time.Millisecond, time.Second, true},
		{capSlack, 0, false},
		{time.Second, 0, false},
		{time.Millisecond, 0, false},
	} {
		room, ok := within(tc.limit)
		if room != tc.room || ok != tc.ok {
			t.Errorf("within(%v) = %v, %v; want %v, %v", tc.limit, room, ok, tc.room, tc.ok)
		}
	}
	for _, tc := range []struct {
		wanted, limit time.Duration
		ask           time.Duration
		ok            bool
	}{
		{0, 0, 0, true},
		{30 * time.Minute, 0, 30 * time.Minute, true},
		{0, time.Hour, 3599 * time.Second, true},
		{30 * time.Minute, time.Hour, 30 * time.Minute, true},
		{2 * time.Hour, time.Hour, 3599 * time.Second, true},
		{30 * time.Minute, time.Second, 0, false},
	} {
		ask, ok := asked(tc.wanted, tc.limit)
		if ask != tc.ask || ok != tc.ok {
			t.Errorf("asked(%v, %v) = %v, %v; want %v, %v", tc.wanted, tc.limit, ask, ok, tc.ask, tc.ok)
		}
	}
}

func TestTheStateOfALeaseRoundTripsAndOnlyAnEncodingOfThePluginIsTaken(t *testing.T) {
	state := leaseState{Lease: "kubernetes/creds/view/abc", Server: "https://vault.example.com:8200", Namespace: "team/a", Token: "tok"}
	got, err := decodeState(state.encode())
	if err != nil || got.Lease != state.Lease || got.Server != state.Server || got.Namespace != "team/a" || got.Token != "tok" {
		t.Fatalf("%+v, %v", got, err)
	}
	if again, err := decodeState(leaseState{Lease: "x", Server: "https://vault.example.com"}.encode()); err != nil || again.Namespace != "" || again.Token != "" {
		t.Fatalf("a lease in the root namespace that cannot be renewed: %+v, %v", again, err)
	}
	for name, encoded := range map[string][]byte{
		"nothing":                         nil,
		"text":                            []byte("kubernetes/creds/view/abc"),
		"the layout that named no server": []byte(`{"v":1,"lease":"x"}`),
		"that layout, with one":           []byte(`{"v":1,"lease":"x","server":"https://vault.example.com"}`),
		"a layout to come":                []byte(`{"v":3,"lease":"x","server":"https://vault.example.com"}`),
		"no layout":                       []byte(`{"lease":"x","server":"https://vault.example.com"}`),
		"no lease":                        []byte(`{"v":2,"server":"https://vault.example.com"}`),
		"no server":                       []byte(`{"v":2,"lease":"x"}`),
		"a lease too long":                []byte(`{"v":2,"server":"https://vault.example.com","lease":"` + strings.Repeat("x", maxLeaseIDBytes+1) + `"}`),
		"something else":                  []byte(`[1,2]`),
		"a number":                        []byte(`1`),
	} {
		if _, err := decodeState(encoded); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestTheRevocationHandleHoldsOnlyTheLeaseAndWhereItWasMadeAndIsNeverTakenForAStateOrTheOtherWayRound(t *testing.T) {
	state := leaseState{
		Lease: "kubernetes/creds/view/abc", Server: "https://vault.example.com:8200", Namespace: "team/a",
		Token: "the-token", AccessKeyID: "AKIAEXAMPLE", SecretAccessKey: "the-secret-key",
	}
	encoded := state.handle().encode()
	got, err := decodeHandle(encoded)
	if err != nil || got.Lease != state.Lease || got.Server != state.Server || got.Namespace != "team/a" {
		t.Fatalf("%+v, %v", got, err)
	}
	// Nothing but the lease and where it was made: whatever the state holds of the credential is not in it, and it is a value of its own.
	var fields map[string]any
	if err = json.Unmarshal(encoded, &fields); err != nil || len(fields) != 4 || fields["lease"] != state.Lease || fields["server"] != state.Server || fields["ns"] != "team/a" {
		t.Errorf("the handle is %s", encoded)
	}
	for _, secret := range []string{"the-token", "AKIAEXAMPLE", "the-secret-key"} {
		if strings.Contains(string(encoded), secret) {
			t.Errorf("the handle holds %q", secret)
		}
	}
	if string(encoded) == string(state.encode()) || strings.Contains(string(state.encode()), string(encoded)) {
		t.Error("the handle is the state, or a slice of it")
	}
	// In the root namespace it holds no namespace.
	var root map[string]any
	if err = json.Unmarshal(revocationHandle{Lease: "x", Server: "https://vault.example.com"}.encode(), &root); err != nil || len(root) != 3 {
		t.Errorf("the handle of a lease in the root namespace is %v", root)
	}
	// A handle is not a state, and a state is not a handle: each has its own layout.
	if _, err = decodeState(encoded); err == nil {
		t.Error("a handle was taken for a state")
	}
	if _, err = decodeHandle(state.encode()); err == nil {
		t.Error("a state was taken for a handle")
	}
	for name, bad := range map[string][]byte{
		"nothing":          nil,
		"text":             []byte("kubernetes/creds/view/abc"),
		"no layout":        []byte(`{"lease":"x","server":"https://vault.example.com"}`),
		"a layout to come": []byte(`{"v":2,"lease":"x","server":"https://vault.example.com"}`),
		"no lease":         []byte(`{"v":1,"server":"https://vault.example.com"}`),
		"no server":        []byte(`{"v":1,"lease":"x"}`),
		"a lease too long": []byte(`{"v":1,"server":"https://vault.example.com","lease":"` + strings.Repeat("x", maxLeaseIDBytes+1) + `"}`),
		"something else":   []byte(`[1,2]`),
		"a number":         []byte(`1`),
	} {
		if _, err = decodeHandle(bad); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestARevokeIsForTheLeaseThatTheHandleNamesOrElseTheOneThatTheStateNames(t *testing.T) {
	state := leaseState{Lease: "a/creds/r/1", Server: "https://vault.example.com", Namespace: "team/a", Token: "the-token"}
	handle := revocationHandle{Lease: "a/creds/r/2", Server: "https://vault.example.com"}
	for name, tc := range map[string]struct {
		handle, state []byte
		want          revocationHandle
		ok            bool
	}{
		"the handle": {handle.encode(), nil, handle, true},
		"the state, of a host that has no handle": {nil, state.encode(), revocationHandle{Version: 0, Lease: "a/creds/r/1", Server: "https://vault.example.com", Namespace: "team/a"}, true},
		"a state given as the handle":             {state.encode(), nil, revocationHandle{}, false},
		"a handle given as the state":             {nil, handle.encode(), revocationHandle{}, false},
		"a handle that is not one":                {[]byte("x"), nil, revocationHandle{}, false},
		"a state that is not one":                 {nil, []byte("x"), revocationHandle{}, false},
	} {
		got, err := named(tc.handle, tc.state)
		if (err == nil) != tc.ok || (tc.ok && (got.Lease != tc.want.Lease || got.Server != tc.want.Server || got.Namespace != tc.want.Namespace)) {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
	}
}

func TestAHandleFitsTheSDKsLimitUntilTheNamesInItAreVeryLong(t *testing.T) {
	// What a lease is named by in practice is a small part of the limit.
	if usual := (revocationHandle{Lease: "kubernetes/creds/view/AbCdEfGhIjKlMnOpQrStUvWx", Server: "https://vault.example.com:8200", Namespace: "admin/team-a"}); !usual.fits() {
		t.Errorf("the handle of a usual lease is %d bytes", len(usual.encode()))
	}
	// The longest that a mount, a role, a login's namespace and a server may be together do not fit, and what does is exactly the limit.
	longest := revocationHandle{
		Lease:  strings.Repeat("m", 128) + "/creds/" + strings.Repeat("r", 128) + "/" + strings.Repeat("x", 24),
		Server: "https://" + strings.Repeat("h", 60) + ".example.com:8200", Namespace: strings.Repeat("n", maxNamespaceBytes),
	}
	if longest.fits() {
		t.Errorf("the handle of the longest lease is %d bytes, within %d", len(longest.encode()), maxHandleBytes)
	}
	at := revocationHandle{Lease: "kubernetes/creds/view/abc", Server: "https://vault.example.com"}
	at.Namespace = strings.Repeat("n", maxHandleBytes-len(at.encode())-len(`,"ns":""`))
	if len(at.encode()) != maxHandleBytes || !at.fits() {
		t.Fatalf("the handle is %d bytes", len(at.encode()))
	}
	at.Namespace += "n"
	if at.fits() {
		t.Errorf("a handle of %d bytes fits", len(at.encode()))
	}
}

func TestATokenIsGivenAStateToRenewItByAndAHandleToRevokeItByOnlyWhereRevokingItsLeaseEndsIt(t *testing.T) {
	expires := time.Unix(1_800_000_000, 0)
	made := leaseState{Lease: "kubernetes/creds/view/abc", Server: "https://vault.example.com:8200", Namespace: "team/a"}
	standard := &kubernetes{profile: Standard}
	for _, renewable := range []bool{false, true} {
		for _, ends := range []bool{false, true} {
			issued := standard.lease("the-token", &vault.Secret{LeaseID: made.Lease, Renewable: renewable}, expires, made, ends, credential.Claim{}, false)
			if !ends {
				// Nothing that is done to the lease ends the token: there is nothing to revoke it by, so it is stated unrevocable, and it is
				// not renewed (it is replaced before it ends, as a token that cannot be renewed is).
				if len(issued.IssuerPrivateState) != 0 || issued.Renewable || len(issued.RevocationHandle) != 0 || !issued.Unrevocable {
					t.Errorf("renewable=%v: a token that revoking does not end was given a state, a handle or was renewable, or is not stated unrevocable: %+v", renewable, issued)
				}
				continue
			}
			state, err := decodeState(issued.IssuerPrivateState)
			if err != nil || state.Lease != made.Lease || state.Server != made.Server || state.Namespace != made.Namespace {
				t.Fatalf("renewable=%v: %+v, %v", renewable, state, err)
			}
			if renewable != (state.Token == "the-token") || (!renewable && strings.Contains(string(issued.IssuerPrivateState), "the-token")) {
				t.Errorf("renewable=%v: the state holds the token: %v", renewable, state.Token != "")
			}
			if issued.Renewable != renewable || len(issued.Target) != 0 {
				t.Errorf("renewable=%v: %+v", renewable, issued)
			}
			// The handle is the lease and its server, whether or not the state holds the token, and the lease is not unrevocable.
			handle, err := decodeHandle(issued.RevocationHandle)
			if err != nil || handle.Lease != made.Lease || handle.Server != made.Server || handle.Namespace != made.Namespace || issued.Unrevocable {
				t.Fatalf("renewable=%v: the handle is %+v, %v, and the lease is unrevocable: %v", renewable, handle, err, issued.Unrevocable)
			}
			if strings.Contains(string(issued.RevocationHandle), "the-token") {
				t.Errorf("renewable=%v: the handle holds the token", renewable)
			}
		}
	}
	// The leases of the Basic profile end of themselves (they are TTL-bound), so it states nothing of how they are revoked, which a host that
	// negotiated the handle refuses of an issuer that declares no revocation.
	basic := &kubernetes{profile: Basic}
	for _, ends := range []bool{false, true} {
		if issued := basic.lease("the-token", &vault.Secret{LeaseID: made.Lease}, expires, made, ends, credential.Claim{}, false); len(issued.RevocationHandle) != 0 || issued.Unrevocable {
			t.Errorf("ends=%v: the Basic profile stated how a lease is revoked: %+v", ends, issued)
		}
	}
}

func TestAnAWSLeaseHoldsTheKeyInItsStateOnlyWhenItCanBeRenewedAndNeverInItsHandleAndSTSCredentialsAreUnrevocable(t *testing.T) {
	expires := time.Unix(1_800_000_000, 0)
	made := leaseState{Lease: "aws/creds/iam/abc", Server: "https://vault.example.com:8200"}
	for _, renewable := range []bool{false, true} {
		issued := awsLease("AKIAEXAMPLE", "the-secret-key", "", &vault.Secret{LeaseID: made.Lease, Renewable: renewable}, expires, made)
		state, err := decodeState(issued.IssuerPrivateState)
		if err != nil || state.Lease != made.Lease || state.Server != made.Server {
			t.Fatalf("renewable=%v: %+v, %v", renewable, state, err)
		}
		if kept := state.AccessKeyID == "AKIAEXAMPLE" && state.SecretAccessKey == "the-secret-key"; kept != renewable || issued.Renewable != renewable {
			t.Errorf("renewable=%v: the key is in the state: %v, and the lease is renewable: %v", renewable, kept, issued.Renewable)
		}
		if !renewable && strings.Contains(string(issued.IssuerPrivateState), "the-secret-key") {
			t.Error("the state of a lease that cannot be renewed holds the secret key")
		}
		// The handle is the lease and its server, whether or not the state holds the key: the key is never in what a host keeps for good.
		handle, err := decodeHandle(issued.RevocationHandle)
		if err != nil || handle.Lease != made.Lease || handle.Server != made.Server || issued.Unrevocable {
			t.Fatalf("renewable=%v: the handle is %+v, %v, and the lease is unrevocable: %v", renewable, handle, err, issued.Unrevocable)
		}
		if strings.Contains(string(issued.RevocationHandle), "the-secret-key") || strings.Contains(string(issued.RevocationHandle), "AKIAEXAMPLE") {
			t.Errorf("renewable=%v: the handle holds the key", renewable)
		}
	}
	// STS credentials hold a session token, and revoking their lease does not end them: nothing to revoke them by, nothing to renew, and so
	// they are stated unrevocable.
	sts := awsLease("ASIAEXAMPLE", "the-secret-key", "the-session", &vault.Secret{LeaseID: "aws/sts/deploy/abc", Renewable: false}, expires, made)
	if len(sts.IssuerPrivateState) != 0 || sts.Renewable || len(sts.RevocationHandle) != 0 || !sts.Unrevocable {
		t.Errorf("STS credentials were given a state or a handle, are renewable, or are not stated unrevocable: %+v", sts)
	}
	// And what Vault made with no lease has none to be revoked by.
	none := awsLease("AKIAEXAMPLE", "the-secret-key", "", &vault.Secret{Renewable: true}, expires, made)
	if len(none.IssuerPrivateState) != 0 || none.Renewable || len(none.RevocationHandle) != 0 || !none.Unrevocable {
		t.Errorf("credentials with no lease were given a state or a handle, are renewable, or are not stated unrevocable: %+v", none)
	}
}

func TestALeaseIsNamedInTheLogByAShortDigestAndNotByItsID(t *testing.T) {
	id, other := "kubernetes/creds/view/AbCdEfGhIjKlMnOpQrStUvWx", "kubernetes/creds/view/AbCdEfGhIjKlMnOpQrStUvWy"
	ref := leaseRef(id)
	if len(ref) != 12 || strings.Trim(ref, "0123456789abcdef") != "" || strings.Contains(ref, "AbCdEf") {
		t.Errorf("the digest of a lease is %q", ref)
	}
	if leaseRef(id) != ref || leaseRef(other) == ref {
		t.Error("the digest names one lease, and the same each time")
	}
}

func TestAnAddressIsAnAudienceOnlyWhenItIsAnOriginThatEveryClientReachesTheClusterAt(t *testing.T) {
	for address, want := range map[string]string{
		"https://api.k8s.example.com:6443":     "https://api.k8s.example.com:6443",
		"https://K8S.Example.com":              "https://k8s.example.com:443",
		"HTTPS://k8s.example.com:6443/":        "https://k8s.example.com:6443",
		" https://k8s.example.com:6443 ":       "https://k8s.example.com:6443",
		"http://k8s.example.com:8001":          "http://k8s.example.com:8001",
		"https://bücher.example.com:6443":      "https://xn--bcher-kva.example.com:6443",
		"https://203.0.113.10:6443":            "https://203.0.113.10:6443",
		"https://[2001:db8::10]:6443":          "https://[2001:db8::10]:6443",
		"https://k8s.example.com.:6443":        "", // the canonical form of a name has no trailing dot, and an origin that has one is refused
		"https://eks.us-east-1.amazonaws.com":  "https://eks.us-east-1.amazonaws.com:443",
		"https://k8s.example.com/":             "https://k8s.example.com:443",
		"https://k8s.example.com:6443/?":       "", // a query that is empty is still a query
		"https://k8s.example.com/clusters/c-1": "",
		"https://k8s.example.com#x":            "",
		"k8s.example.com:6443":                 "",
		"https://":                             "",
		"://x":                                 "",
		"ftp://k8s.example.com":                "",
		"https://k8s.example.com:99999":        "",
		"":                                     "",
		// Credentials in an address never reach a claim, which is public: the address is not an origin at all.
		"https://user:secret@k8s.example.com:6443": "",
		// Where only Vault's own network knows the name.
		"https://127.0.0.1:6443": "", "https://[::1]:6443": "", "https://localhost:6443": "", "https://10.0.0.1:6443": "",
		"https://kubernetes.default.svc": "", "https://k8s:6443": "", "https://k8s.lan:6443": "",
	} {
		claim, ok := publicOrigin(address)
		if want == "" {
			if ok {
				t.Errorf("%q was taken as %+v", address, claim)
			}
			continue
		}
		if !ok || claim.Kind != credential.ClaimOrigin || claim.Value != want {
			t.Errorf("%q: %+v %v, want %q", address, claim, ok, want)
		}
	}
}

func TestAHostIsPublicWhenAnyClientWouldFindTheSameServerAtIt(t *testing.T) {
	for host, want := range map[string]bool{
		"k8s.example.com": true, "api.k8s.example.com": true, "K8S.EXAMPLE.COM": true, "k8s.example.com.": true, "k8s.corp": true, "xn--bcher-kva.example.com": true,
		"8.8.8.8": true, "203.0.113.10": true, "2001:db8::10": true, "2606:4700:4700::1111": true, "::ffff:8.8.8.8": true,
		// An address that is not routed on the internet, or is another machine from where another client stands.
		"127.0.0.1": false, "127.1.2.3": false, "::1": false, "0.0.0.0": false, "::": false,
		"10.96.0.1": false, "172.16.0.1": false, "172.31.255.255": false, "192.168.0.1": false, "fd00::1": false, "::ffff:10.0.0.1": false,
		"100.64.0.1": false, "100.127.255.255": false, "169.254.1.1": false, "fe80::1": false, "fe80::1%eth0": false,
		"224.0.0.1": false, "255.255.255.255": false,
		// The edges of the ranges that are not public are not widened.
		"172.15.255.255": true, "172.32.0.1": true, "100.63.255.255": true, "100.128.0.1": true, "11.0.0.1": true, "192.169.0.1": true,
		// A name that no resolver of the internet answers for.
		"localhost": false, "kubernetes": false, "k8s": false, "kubernetes.default.svc": false, "kubernetes.default.svc.cluster.local": false,
		"master.lan": false, "mac.local": false, "api.localhost": false, "k8s.internal": false, "router.home.arpa": false,
		"svc": false, "local": false, "k8s.svc.example.com": true, "notsvc.com": true, "x.notlocal": true,
	} {
		if got := publicHost(host); got != want {
			t.Errorf("publicHost(%q) = %v, want %v", host, got, want)
		}
	}
}

func TestTextFromVaultIsPrintableAndShort(t *testing.T) {
	if got := text("view\x00\n\t(ok)", 256); got != "view(ok)" {
		t.Errorf("%q", got)
	}
	if got := text(strings.Repeat("é", 200), 256); len(got) > 256 || strings.ContainsRune(got, '\uFFFD') {
		t.Errorf("%d bytes, %q", len(got), got[len(got)-4:])
	}
}

func TestAMountIsTakenFromTheIDOfALease(t *testing.T) {
	for id, want := range map[string]string{"kubernetes/creds/view/abc": "kubernetes", "team/k8s/creds/view/abc": "team/k8s"} {
		if got, ok := mountOf(id); !ok || got != want {
			t.Errorf("%q: %q %v", id, got, ok)
		}
	}
	for _, id := range []string{"", "view/abc", "/creds/view/abc", "../creds/view/abc", "a b/creds/x"} {
		if got, ok := mountOf(id); ok {
			t.Errorf("%q gave %q", id, got)
		}
	}
}

func TestARoleIsReadFromTheAnswerOfVault(t *testing.T) {
	r := roleOf("view", map[string]any{
		"kubernetes_role_type": "ClusterRole", "kubernetes_role_name": "view", "allowed_kubernetes_namespaces": []any{"default"},
		"token_default_ttl": json.Number("3600"), "token_max_ttl": json.Number("28800"), "generated_role_rules": "  ",
	})
	if !r.bindsInCluster() || r.onlyNamespace() != "default" || r.defaultTTL != time.Hour || r.maxTTL != 8*time.Hour || r.generated {
		t.Errorf("%+v", r)
	}
	for name, role := range map[string]*role{
		"a wildcard": roleOf("x", map[string]any{"allowed_kubernetes_namespaces": []any{"*"}}),
		"two":        roleOf("x", map[string]any{"allowed_kubernetes_namespaces": []any{"a", "b"}}),
		"a selector": roleOf("x", map[string]any{"allowed_kubernetes_namespaces": []any{"a"}, "allowed_kubernetes_namespace_selector": "env=prod"}),
		"none":       roleOf("x", map[string]any{"allowed_kubernetes_namespaces": nil}),
		"nothing":    nil,
	} {
		if only := role.onlyNamespace(); only != "" {
			t.Errorf("%s: only namespace %q", name, only)
		}
	}
	if roleOf("x", map[string]any{"generated_role_rules": "rules: []"}).generated != true {
		t.Error("a role with rules of its own generates its Role")
	}
	var absent *role
	if absent.bindsInCluster() {
		t.Error("a role that could not be read is not known to bind a ClusterRole")
	}
}
